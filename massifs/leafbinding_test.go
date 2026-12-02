package massifs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/forestrie/go-merklelog/urkle"
	"github.com/stretchr/testify/require"
)

// ownedStore hands out copies of what it holds, as a remote store does, so a
// batch that is discarded cannot reach the committed bytes through the index
// regions that are written in place.
type ownedStore struct {
	*memStore
}

func (s ownedStore) MassifData(i uint32) ([]byte, bool, error) {
	b, ok, err := s.memStore.MassifData(i)
	return append([]byte(nil), b...), ok, err
}

func (s ownedStore) MassifReadN(ctx context.Context, i uint32, n int) ([]byte, error) {
	b, err := s.memStore.MassifReadN(ctx, i, n)
	return append([]byte(nil), b...), err
}

type batchEntry struct {
	idTimestamp uint64
	digest      []byte
}

// wantLeafValue spells out the -01 leaf independently of mmr.LeafValue:
//
//	sha256(0x00 || BE8(mmrIndex+1) || sha256(0x01 || BE8(idtimestamp)) || digest)
func wantLeafValue(mmrIndex, idTimestamp uint64, digest [32]byte) []byte {
	var ts [9]byte
	ts[0] = 0x01
	binary.BigEndian.PutUint64(ts[1:], idTimestamp)
	tsHash := sha256.Sum256(ts[:])

	x := []byte{0x00}
	x = binary.BigEndian.AppendUint64(x, mmrIndex+1)
	x = append(x, tsHash[:]...)
	x = append(x, digest[:]...)
	leaf := sha256.Sum256(x)
	return leaf[:]
}

func tsLeafData(idTimestamp uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte{0x01}, idTimestamp)
}

// commitBatch is the shape of a writer's batch: get the head, append every
// entry, roll over when the massif is full and commit it, retry the entry
// that did not fit, and commit the head once at the end. On error nothing of
// the batch's current massif is written back.
func commitBatch(ctx context.Context, store ownedStore, height uint8, entries []batchEntry) error {
	mc, err := GetAppendContext(ctx, store, 1, height)
	if err != nil {
		return err
	}
	for _, e := range entries {
		add := func() error {
			_, err := mc.AddEntry(tsLeafData(e.idTimestamp), e.idTimestamp, nil, nil, nil, e.digest)
			return err
		}
		err := add()
		if errors.Is(err, ErrMassifFull) {
			if err = CommitContext(ctx, store, &mc); err != nil {
				return err
			}
			if err = InitAppendContext(ctx, store, &mc); err != nil {
				return err
			}
			// The leaf is rebuilt for the index it lands at in the next massif.
			err = add()
		}
		if err != nil {
			return err
		}
	}
	return CommitContext(ctx, store, &mc)
}

// TestAddEntryBindsLeafToItsPosition: every leaf in the log commits the
// index it is stored at, so an inclusion proof with an empty path still binds
// the index. Rollovers and failed batches are where an index fixed too early
// would go stale: a failed batch leaves the massifs it filled behind, and the
// redelivery appends at new indices.
func TestAddEntryBindsLeafToItsPosition(t *testing.T) {
	const height = 3 // 4 leaves per massif

	type batch struct{ n, bad int } // bad >= 0: that entry has a short digest
	tests := []struct {
		name       string
		batches    []batch
		wantLeaves uint64
	}{
		{"one massif", []batch{{n: 3, bad: -1}}, 3},
		{"batch across two rollovers", []batch{{n: 10, bad: -1}}, 10},
		{"batches meeting at a rollover", []batch{{n: 4, bad: -1}, {n: 5, bad: -1}}, 9},
		{
			// The failed batch committed massif 0 before it failed in
			// massif 1; the redelivery continues from massif 0's end.
			"failed batch after a rollover, then redelivered",
			[]batch{{n: 10, bad: 7}, {n: 10, bad: -1}},
			4 + 10,
		},
		{
			"failed batch within a massif, then redelivered",
			[]batch{{n: 3, bad: 1}, {n: 3, bad: -1}},
			3,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			store := ownedStore{newMemStore(nil, nil)}
			next := uint64(100)

			for _, b := range tt.batches {
				entries := make([]batchEntry, b.n)
				for i := range entries {
					next++
					d := sha256.Sum256([]byte(fmt.Sprintf("entry-%d", next)))
					entries[i] = batchEntry{idTimestamp: next, digest: d[:]}
				}
				if b.bad >= 0 {
					entries[b.bad].digest = entries[b.bad].digest[:31]
				}
				err := commitBatch(ctx, store, height, entries)
				if b.bad >= 0 {
					require.ErrorIs(t, err, ErrLogValueBadSize)
				} else {
					require.NoError(t, err)
				}
			}

			head, err := GetMassifHeadContext(ctx, store)
			require.NoError(t, err)

			var leaves uint64
			for i := uint32(0); i <= head.Start.MassifIndex; i++ {
				mc, err := GetMassifContext(ctx, store, i)
				require.NoError(t, err)
				require.Equal(t, MassifCurrentVersion, mc.Start.Version)
				table, err := mc.UrkleLeafTableRegion()
				require.NoError(t, err)

				for ordinal := uint64(0); ordinal < mc.MassifLeafCount(); ordinal++ {
					mmrIndex := urkle.LeafOrdinalToMMRIndex(mc.Start.FirstIndex, ordinal)
					got, err := mc.Get(mmrIndex)
					require.NoError(t, err)

					// The leaf table keeps each leaf's idtimestamp and
					// entry-digest, which is what the leaf is rebuilt from.
					want := wantLeafValue(mmrIndex,
						urkle.LeafKey(table, uint32(ordinal)),
						urkle.LeafValue(table, uint32(ordinal)))
					require.Truef(t, bytes.Equal(got, want),
						"leaf at mmrIndex %d = %x, want %x (bound to position %d)",
						mmrIndex, got, want, mmrIndex+1)
					leaves++
				}
			}
			require.Equal(t, tt.wantLeaves, leaves)
		})
	}
}

// TestAddIndexedEntryRefusesBadDigest: the digest is what the leaf commits to
// and is exactly 32 bytes.
func TestAddIndexedEntryRefusesBadDigest(t *testing.T) {
	mc, err := CreateFirstMassifContext(context.Background(), 1, 3)
	require.NoError(t, err)
	for _, n := range []int{0, 31, 33} {
		_, err := mc.AddIndexedEntry(tsLeafData(1), make([]byte, n))
		require.ErrorIs(t, err, ErrLogValueBadSize, "len %d", n)
	}
	require.Zero(t, mc.Count())
}

// TestAddIndexedEntryRefusesBadTsLeafData: every Forestrie leaf commits
// 0x01 || BE8(idtimestamp), never empty (protocol ADR-0072 D1).
func TestAddIndexedEntryRefusesBadTsLeafData(t *testing.T) {
	mc, err := CreateFirstMassifContext(context.Background(), 1, 3)
	require.NoError(t, err)
	d := sha256.Sum256([]byte("d"))
	for name, ts := range map[string][]byte{
		"nil":          nil,
		"empty":        {},
		"short":        tsLeafData(1)[:8],
		"long":         append(tsLeafData(1), 0),
		"wrong prefix": append([]byte{0x02}, tsLeafData(1)[1:]...),
	} {
		_, err := mc.AddIndexedEntry(ts, d[:])
		require.ErrorIs(t, err, ErrTsLeafDataUnsupported, name)
	}
	require.Zero(t, mc.Count())
}

// TestAddEntryRefusesTsLeafDataOfAnotherIDTimestamp: the leaf table keeps
// idTimestamp, so ts-leaf-data for any other idtimestamp, or of a bad shape,
// would append a leaf the table cannot rebuild.
func TestAddEntryRefusesTsLeafDataOfAnotherIDTimestamp(t *testing.T) {
	mc, err := CreateFirstMassifContext(context.Background(), 1, 3)
	require.NoError(t, err)
	d := sha256.Sum256([]byte("d"))
	for name, ts := range map[string][]byte{
		"other idtimestamp": tsLeafData(6),
		"nil":               nil,
		"wrong prefix":      append([]byte{0x02}, tsLeafData(5)[1:]...),
	} {
		_, err := mc.AddEntry(ts, 5, nil, nil, nil, d[:])
		require.ErrorIs(t, err, ErrTsLeafDataUnsupported, name)
	}
	require.Zero(t, mc.Count())
}

// TestV2LayoutIsSharedByLaterVersions: the layout predicates compare layouts,
// not the current version (ADR-0072 D8), so versions 2 and 3, and any later
// one, have the same index size and log start. Versions are given literally.
func TestV2LayoutIsSharedByLaterVersions(t *testing.T) {
	for _, v := range []uint16{2, 3, 4} {
		start := NewMassifStart(0, 1, 3, 0, 0)
		start.Version = v
		mc := MassifContext{Start: start}
		require.NotZero(t, mc.IndexSize(), "version %d", v)
		require.Equal(t, mc.IndexEnd()+ValueBytes*MaxMMRHeight, mc.LogStart(), "version %d", v)
	}
}

// asV2 rewrites a massif's start header as format version 2, which has the
// layout version 3 shares.
func asV2(t *testing.T, mc MassifContext) []byte {
	t.Helper()
	return asVersion(t, mc, MassifVersionV2)
}

// asVersion rewrites a massif's start header as the given format version.
func asVersion(t *testing.T, mc MassifContext, version uint16) []byte {
	t.Helper()
	data := append([]byte(nil), mc.Data...)
	binary.BigEndian.PutUint16(
		data[MassifStartKeyVersionFirstByte:MassifStartKeyVersionEnd], version)
	return data
}

// laterMassifVersion is a format version after the current one: the append
// gates refuse any version other than MassifCurrentVersion (ADR-0072 D8), so
// a later one is refused too.
const laterMassifVersion = uint16(MassifCurrentVersion) + 1

// TestVersion2MassifsStayReadableButAreNotAppended: there is no migration
// (protocol ADR-0072 D8), so a v2 head is refused for append, and a v2 massif
// reads through the same layout as v3.
func TestVersion2MassifsStayReadableButAreNotAppended(t *testing.T) {
	ctx := context.Background()
	mc, err := CreateFirstMassifContext(ctx, 1, 3)
	require.NoError(t, err)
	// Height 3 holds 4 leaves: the head is full.
	for i := uint64(1); i <= 4; i++ {
		d := sha256.Sum256([]byte{byte(i)})
		_, err := mc.AddEntry(tsLeafData(i), i, nil, nil, nil, d[:])
		require.NoError(t, err)
	}
	store := ownedStore{newMemStore(asV2(t, mc), nil)}
	laterStore := ownedStore{newMemStore(asVersion(t, mc, laterMassifVersion), nil)}

	t.Run("readable", func(t *testing.T) {
		v2, err := GetMassifContext(ctx, store, 0)
		require.NoError(t, err)
		require.Equal(t, MassifVersionV2, v2.Start.Version)
		require.Equal(t, mc.LogStart(), v2.LogStart())
		require.Equal(t, mc.IndexSize(), v2.IndexSize())
		require.Equal(t, mc.Count(), v2.Count())
		table, err := v2.UrkleLeafTableRegion()
		require.NoError(t, err)
		require.Equal(t, uint64(2), urkle.LeafKey(table, 1))
		got, err := v2.Get(1)
		require.NoError(t, err)
		want, err := mc.Get(1)
		require.NoError(t, err)
		require.Equal(t, want, got)
	})

	for name, store := range map[string]ownedStore{"v2": store, "later version": laterStore} {
		t.Run("append refused, "+name, func(t *testing.T) {
			_, err := GetAppendContext(ctx, store, 1, 3)
			require.ErrorIs(t, err, ErrMassifVersionAppend)

			head, err := GetMassifContext(ctx, store, 0)
			require.NoError(t, err)
			d := sha256.Sum256([]byte("more"))
			_, err = head.AddEntry(tsLeafData(9), 9, nil, nil, nil, d[:])
			require.ErrorIs(t, err, ErrMassifVersionAppend)
			_, err = head.AddIndexedEntry(tsLeafData(9), d[:])
			require.ErrorIs(t, err, ErrMassifVersionAppend)
		})

		t.Run("rollover refused, "+name, func(t *testing.T) {
			head, err := GetMassifContext(ctx, store, 0)
			require.NoError(t, err)
			err = InitAppendContext(ctx, store, &head)
			require.ErrorIs(t, err, ErrMassifVersionAppend)
			require.Equal(t, uint32(0), head.Start.MassifIndex)
		})
	}
}

// TestGetAppendContextRefusesNonFullVersion2Head: the version gate in
// GetAppendContext itself, which a full head never reaches because rollover
// refuses it first. A head with room must not yield an append context.
func TestGetAppendContextRefusesNonFullVersion2Head(t *testing.T) {
	ctx := context.Background()
	mc, err := CreateFirstMassifContext(ctx, 1, 3)
	require.NoError(t, err)
	d := sha256.Sum256([]byte("one"))
	_, err = mc.AddEntry(tsLeafData(1), 1, nil, nil, nil, d[:])
	require.NoError(t, err)
	for name, version := range map[string]uint16{"v2": MassifVersionV2, "later version": laterMassifVersion} {
		store := ownedStore{newMemStore(asVersion(t, mc, version), nil)}

		_, err = GetAppendContext(ctx, store, 1, 3)
		require.ErrorIs(t, err, ErrMassifVersionAppend, name)
	}
}
