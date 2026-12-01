package mmr

// Consumes the draft -01 known answers and Forestrie's -01 vectors from
// forestrie/protocol vectors/fixtures at commit a369194. The copies under
// testdata/ are byte for byte; a row this package cannot pass is a defect
// here, never a reason to edit the copy.

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

type kat01 struct {
	MMR39 struct {
		Nodes []string `json:"nodes"`
	} `json:"mmr39"`
	Inclusion []struct {
		Index uint64   `json:"index"`
		Size  uint64   `json:"size"`
		Node  string   `json:"node"`
		Path  []string `json:"path"`
		Root  string   `json:"root"`
	} `json:"inclusion"`
	Consistency []struct {
		SizeFrom        uint64     `json:"sizefrom"`
		SizeTo          uint64     `json:"sizeto"`
		AccumulatorFrom []string   `json:"accumulatorfrom"`
		Proofs          [][]string `json:"proofs"`
		Roots           []string   `json:"roots"`
		RightPeaks      int        `json:"right_peaks_required"`
	} `json:"consistency"`
}

type vec01 struct {
	LeafValues []struct {
		Name        string `json:"name"`
		MMRIndex    uint64 `json:"mmr_index"`
		TsLeafData  string `json:"ts_leaf_data_hex"`
		EntryDigest string `json:"entry_digest_hex"`
		Leaf        string `json:"leaf_hex"`
	} `json:"leaf_values"`
	InclusionPaths []struct {
		Name   string `json:"name"`
		Index  uint64 `json:"index"`
		Size   uint64 `json:"tree_size"`
		Expect struct {
			Result      string   `json:"result"`
			PathIndices []uint64 `json:"path_indices"`
		} `json:"expect"`
	} `json:"inclusion_paths"`
	PathBounds []struct {
		Name   string   `json:"name"`
		Index  uint64   `json:"index"`
		Node   string   `json:"node_hex"`
		Path   []string `json:"path_hex"`
		Expect struct {
			Result string `json:"result"`
			Root   string `json:"root_hex"`
			Reason string `json:"reason"`
		} `json:"expect"`
	} `json:"path_bounds"`
}

func loadJSON(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, v))
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func unhexAll(t *testing.T, ss []string) [][]byte {
	out := make([][]byte, len(ss))
	for i, s := range ss {
		out[i] = unhex(t, s)
	}
	return out
}

type sliceStore [][]byte

func (s sliceStore) Get(i uint64) ([]byte, error) { return s[i], nil }

func TestLeafValueVectors(t *testing.T) {
	var v vec01
	loadJSON(t, "mmr-profile-01.json", &v)
	require.NotEmpty(t, v.LeafValues)
	for _, row := range v.LeafValues {
		t.Run(row.Name, func(t *testing.T) {
			got, err := LeafValue(row.MMRIndex, unhex(t, row.TsLeafData), unhex(t, row.EntryDigest))
			require.NoError(t, err)
			require.Equal(t, row.Leaf, hex.EncodeToString(got))
		})
	}
}

func TestLeafValueRefusesWrappingIndex(t *testing.T) {
	d := make([]byte, 32)
	_, err := LeafValue(math.MaxUint64, nil, d)
	require.ErrorIs(t, err, ErrLeafIndexOverflow)
	_, err = LeafValue(math.MaxUint64-1, nil, d)
	require.NoError(t, err)
}

func TestLeafValueRefusesWrongLengthDigest(t *testing.T) {
	for _, n := range []int{0, 31, 33} {
		_, err := LeafValue(0, nil, make([]byte, n))
		require.ErrorIs(t, err, ErrEntryDigestLength, "len %d", n)
	}
}

func TestKAT39Leaves(t *testing.T) {
	var k kat01
	loadJSON(t, "mmr-profile-01-known-answers.json", &k)
	var n uint64
	for i := uint64(0); i < uint64(len(k.MMR39.Nodes)); i++ {
		if IndexHeight(i) != 0 {
			continue
		}
		var be [8]byte
		binary.BigEndian.PutUint64(be[:], n)
		ed := sha256.Sum256(be[:])
		got, err := LeafValue(i, nil, ed[:])
		require.NoError(t, err)
		require.Equal(t, k.MMR39.Nodes[i], hex.EncodeToString(got), "leaf %d", n)
		n++
	}
	require.Equal(t, uint64(21), n)
}

func TestKAT39InclusionChecked(t *testing.T) {
	var k kat01
	loadJSON(t, "mmr-profile-01-known-answers.json", &k)
	require.NotEmpty(t, k.Inclusion)
	for _, row := range k.Inclusion {
		got, err := IncludedRootChecked(sha256.New(), row.Index, unhex(t, row.Node), unhexAll(t, row.Path))
		require.NoError(t, err)
		require.Equal(t, row.Root, hex.EncodeToString(got), "index %d", row.Index)

		store := sliceStore(unhexAll(t, k.MMR39.Nodes))
		ok, err := VerifyInclusion(store, sha256.New(), row.Size, unhex(t, row.Node), row.Index, unhexAll(t, row.Path))
		require.NoError(t, err)
		require.True(t, ok)
	}
}

func TestKAT39Consistency(t *testing.T) {
	var k kat01
	loadJSON(t, "mmr-profile-01-known-answers.json", &k)
	require.NotEmpty(t, k.Consistency)
	for _, row := range k.Consistency {
		proofs := make([][][]byte, len(row.Proofs))
		for i := range row.Proofs {
			proofs[i] = unhexAll(t, row.Proofs[i])
		}
		roots, right, err := ConsistentRootsForSizes(
			sha256.New(), row.SizeFrom, row.SizeTo, unhexAll(t, row.AccumulatorFrom), proofs)
		require.NoError(t, err)
		require.Equal(t, unhexAll(t, row.Roots), roots)
		require.Equal(t, row.RightPeaks, right)
	}
}

func TestInclusionPathVectors(t *testing.T) {
	var v vec01
	loadJSON(t, "mmr-profile-01.json", &v)
	for _, row := range v.InclusionPaths {
		if row.Expect.Result != "accept" {
			continue // the incomplete size refusal is the producer's, not this lane's
		}
		t.Run(row.Name, func(t *testing.T) {
			got, err := InclusionProofPath(row.Size-1, row.Index)
			require.NoError(t, err)
			require.Equal(t, len(row.Expect.PathIndices), len(got))
			for i := range got {
				require.Equal(t, row.Expect.PathIndices[i], got[i])
			}
		})
	}
}

func TestPathBoundsVectors(t *testing.T) {
	var v vec01
	loadJSON(t, "mmr-profile-01.json", &v)
	require.NotEmpty(t, v.PathBounds)
	for _, row := range v.PathBounds {
		t.Run(row.Name, func(t *testing.T) {
			got, err := IncludedRootChecked(sha256.New(), row.Index, unhex(t, row.Node), unhexAll(t, row.Path))
			if row.Expect.Result == "accept" {
				require.NoError(t, err)
				require.Equal(t, row.Expect.Root, hex.EncodeToString(got))
				return
			}
			require.ErrorIs(t, err, ErrPathTooLong)
		})
	}
}

func TestIncludedRootCheckedBounds(t *testing.T) {
	node := make([]byte, 32)
	path := func(n int) [][]byte {
		p := make([][]byte, n)
		for i := range p {
			p[i] = make([]byte, 32)
		}
		return p
	}

	t.Run("height plus path at 62 is accepted, 63 refused", func(t *testing.T) {
		_, err := IncludedRootChecked(sha256.New(), 0, node, path(62))
		require.NoError(t, err)
		_, err = IncludedRootChecked(sha256.New(), 0, node, path(63))
		require.ErrorIs(t, err, ErrPathTooLong)
	})

	t.Run("top of the index range does not wrap", func(t *testing.T) {
		// i+1 wraps to 0, so the index has no height within the bound
		for _, p := range [][][]byte{nil, path(1)} {
			_, err := IncludedRootChecked(sha256.New(), math.MaxUint64, node, p)
			require.ErrorIs(t, err, ErrPathTooLong)
		}
		// the position of the last index is a peak of height 63
		_, err := IncludedRootChecked(sha256.New(), math.MaxUint64-1, node, nil)
		require.ErrorIs(t, err, ErrPathTooLong)
		// the largest height-62 index is accepted with an empty path
		_, err = IncludedRootChecked(sha256.New(), math.MaxUint64-2, node, nil)
		require.NoError(t, err)
	})

	t.Run("short and long path elements are refused", func(t *testing.T) {
		for _, n := range []int{0, 31, 33} {
			p := path(2)
			p[1] = make([]byte, n)
			_, err := IncludedRootChecked(sha256.New(), 0, node, p)
			require.True(t, errors.Is(err, ErrPathElementLength), "len %d", n)
		}
	})

	t.Run("a re-split element cannot reproduce a parent", func(t *testing.T) {
		// Hash inputs are unframed, BE8(pos) || left || right. Without the
		// element check, a 33-byte sibling and a 31-byte node value re-split
		// an honest parent's preimage and reproduce its value.
		left, right := make([]byte, 32), make([]byte, 32)
		for k := range right {
			left[k], right[k] = 1, 2
		}
		parent := HashPosPair64(sha256.New(), 3, left, right)
		sibling := append(append([]byte{}, left...), right[0])
		require.Equal(t, parent, IncludedRoot(sha256.New(), 1, right[1:], [][]byte{sibling}))
		_, err := IncludedRootChecked(sha256.New(), 1, right[1:], [][]byte{sibling})
		require.ErrorIs(t, err, ErrPathElementLength)
	})

	t.Run("agrees with IncludedRoot where it accepts", func(t *testing.T) {
		p := path(5)
		for i := range p {
			p[i][0] = byte(i + 1)
		}
		want := IncludedRoot(sha256.New(), 7, node, p)
		got, err := IncludedRootChecked(sha256.New(), 7, node, p)
		require.NoError(t, err)
		require.Equal(t, want, got)
	})
}

func TestVerifyInclusionRefusesOverlongPath(t *testing.T) {
	store := sliceStore{make([]byte, 32)}
	proof := make([][]byte, 63)
	for i := range proof {
		proof[i] = make([]byte, 32)
	}
	ok, err := VerifyInclusion(store, sha256.New(), 1, make([]byte, 32), 0, proof)
	require.False(t, ok)
	require.ErrorIs(t, err, ErrPathTooLong)
}

type countingStore struct {
	s indexStoreGetter
	n int
}

func (c *countingStore) Get(i uint64) ([]byte, error) {
	c.n++
	return c.s.Get(i)
}

func TestVerifyInclusionReadsOnePeak(t *testing.T) {
	var k kat01
	loadJSON(t, "mmr-profile-01-known-answers.json", &k)
	store := &countingStore{s: sliceStore(unhexAll(t, k.MMR39.Nodes))}
	for _, row := range k.Inclusion {
		store.n = 0
		ok, err := VerifyInclusion(store, sha256.New(), row.Size, unhex(t, row.Node), row.Index, unhexAll(t, row.Path))
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, 1, store.n, "index %d, size %d", row.Index, row.Size)
	}
}

func TestVerifyInclusionRefusesAbsentPeak(t *testing.T) {
	var k kat01
	loadJSON(t, "mmr-profile-01-known-answers.json", &k)
	nodes := unhexAll(t, k.MMR39.Nodes)
	store := sliceStore(nodes)

	// MMR(7) has one peak, of height 2: leaf 0 with a path of one reaches
	// height 1, where it has no peak.
	ok, err := VerifyInclusion(store, sha256.New(), 7, nodes[0], 0, [][]byte{nodes[1]})
	require.False(t, ok)
	require.ErrorIs(t, err, ErrVerifyInclusionFailed)

	// Neither 5 nor 6 is a complete MMR size.
	for _, size := range []uint64{5, 6} {
		ok, err = VerifyInclusion(store, sha256.New(), size, nodes[3], 3, [][]byte{nodes[4]})
		require.False(t, ok, "size %d", size)
		require.ErrorIs(t, err, ErrVerifyInclusionFailed, "size %d", size)
	}
}
