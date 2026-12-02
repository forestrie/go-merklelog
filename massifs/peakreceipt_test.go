package massifs

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"slices"
	"testing"

	"github.com/fxamacker/cbor/v2"

	commoncose "github.com/forestrie/go-merklelog/massifs/cose"
	"github.com/forestrie/go-merklelog/mmr"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
)

// -01 fixture: a first massif at the v2 layout (it has a leaf table) holding
// nLeaves leaves, each leaf the -01 value at the node index it is stored at.
type receiptFixture struct {
	mc        MassifContext
	digests   [][]byte
	idstamps  []uint64
	leafIndex []uint64
}

func newReceiptFixture(t *testing.T, nLeaves int) *receiptFixture {
	t.Helper()
	mc, err := CreateFirstMassifContext(context.Background(), 1, 3)
	require.NoError(t, err)
	f := &receiptFixture{mc: mc}
	f.addLeaves(t, nLeaves)
	return f
}

// addLeaves appends n more leaves to the fixture's current massif.
func (f *receiptFixture) addLeaves(t *testing.T, n int) {
	t.Helper()
	for range n {
		i := len(f.digests)
		digest := sha256.Sum256([]byte(fmt.Sprintf("entry %d", i)))
		idtimestamp := uint64(0x019ad40000000000) + uint64(i)
		index := f.mc.RangeCount()
		leaf, err := mmr.LeafValue(index, NewTsLeafData(idtimestamp), digest[:])
		require.NoError(t, err)
		_, err = f.mc.AddHashedLeaf(sha256.New(), idtimestamp, nil, nil, nil, leaf)
		require.NoError(t, err)
		f.digests = append(f.digests, digest[:])
		f.idstamps = append(f.idstamps, idtimestamp)
		f.leafIndex = append(f.leafIndex, index)
	}
}

// seal signs the fixture's whole range, with peak receipts when asked.
func (f *receiptFixture) seal(
	t *testing.T, signer cose.Signer, peakReceipts bool, extra ...CheckpointSignOption,
) []byte {
	t.Helper()
	proof, err := BuildConsistencyProof(&f.mc, 0, f.mc.RangeCount())
	require.NoError(t, err)
	accumulator, err := mmr.PeakHashes(&f.mc, f.mc.RangeCount()-1)
	require.NoError(t, err)
	opts := extra
	if peakReceipts {
		ts := NewTsLeafData(f.idstamps[len(f.idstamps)-1])
		opts = append(opts, WithPeakReceipts(sealPeakReceipts(
			t, signer, []byte("log-key-1"), f.mc.RangeCount(), accumulator, ts)))
	}
	signed, err := SignCheckpointReceipt(signer, proof, accumulator, opts...)
	require.NoError(t, err)
	return signed
}

// sealPeakReceipts composes the peak receipts a checkpoint carries (ADR-0072
// D9) as a sealer does: SignPeakReceipts signs each peak of the accumulator,
// then each receipt is decoded, given the empty-path proof of its peak (with
// leafPeakTs as the ts-leaf-data when the peak is a leaf) and re-encoded.
func sealPeakReceipts(
	t *testing.T, signer cose.Signer, kid []byte, size uint64, accumulator [][]byte, leafPeakTs []byte,
) [][]byte {
	t.Helper()
	receipts, err := SignPeakReceipts(signer, kid, accumulator)
	require.NoError(t, err)
	positions := mmr.Peaks(size - 1)
	require.Len(t, positions, len(receipts))
	for i, encoded := range receipts {
		r, err := DecodeInclusionReceipt(encoded)
		require.NoError(t, err)
		proof := MMRiverInclusionProof{Index: positions[i], InclusionPath: [][]byte{}}
		if mmr.IndexHeight(positions[i]) == 0 {
			proof.TsLeafData = leafPeakTs
		}
		r.Proofs = []MMRiverInclusionProof{proof}
		receipts[i], err = EncodeInclusionReceipt(r)
		require.NoError(t, err)
	}
	return receipts
}

// The sealer opts in to pre-signed peak receipts: one -01 receipt of
// inclusion per accumulator peak rides the checkpoint's unprotected header
// under the private SealPeakReceiptsLabel, with a slim {alg, kid, vds}
// protected header and the empty-path proof of the peak. Each signature
// verifies over the peak it commits to.
func TestSignCheckpointReceiptWithPeakReceipts(t *testing.T) {
	f := newReceiptFixture(t, 3)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer := commoncose.NewTestCoseSigner(t, *key)
	verifier := newES256Verifier(t, &key.PublicKey)

	accumulator, err := mmr.PeakHashes(&f.mc, f.mc.RangeCount()-1)
	require.NoError(t, err)
	require.Greater(t, len(accumulator), 1, "fixture must have multiple peaks")
	positions := mmr.Peaks(f.mc.RangeCount() - 1)

	r, err := DecodeCheckpointReceipt(f.seal(t, signer, true))
	require.NoError(t, err)
	require.Len(t, r.PeakReceipts, len(accumulator))

	for i, receiptBytes := range r.PeakReceipts {
		receipt, header, err := decodeForVerification(receiptBytes)
		require.NoError(t, err, "peak receipt %d", i)
		require.Equal(t, int64(cose.AlgorithmES256), header.alg)

		var protected map[int64]any
		require.NoError(t, cbor.Unmarshal(receipt.ProtectedHeader, &protected))
		require.Equal(t, []byte("log-key-1"), protected[int64(cose.HeaderLabelKeyID)],
			"peak receipt %d must carry the signing key id", i)
		require.NotContains(t, protected, commoncose.HeaderLabelCWTClaims,
			"slim peak receipts carry no CWT key material")

		// The proof is the one a minter would write for the peak: its node
		// index from the sealed size, an empty path, and ts-leaf-data only
		// when the peak is a leaf.
		require.Equal(t, positions[i], receipt.Proofs[0].Index)
		require.Empty(t, receipt.Proofs[0].InclusionPath)
		if i == len(positions)-1 {
			require.Equal(t, NewTsLeafData(f.idstamps[2]), receipt.Proofs[0].TsLeafData)
		} else {
			require.Empty(t, receipt.Proofs[0].TsLeafData)
		}

		got, err := verifyInclusionPath(receipt, header, accumulator[i], verifier)
		require.NoError(t, err, "peak receipt %d signature", i)
		require.Equal(t, accumulator[i], got)

		// A different peak must not verify.
		_, err = verifyInclusionPath(receipt, header, accumulator[(i+1)%len(accumulator)], verifier)
		require.Error(t, err)
	}

	// Peak receipts are strictly opt-in.
	r, err = DecodeCheckpointReceipt(f.seal(t, signer, false))
	require.NoError(t, err)
	require.Empty(t, r.PeakReceipts)
}

// Any holder of the checkpoint and replicated massif data mints a verifiable
// receipt of inclusion for any node under the seal, offline, with no signing
// key involved. A leaf's receipt carries the ts-leaf-data its leaf was built
// from, read from the massif's leaf table, so the verifier needs only the
// entry-digest.
func TestNewReceiptMintsVerifiableInclusionReceipts(t *testing.T) {
	f := newReceiptFixture(t, 3)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer := commoncose.NewTestCoseSigner(t, *key)
	verifier := newES256Verifier(t, &key.PublicKey)
	store := newMemStore(f.mc.Data, f.seal(t, signer, true))

	// Every node under the seal is receiptable, not just leaves.
	for mmrIndex := range f.mc.RangeCount() {
		receiptBytes, err := NewReceipt(context.Background(), store, verifier, 3, mmrIndex)
		require.NoError(t, err)

		receipt, header, err := decodeForVerification(receiptBytes)
		require.NoError(t, err, "receipt for mmr index %d", mmrIndex)
		require.Equal(t, mmrIndex, receipt.Proofs[0].Index)

		if mmr.IndexHeight(mmrIndex) != 0 {
			require.Empty(t, receipt.Proofs[0].TsLeafData, "an interior node carries no ts-leaf-data")
			node, err := f.mc.Get(mmrIndex)
			require.NoError(t, err)
			_, err = verifyInclusionPath(receipt, header, node, verifier)
			require.NoError(t, err, "interior node %d", mmrIndex)
			continue
		}

		ordinal := slices.Index(f.leafIndex, mmrIndex)
		require.GreaterOrEqual(t, ordinal, 0)
		verified, err := VerifyInclusionReceipt(receiptBytes, verifier, f.digests[ordinal])
		require.NoError(t, err, "leaf %d", mmrIndex)
		require.Equal(t, mmrIndex, verified.MMRIndex)
		require.Equal(t, f.idstamps[ordinal], verified.IDTimestamp)

		// Another entry's digest must not verify.
		_, err = VerifyInclusionReceipt(receiptBytes, verifier, f.digests[(ordinal+1)%3])
		require.ErrorIs(t, err, ErrSealVerifyFailed)
	}
}

// The checkpoint's label-1000 delegation certificate is the only route from
// the root to a delegated sealing key, so a minted receipt carries a copy
// (spec sections 2 and 4), and decoding exposes it.
func TestNewReceiptCopiesTheDelegationCertificate(t *testing.T) {
	f := newReceiptFixture(t, 3)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer := commoncose.NewTestCoseSigner(t, *key)
	verifier := newES256Verifier(t, &key.PublicKey)

	cert, err := cbor.Marshal([]byte("delegation certificate"))
	require.NoError(t, err)
	extras := WithUnprotectedExtras(map[int64]cbor.RawMessage{1000: cert})
	store := newMemStore(f.mc.Data, f.seal(t, signer, true, extras))

	for _, mmrIndex := range f.leafIndex {
		receiptBytes, err := NewReceipt(context.Background(), store, verifier, 3, mmrIndex)
		require.NoError(t, err)
		receipt, err := DecodeInclusionReceipt(receiptBytes)
		require.NoError(t, err)
		require.Equal(t, map[int64]cbor.RawMessage{1000: cert}, receipt.Extras)
	}

	// Without a certificate on the checkpoint, none is minted.
	store = newMemStore(f.mc.Data, f.seal(t, signer, true))
	receiptBytes, err := NewReceipt(context.Background(), store, verifier, 3, 0)
	require.NoError(t, err)
	receipt, err := DecodeInclusionReceipt(receiptBytes)
	require.NoError(t, err)
	require.Empty(t, receipt.Extras)
}

// Past the first massif the massif-relative leaf ordinal and the global leaf
// ordinal differ: the leaf table is indexed by the former. Leaves of the
// second massif read their own idtimestamps and mint verifying receipts.
func TestLeafIDTimestampAndNewReceiptInALaterMassif(t *testing.T) {
	f := newReceiptFixture(t, 4) // fills the first massif (height 3)
	require.NoError(t, f.mc.StartNextMassif())
	require.NoError(t, f.mc.CreatePeakStackMap())
	require.NotZero(t, f.mc.Start.FirstIndex)
	first := len(f.leafIndex)
	f.addLeaves(t, 2)

	for i := first; i < len(f.leafIndex); i++ {
		got, err := f.mc.LeafIDTimestamp(f.leafIndex[i])
		require.NoError(t, err)
		require.Equal(t, f.idstamps[i], got)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer := commoncose.NewTestCoseSigner(t, *key)
	verifier := newES256Verifier(t, &key.PublicKey)
	store := newMemStore(nil, nil)
	store.massifs[uint32(f.mc.Start.MassifIndex)] = f.mc.Data
	store.checkpoint[uint32(f.mc.Start.MassifIndex)] = f.seal(t, signer, true)

	for i := first; i < len(f.leafIndex); i++ {
		receiptBytes, err := NewReceipt(context.Background(), store, verifier, 3, f.leafIndex[i])
		require.NoError(t, err)
		verified, err := VerifyInclusionReceipt(receiptBytes, verifier, f.digests[i])
		require.NoError(t, err)
		require.Equal(t, f.idstamps[i], verified.IDTimestamp)
	}
}

func TestNewReceiptRequiresPeakReceipts(t *testing.T) {
	f := newReceiptFixture(t, 2)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer := commoncose.NewTestCoseSigner(t, *key)

	// Sealed without peak receipts: minting must fail with a clear error.
	store := newMemStore(f.mc.Data, f.seal(t, signer, false))

	_, err = NewReceipt(context.Background(), store, newES256Verifier(t, &key.PublicKey), 3, 0)
	require.ErrorContains(t, err, "no pre-signed peak receipts")
}

func TestLeafIDTimestampReadsTheLeafTable(t *testing.T) {
	f := newReceiptFixture(t, 3)
	for i, index := range f.leafIndex {
		got, err := f.mc.LeafIDTimestamp(index)
		require.NoError(t, err)
		require.Equal(t, f.idstamps[i], got)
	}
	_, err := f.mc.LeafIDTimestamp(2) // the parent of leaves 0 and 1
	require.ErrorIs(t, err, ErrNotleaf)
	_, err = f.mc.LeafIDTimestamp(f.mc.RangeCount()) // the next leaf, not yet appended
	require.ErrorIs(t, err, ErrLeafRange)
}

// Unmodelled unprotected labels (delegation material) round-trip through
// encode/decode via Extras, without affecting the checkpoint signature.
func TestCheckpointReceiptUnprotectedExtrasRoundTrip(t *testing.T) {
	store, sizes := newFixtureMMR(t, 3)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer := commoncose.NewTestCoseSigner(t, *key)

	proof, err := BuildConsistencyProof(store, 0, sizes[2])
	require.NoError(t, err)
	accumulator, err := mmr.PeakHashes(store, sizes[2]-1)
	require.NoError(t, err)

	delegation, err := cbor.Marshal([]byte("opaque-delegation-material"))
	require.NoError(t, err)

	data, err := SignCheckpointReceipt(
		signer, proof, accumulator,
		WithPeakReceipts(sealPeakReceipts(t, signer, []byte("kid"), sizes[2], accumulator, NewTsLeafData(1))),
		WithUnprotectedExtras(map[int64]cbor.RawMessage{SealDelegationProofLabel: delegation}))
	require.NoError(t, err)

	r, err := DecodeCheckpointReceipt(data)
	require.NoError(t, err)
	require.Equal(t, cbor.RawMessage(delegation), r.Extras[SealDelegationProofLabel])
	require.NotContains(t, r.Extras, SealPeakReceiptsLabel, "modelled labels are not duplicated into Extras")

	// The extras ride outside the signature: the receipt still verifies.
	_, err = VerifyCheckpointReceipt(store, &r, newES256Verifier(t, &key.PublicKey))
	require.NoError(t, err)
}
