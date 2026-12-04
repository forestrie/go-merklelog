package massifs

// Consumes the -01 receipt vectors (forestrie/protocol
// vectors/fixtures/mmr-profile-01.json): peak_receipts, the checkpoint that
// carries them, and inclusion_receipts. The copy under testdata/ is protocol
// commit a81bbd4's; a row this package cannot pass is a defect here, never a
// reason to edit the copy.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"math/big"
	"os"
	"testing"

	"github.com/forestrie/go-merklelog/mmr"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
)

const mmrProfile01VectorsSHA256 = "0fbe938d8c3b87b76b2b0cee1445021b198261b7d4d1f3045dddd88203af61fb"

type mp01File struct {
	Keys struct {
		Sealer struct {
			PrivateHex string `json:"private_hex"`
			PublicXHex string `json:"public_x_hex"`
			PublicYHex string `json:"public_y_hex"`
			KidHex     string `json:"kid_hex"`
		} `json:"sealer"`
	} `json:"keys"`
	Log struct {
		Entries []struct {
			MMRIndex      uint64 `json:"mmr_index"`
			TsLeafDataHex string `json:"ts_leaf_data_hex"`
		} `json:"entries"`
		Size        uint64   `json:"size"`
		NodesHex    []string `json:"nodes_hex"`
		Accumulator struct {
			PeakIndices []uint64 `json:"peak_indices"`
			PeaksHex    []string `json:"peaks_hex"`
		} `json:"accumulator"`
	} `json:"log"`
	Checkpoint struct {
		ReceiptHex string `json:"receipt_hex"`
	} `json:"checkpoint"`
	PeakReceipts []struct {
		Name       string `json:"name"`
		PeakIndex  uint64 `json:"peak_index"`
		PeakHex    string `json:"peak_hex"`
		ReceiptHex string `json:"receipt_hex"`
	} `json:"peak_receipts"`
	InclusionReceipts []struct {
		Name  string `json:"name"`
		Entry struct {
			EntryDigestHex string `json:"entry_digest_hex"`
		} `json:"entry"`
		ReceiptHex string `json:"receipt_hex"`
		Expect     struct {
			Result  string `json:"result"`
			PeakHex string `json:"peak_hex"`
			Reason  string `json:"reason"`
		} `json:"expect"`
	} `json:"inclusion_receipts"`
}

func mp01Load(t *testing.T) *mp01File {
	t.Helper()
	data, err := os.ReadFile("testdata/mmr-profile-01.json")
	require.NoError(t, err)
	sum := sha256.Sum256(data)
	require.Equal(t, mmrProfile01VectorsSHA256, hex.EncodeToString(sum[:]),
		"testdata copy differs from the protocol pin")
	var f mp01File
	require.NoError(t, json.Unmarshal(data, &f))
	return &f
}

func mp01SealerVerifier(t *testing.T, f *mp01File) cose.Verifier {
	t.Helper()
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(),
		X: new(big.Int).SetBytes(kat39Bytes(t, f.Keys.Sealer.PublicXHex)),
		Y: new(big.Int).SetBytes(kat39Bytes(t, f.Keys.Sealer.PublicYHex))}
	v, err := cose.NewVerifier(cose.AlgorithmES256, pub)
	require.NoError(t, err)
	return v
}

// Every inclusion_receipts row, verified as a Forestrie verifier does: the
// entry-digest is the caller's, the rest comes from the receipt.
func TestMMRProfile01InclusionReceipts(t *testing.T) {
	f := mp01Load(t)
	verifier := mp01SealerVerifier(t, f)
	require.NotEmpty(t, f.InclusionReceipts)

	reasons := map[string]error{
		"path_too_long":            ErrPathTooLong,
		"ts_leaf_data_unsupported": ErrTsLeafDataUnsupported,
		"receipt_malformed":        ErrReceiptMalformed,
		"vds_unsupported":          ErrVDSUnsupported,
		"signature_invalid":        ErrSealVerifyFailed,
		"signature_malleable":      ErrSignatureMalleable,
	}
	for _, row := range f.InclusionReceipts {
		t.Run(row.Name, func(t *testing.T) {
			got, err := VerifyInclusionReceipt(
				kat39Bytes(t, row.ReceiptHex), verifier, kat39Bytes(t, row.Entry.EntryDigestHex))
			switch row.Expect.Result {
			case "accept":
				require.NoError(t, err)
				require.Equal(t, row.Expect.PeakHex, hex.EncodeToString(got.Peak))
			case "reject":
				want, ok := reasons[row.Expect.Reason]
				require.True(t, ok, "unknown reason %s", row.Expect.Reason)
				require.ErrorIs(t, err, want)
				if row.Expect.Reason == "signature_invalid" {
					require.NotErrorIs(t, err, ErrSignatureMalleable)
				}
			default:
				t.Fatalf("unknown result %s", row.Expect.Result)
			}
		})
	}
}

// A path element that is not 32 bytes is receipt_malformed, short, long or
// empty alike; the proof is refused before any hash is taken over it.
func TestInclusionReceiptRefusesWrongLengthPathElements(t *testing.T) {
	f := mp01Load(t)
	verifier := mp01SealerVerifier(t, f)
	seen := 0
	for _, row := range f.InclusionReceipts {
		switch row.Name {
		case "reject/short-path-element", "reject/long-path-element", "reject/empty-path-element":
			seen++
			_, err := VerifyInclusionReceipt(
				kat39Bytes(t, row.ReceiptHex), verifier, kat39Bytes(t, row.Entry.EntryDigestHex))
			require.ErrorIs(t, err, ErrReceiptMalformed, row.Name)
		}
	}
	require.Equal(t, 3, seen)
}

// ADR-0045 section 5 negative control: a receipt that verifies under the
// sealer's key is refused under any other key, as a signature failure and not
// as a malleable one.
func TestMMRProfile01AcceptRowsFailUnderAnotherTrustKey(t *testing.T) {
	f := mp01Load(t)
	_, other := newES256Signer(t)
	seen := 0
	for _, row := range f.InclusionReceipts {
		if row.Expect.Result != "accept" {
			continue
		}
		seen++
		_, err := VerifyInclusionReceipt(
			kat39Bytes(t, row.ReceiptHex), other, kat39Bytes(t, row.Entry.EntryDigestHex))
		require.ErrorIs(t, err, ErrSealVerifyFailed, row.Name)
		require.NotErrorIs(t, err, ErrSignatureMalleable, row.Name)
	}
	require.NotZero(t, seen)
}

// The vectors' peak receipts verify as they are: an empty path, the peak as
// the node value, the signature over the peak; and the checkpoint carries
// them at -65931 in accumulator order.
func TestMMRProfile01PeakReceipts(t *testing.T) {
	f := mp01Load(t)
	verifier := mp01SealerVerifier(t, f)

	checkpoint, err := DecodeCheckpointReceipt(kat39Bytes(t, f.Checkpoint.ReceiptHex))
	require.NoError(t, err)
	require.Len(t, checkpoint.PeakReceipts, len(f.PeakReceipts))

	for i, row := range f.PeakReceipts {
		require.Equal(t, row.ReceiptHex, hex.EncodeToString(checkpoint.PeakReceipts[i]), row.Name)

		r, header, err := decodeForVerification(kat39Bytes(t, row.ReceiptHex))
		require.NoError(t, err, row.Name)
		require.Equal(t, row.PeakIndex, r.Proofs[0].Index, row.Name)
		require.Empty(t, r.Proofs[0].InclusionPath, row.Name)
		peak, err := verifyInclusionPath(r, header, kat39Bytes(t, row.PeakHex), verifier)
		require.NoError(t, err, row.Name)
		require.Equal(t, row.PeakHex, hex.EncodeToString(peak), row.Name)
	}
}

// Composed as a sealer composes them (sealPeakReceipts), the carried peak
// receipts are the vectors': every byte but the signature (which a fresh key
// and a hedged ECDSA make differ), so each peak's node index, the leaf peak's
// ts-leaf-data and the protected header are what -01 and ADR-0072 D9 fix.
func TestSignedPeakReceiptsMatchTheVectors(t *testing.T) {
	f := mp01Load(t)
	store := &memNodes{}
	for _, h := range f.Log.NodesHex {
		store.nodes = append(store.nodes, kat39Bytes(t, h))
	}
	accumulator, err := mmr.PeakHashes(store, f.Log.Size-1)
	require.NoError(t, err)
	proof, err := BuildConsistencyProof(store, 0, f.Log.Size)
	require.NoError(t, err)

	signer, verifier := newES256Signer(t)
	last := f.Log.Entries[len(f.Log.Entries)-1]
	data, err := SignCheckpointReceipt(signer, proof, accumulator, WithPeakReceipts(sealPeakReceipts(
		t, signer, kat39Bytes(t, f.Keys.Sealer.KidHex), f.Log.Size, accumulator,
		kat39Bytes(t, last.TsLeafDataHex))))
	require.NoError(t, err)
	checkpoint, err := DecodeCheckpointReceipt(data)
	require.NoError(t, err)
	require.Len(t, checkpoint.PeakReceipts, len(f.PeakReceipts))

	for i, row := range f.PeakReceipts {
		want, err := DecodeInclusionReceipt(kat39Bytes(t, row.ReceiptHex))
		require.NoError(t, err)
		got, header, err := decodeForVerification(checkpoint.PeakReceipts[i])
		require.NoError(t, err, row.Name)
		require.Equal(t, want.ProtectedHeader, got.ProtectedHeader, row.Name)
		require.Equal(t, want.Proofs, got.Proofs, row.Name)
		_, err = verifyInclusionPath(got, header, accumulator[i], verifier)
		require.NoError(t, err, row.Name)
	}
}

// SignPeakReceipts signs every peak it is given and attaches no proof: the
// signature covers only the protected header and the detached peak, so the
// issuer decodes each receipt, sets its proof (D9's empty-path proof, or any
// minted one) and re-encodes it.
func TestSignPeakReceiptsSignsEachPeakAndAttachesNoProof(t *testing.T) {
	store, sizes := newFixtureMMR(t, 3) // MMR(4): an interior peak and a leaf peak
	accumulator, err := mmr.PeakHashes(store, sizes[2]-1)
	require.NoError(t, err)
	signer, verifier := newES256Signer(t)

	receipts, err := SignPeakReceipts(signer, []byte("kid"), accumulator)
	require.NoError(t, err)
	require.Len(t, receipts, len(accumulator))
	// {1: -7, 4: 'kid', 395: 3}
	protected := []byte{0xa3, 0x01, 0x26, 0x04, 0x43, 'k', 'i', 'd', 0x19, 0x01, 0x8b, 0x03}
	positions := mmr.Peaks(sizes[2] - 1)
	for i, encoded := range receipts {
		// d2 84 <protected> a0 f6 <signature>: an empty unprotected header.
		at := 2 + 1 + len(protected)
		require.Equal(t, []byte{0xa0, 0xf6}, encoded[at:at+2], i)
		r, err := DecodeInclusionReceipt(encoded)
		require.NoError(t, err, i)
		require.Equal(t, protected, r.ProtectedHeader, i)
		require.Empty(t, r.Proofs, i)
		require.Empty(t, r.Extras, i)
		_, _, err = decodeForVerification(encoded)
		require.ErrorIs(t, err, ErrReceiptMalformed, "a receipt with no proof does not verify")

		proof := MMRiverInclusionProof{Index: positions[i], InclusionPath: [][]byte{}}
		if mmr.IndexHeight(positions[i]) == 0 {
			proof.TsLeafData = NewTsLeafData(1)
		}
		r.Proofs = []MMRiverInclusionProof{proof}
		completed, err := EncodeInclusionReceipt(r)
		require.NoError(t, err)
		got, header, err := decodeForVerification(completed)
		require.NoError(t, err, i)
		_, err = verifyInclusionPath(got, header, accumulator[i], verifier)
		require.NoError(t, err, i)
	}
}

// The draft's receipt carries one or more proofs (inclusion-proofs = [+
// inclusion-proof]), and a signed peak waiting for its proof carries none, so
// the codec carries any number and re-encodes each byte for byte. Several are
// in increasing order of position (ADR-0072 D10.3), and an empty proofs array
// is not the draft's form. Only a Forestrie verifier requires exactly one.
func TestInclusionReceiptCarriesAnyNumberOfProofs(t *testing.T) {
	f := mp01Load(t)
	verifier := mp01SealerVerifier(t, f)
	// {1: -7, 395: 3}
	protected := []byte{0xa2, 0x01, 0x26, 0x19, 0x01, 0x8b, 0x03}
	signature := make([]byte, 64)
	leaf0 := MMRiverInclusionProof{Index: 0, InclusionPath: [][]byte{}, TsLeafData: NewTsLeafData(1)}
	leaf1 := MMRiverInclusionProof{Index: 1, InclusionPath: [][]byte{}, TsLeafData: NewTsLeafData(2)}

	for name, proofs := range map[string][]MMRiverInclusionProof{
		"no proof":   nil,
		"one proof":  {leaf0},
		"two proofs": {leaf0, leaf1},
	} {
		encoded, err := EncodeInclusionReceipt(InclusionReceipt{
			ProtectedHeader: protected, Proofs: proofs, Signature: signature})
		require.NoError(t, err, name)
		r, err := DecodeInclusionReceipt(encoded)
		require.NoError(t, err, name)
		require.Equal(t, proofs, r.Proofs, name)
		again, err := EncodeInclusionReceipt(r)
		require.NoError(t, err, name)
		require.Equal(t, encoded, again, name)
		if len(proofs) != 1 {
			_, err = VerifyInclusionReceipt(encoded, verifier, make([]byte, 32))
			require.ErrorIs(t, err, ErrReceiptMalformed, name)
		}
	}

	_, err := EncodeInclusionReceipt(InclusionReceipt{
		ProtectedHeader: protected, Proofs: []MMRiverInclusionProof{leaf1, leaf0}, Signature: signature})
	require.ErrorIs(t, err, ErrReceiptMalformed, "the encoder writes proofs in increasing order only")

	p0, err := EncodeInclusionProof(leaf0)
	require.NoError(t, err)
	p1, err := EncodeInclusionProof(leaf1)
	require.NoError(t, err)
	build := func(proofs [][]byte) []byte {
		encoded, err := canonicalReceiptCBOR.Marshal(cbor.Tag{Number: 18, Content: []any{
			protected,
			map[int64]any{checkpointLabelVDP: map[int64]any{checkpointKeyInclusionProof: proofs}},
			nil,
			signature,
		}})
		require.NoError(t, err)
		return encoded
	}
	for name, encoded := range map[string][]byte{
		"proofs out of order":   build([][]byte{p1, p0}),
		"one index twice":       build([][]byte{p0, p0}),
		"an empty proofs array": build([][]byte{}),
	} {
		_, err := DecodeInclusionReceipt(encoded)
		require.ErrorIs(t, err, ErrReceiptMalformed, name)
	}
}

// WithPeakReceipts carries the issuer's receipts verbatim, in the order
// given, under SealPeakReceiptsLabel.
func TestWithPeakReceiptsCarriesTheReceiptsVerbatim(t *testing.T) {
	store, sizes := newFixtureMMR(t, 3)
	proof, err := BuildConsistencyProof(store, 0, sizes[2])
	require.NoError(t, err)
	accumulator, err := mmr.PeakHashes(store, sizes[2]-1)
	require.NoError(t, err)
	signer, _ := newES256Signer(t)

	carried := sealPeakReceipts(t, signer, nil, sizes[2], accumulator, NewTsLeafData(1))
	data, err := SignCheckpointReceipt(signer, proof, accumulator, WithPeakReceipts(carried))
	require.NoError(t, err)
	checkpoint, err := DecodeCheckpointReceipt(data)
	require.NoError(t, err)
	require.Equal(t, carried, checkpoint.PeakReceipts)
}

func TestInclusionProofEncoding(t *testing.T) {
	node := func(b byte) []byte { return append(make([]byte, 31), b) }

	t.Run("a leaf carries ts-leaf-data after its path", func(t *testing.T) {
		p := MMRiverInclusionProof{
			Index: 3, InclusionPath: [][]byte{node(1), node(2)}, TsLeafData: NewTsLeafData(7)}
		enc, err := EncodeInclusionProof(p)
		require.NoError(t, err)
		got, err := DecodeInclusionProof(enc)
		require.NoError(t, err)
		require.Equal(t, p, got)
	})

	t.Run("ts-leaf-data is omitted when empty, and an empty path is an array", func(t *testing.T) {
		enc, err := EncodeInclusionProof(MMRiverInclusionProof{Index: 6})
		require.NoError(t, err)
		// bstr(3) of [6, []]
		require.Equal(t, "43820680", hex.EncodeToString(enc))
		got, err := DecodeInclusionProof(enc)
		require.NoError(t, err)
		require.Equal(t, uint64(6), got.Index)
		require.Empty(t, got.InclusionPath)
		require.Empty(t, got.TsLeafData)
	})

	t.Run("decoding is strict", func(t *testing.T) {
		for name, enc := range map[string]string{
			"the -00 map form":                  "45a201060280",
			"an empty ts-leaf-data written out": "4483068040",
			"a non-shortest index":              "4482180680",
			"a null path":                       "438206f6",
			"a path of integers":                "4482068101",
			"ts-leaf-data that is not a bstr":   "4483068001",
			"trailing bytes after the proof":    "4382068000",
			"not a byte string":                 "820680",
		} {
			raw, err := hex.DecodeString(enc)
			require.NoError(t, err, name)
			_, err = DecodeInclusionProof(raw)
			require.ErrorIs(t, err, ErrReceiptMalformed, name)
		}
	})
}

// The outer envelope is held to the same deterministic form as the maps and
// the proof (ADR-0072 D6.1): a tag other than exactly 18 in its shortest form,
// and non-shortest heads on the array and the byte strings, are refused.
func TestDecodeInclusionReceiptRefusesNonDeterministicEnvelope(t *testing.T) {
	valid, err := EncodeInclusionReceipt(InclusionReceipt{
		ProtectedHeader: []byte{0xa1, 0x01, 0x26},
		Proofs:          []MMRiverInclusionProof{{Index: 0, TsLeafData: NewTsLeafData(1)}},
		Signature:       []byte{1, 2, 3, 4},
	})
	require.NoError(t, err)
	_, err = DecodeInclusionReceipt(valid)
	require.NoError(t, err)

	// valid is d2 84 43 <3 bytes> <map> f6 44 <4 bytes>
	require.Equal(t, byte(0xd2), valid[0])
	require.Equal(t, byte(0x84), valid[1])
	require.Equal(t, byte(0x43), valid[2])
	sigHead := len(valid) - 5
	require.Equal(t, byte(0x44), valid[sigHead])

	splice := func(at int, replace int, with ...byte) []byte {
		out := append([]byte{}, valid[:at]...)
		out = append(out, with...)
		return append(out, valid[at+replace:]...)
	}
	// An extra unprotected value and the verifiable-proofs map are held to
	// the same form: the values are carried as raw bytes, so the maps'
	// own re-encoding does not reach inside them.
	withExtra, err := EncodeInclusionReceipt(InclusionReceipt{
		ProtectedHeader: []byte{0xa1, 0x01, 0x26},
		Proofs:          []MMRiverInclusionProof{{Index: 0, TsLeafData: NewTsLeafData(1)}},
		Signature:       []byte{1, 2, 3, 4},
		Extras:          map[int64]cbor.RawMessage{1000: {0x41, 0xaa}},
	})
	require.NoError(t, err)
	extraAt := bytes.Index(withExtra, []byte{0x19, 0x03, 0xe8, 0x41, 0xaa})
	require.Positive(t, extraAt)
	nonShortestExtra := append(append(append([]byte{}, withExtra[:extraAt+3]...),
		0x58, 0x01, 0xaa), withExtra[extraAt+5:]...)

	_, err = EncodeInclusionReceipt(InclusionReceipt{
		ProtectedHeader: []byte{0xa1, 0x01, 0x26},
		Proofs:          []MMRiverInclusionProof{{Index: 0, TsLeafData: NewTsLeafData(1)}},
		Signature:       []byte{1, 2, 3, 4},
		Extras:          map[int64]cbor.RawMessage{1000: {0x58, 0x01, 0xaa}},
	})
	require.Error(t, err, "the encoder must not emit a non-shortest extra value")

	proofEnc, err := EncodeInclusionProof(MMRiverInclusionProof{Index: 0, TsLeafData: NewTsLeafData(1)})
	require.NoError(t, err)
	proofsArr, err := canonicalReceiptCBOR.Marshal([]cbor.RawMessage{proofEnc})
	require.NoError(t, err)
	vpExtraKey, err := canonicalReceiptCBOR.Marshal(map[int64]cbor.RawMessage{
		-1: proofsArr, -2: {0x01}})
	require.NoError(t, err)
	extraKeyReceipt, err := canonicalReceiptCBOR.Marshal(cbor.Tag{Number: 18, Content: []any{
		[]byte{0xa1, 0x01, 0x26},
		map[int64]cbor.RawMessage{396: vpExtraKey},
		nil, []byte{1, 2, 3, 4}}})
	require.NoError(t, err)

	for name, enc := range map[string][]byte{
		"a truncated receipt":             valid[:len(valid)-1],
		"a non-shortest extra value":      nonShortestExtra,
		"an extra verifiable-proofs key":  extraKeyReceipt,
		"a non-shortest tag head":         splice(0, 1, 0xd8, 0x12),
		"a tag other than 18":             splice(0, 1, 0xd3),
		"a non-shortest outer array head": splice(1, 1, 0x98, 0x04),
		"a non-shortest protected head":   splice(2, 1, 0x58, 0x03),
		"a non-shortest signature head":   splice(sigHead, 1, 0x58, 0x04),
	} {
		_, err := DecodeInclusionReceipt(enc)
		require.ErrorIs(t, err, ErrReceiptMalformed, name)
	}
}

// ts-leaf-data is present exactly for a leaf (ADR-0072 D10.1), so on an
// interior node's proof it is receipt_malformed, whatever its shape, before
// any hash is taken. The reference verifier refuses it the same way.
func TestVerifyInclusionReceiptRefusesTsLeafDataOnAnInteriorNode(t *testing.T) {
	f := mp01Load(t)
	verifier := mp01SealerVerifier(t, f)
	// {1: -7, 395: 3}
	protected := []byte{0xa2, 0x01, 0x26, 0x19, 0x01, 0x8b, 0x03}
	for name, tsLeafData := range map[string][]byte{
		"well formed": NewTsLeafData(1),
		"wrong shape": {0x02},
	} {
		receipt, err := EncodeInclusionReceipt(InclusionReceipt{
			ProtectedHeader: protected,
			Proofs:          []MMRiverInclusionProof{{Index: 2, TsLeafData: tsLeafData}},
			Signature:       make([]byte, 64),
		})
		require.NoError(t, err, name)
		_, err = VerifyInclusionReceipt(receipt, verifier, make([]byte, 32))
		require.ErrorIs(t, err, ErrReceiptMalformed, name)
		require.NotErrorIs(t, err, ErrTsLeafDataUnsupported, name)
	}
}

// A present but empty ts-leaf-data (the empty byte string, 0x40) is not
// absent: -01 section 5 omits an empty ts-leaf-data so that a proof has one
// encoding, so a present empty one is refused
// as receipt_malformed at decode, before any ts-leaf-data rule, at an interior
// index and at a leaf alike. EncodeInclusionReceipt cannot write it, so the
// proof is built by hand.
func TestVerifyInclusionReceiptRefusesAnEmptyTsLeafData(t *testing.T) {
	f := mp01Load(t)
	verifier := mp01SealerVerifier(t, f)
	// {1: -7, 395: 3}
	protected := []byte{0xa2, 0x01, 0x26, 0x19, 0x01, 0x8b, 0x03}
	for name, proof := range map[string][]byte{
		"interior index 2": {0x83, 0x02, 0x80, 0x40}, // [2, [], empty bstr]
		"leaf index 0":     {0x83, 0x00, 0x80, 0x40}, // [0, [], empty bstr]
	} {
		receipt, err := canonicalReceiptCBOR.Marshal(cbor.Tag{Number: 18, Content: []any{
			protected,
			map[int64]any{checkpointLabelVDP: map[int64]any{checkpointKeyInclusionProof: [][]byte{proof}}},
			nil,
			make([]byte, 64),
		}})
		require.NoError(t, err, name)
		_, err = VerifyInclusionReceipt(receipt, verifier, make([]byte, 32))
		require.ErrorIs(t, err, ErrReceiptMalformed, name)
		require.NotErrorIs(t, err, ErrTsLeafDataUnsupported, name)
	}
}

// V35: the index 2^64-1 is path_too_long, not a leaf-index or signature
// refusal.
func TestVerifyInclusionReceiptRefusesTheMaximumIndexAsPathTooLong(t *testing.T) {
	f := mp01Load(t)
	verifier := mp01SealerVerifier(t, f)
	protected := []byte{0xa2, 0x01, 0x26, 0x19, 0x01, 0x8b, 0x03}
	receipt, err := EncodeInclusionReceipt(InclusionReceipt{
		ProtectedHeader: protected,
		Proofs:          []MMRiverInclusionProof{{Index: math.MaxUint64, TsLeafData: NewTsLeafData(1)}},
		Signature:       make([]byte, 64),
	})
	require.NoError(t, err)
	_, err = VerifyInclusionReceipt(receipt, verifier, make([]byte, 32))
	require.ErrorIs(t, err, ErrPathTooLong)
}

func TestVerifyInclusionReceiptRequiresAVerifier(t *testing.T) {
	_, err := VerifyInclusionReceipt(nil, nil, make([]byte, 32))
	require.ErrorIs(t, err, ErrVerifierRequired)
}
