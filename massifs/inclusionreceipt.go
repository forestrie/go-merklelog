package massifs

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/forestrie/go-merklelog/mmr"
	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

// draft-ietf-scitt-receipts-mmr-profile-01 receipts of inclusion, as protocol
// ADR-0072 D9 and D10 fix them for Forestrie:
//
//	COSE_Sign1<
//	  protected:   { 1: alg, ? 4: kid, 395: 3 },
//	  unprotected: { 396: { -1: [ bstr .cbor [ index, [ *bstr ], ? ts-leaf-data ] ] } },
//	  payload:     nil >                        ; detached: the peak
//
// The one array element is the receipt's only inclusion proof (D10.3).

const (
	// checkpointKeyInclusionProof is the verifiable-proofs map key under which
	// a receipt of inclusion carries its proofs (draft: inclusion-proof).
	checkpointKeyInclusionProof int64 = -1

	// checkpointLabelDelegationCertificate is the unprotected label of the
	// delegation certificate (spec checkpoints-and-receipts section 1.4),
	// which a minted receipt copies from its checkpoint.
	checkpointLabelDelegationCertificate int64 = 1000

	// tsLeafDataVersion and tsLeafDataLen fix Forestrie's ts-leaf-data:
	// 0x01 followed by the idtimestamp, 8 bytes big-endian (ADR-0072 D1).
	tsLeafDataVersion byte = 0x01
	tsLeafDataLen          = 9
)

var (
	// ErrReceiptMalformed is returned for a receipt of inclusion that is not
	// the form D10 fixes: an attached payload, not exactly one proof, the -00
	// map-form proof, a path that is not an array of 32-byte elements,
	// ts-leaf-data on an interior node's proof (D10.1: it is present exactly
	// for a leaf), or any encoding that is not deterministic. The stable
	// reason is receipt_malformed.
	ErrReceiptMalformed = errors.New("the inclusion receipt is malformed")
	// ErrTsLeafDataUnsupported is returned when a leaf's ts-leaf-data is
	// absent or is not 0x01 followed by 8 bytes (ADR-0072 D1, spec section
	// 4). The stable reason is ts_leaf_data_unsupported.
	ErrTsLeafDataUnsupported = errors.New("ts-leaf-data is not 0x01 followed by an 8 byte idtimestamp")
	// ErrPathTooLong is returned when an inclusion path is longer than the 62
	// bound allows (ADR-0072 D10.4). The stable reason is path_too_long.
	ErrPathTooLong = mmr.ErrPathTooLong
	// ErrSignatureMalleable is returned for an ES256 signature in its high-s
	// form, which verifies as ECDSA and is refused so a relayer cannot append
	// a receipt's twin. It is also an ErrSealVerifyFailed. The stable reason
	// is signature_malleable.
	ErrSignatureMalleable = errors.New("the signature is the high-s form")
)

// MMRiverInclusionProof is one inclusion proof of a receipt of inclusion:
// the node at Index, the path from it to a peak, and, for a leaf, its
// ts-leaf-data. It encodes as `bstr .cbor [index, inclusion-path, ?
// ts-leaf-data]`; TsLeafData is omitted when empty, as it is for an interior
// node.
type MMRiverInclusionProof struct {
	Index         uint64
	InclusionPath [][]byte
	TsLeafData    []byte
}

// InclusionReceipt is a decoded receipt of inclusion: the protected header
// bytes as signed, its proofs, and the signature over the peak.
type InclusionReceipt struct {
	ProtectedHeader []byte
	// Proofs are the receipt's inclusion proofs, in increasing order of
	// position (ADR-0072 D10.3). The draft's receipt carries one or more; a
	// signed peak waiting for its proof (SignPeakReceipts) carries none, and
	// is encoded without the verifiable-proofs label (396). They ride outside
	// the signature, so a holder sets or replaces them and re-encodes. A
	// Forestrie verifier requires exactly one (D10.3).
	Proofs    []MMRiverInclusionProof
	Signature []byte
	// Extras are the unprotected header labels other than the
	// verifiable-proofs label (396), as encoded values: the label-1000
	// delegation certificate of a delegated sealer rides here. Encoding
	// writes them beside 396, and refuses 396 itself.
	Extras map[int64]cbor.RawMessage
}

// NewTsLeafData returns the ts-leaf-data of a leaf with the idtimestamp.
func NewTsLeafData(idtimestamp uint64) []byte {
	out := make([]byte, tsLeafDataLen)
	out[0] = tsLeafDataVersion
	binary.BigEndian.PutUint64(out[1:], idtimestamp)
	return out
}

// IDTimestampFromTsLeafData reads the idtimestamp from ts-leaf-data, strictly:
// exactly 0x01 followed by 8 bytes, else ErrTsLeafDataUnsupported.
func IDTimestampFromTsLeafData(tsLeafData []byte) (uint64, error) {
	if len(tsLeafData) != tsLeafDataLen || tsLeafData[0] != tsLeafDataVersion {
		return 0, fmt.Errorf("%w: %d bytes", ErrTsLeafDataUnsupported, len(tsLeafData))
	}
	return binary.BigEndian.Uint64(tsLeafData[1:]), nil
}

// EncodeInclusionProof encodes the proof as `bstr .cbor [index, path, ?
// ts-leaf-data]`.
func EncodeInclusionProof(p MMRiverInclusionProof) ([]byte, error) {
	path := p.InclusionPath
	if path == nil {
		// fxamacker writes a nil slice as null, which the draft's CDDL has no
		// place for (GML15-F3).
		path = [][]byte{}
	}
	fields := []any{p.Index, path}
	if len(p.TsLeafData) > 0 {
		fields = append(fields, p.TsLeafData)
	}
	inner, err := canonicalReceiptCBOR.Marshal(fields)
	if err != nil {
		return nil, fmt.Errorf("encode inclusion proof array: %w", err)
	}
	bstr, err := canonicalReceiptCBOR.Marshal(inner)
	if err != nil {
		return nil, fmt.Errorf("wrap inclusion proof bstr: %w", err)
	}
	return bstr, nil
}

// DecodeInclusionProof reverses EncodeInclusionProof, strictly: the bytes must
// be exactly what the encoder writes for what they say, so a non-shortest
// head, a null path, a path element that is not a byte string, or an empty
// ts-leaf-data written out are all ErrReceiptMalformed. It does not read the
// ts-leaf-data: that is the verifier's (D1).
func DecodeInclusionProof(bstr []byte) (MMRiverInclusionProof, error) {
	proof, err := decodeInclusionProof(bstr)
	if err != nil {
		return MMRiverInclusionProof{}, fmt.Errorf("%w: inclusion proof: %w", ErrReceiptMalformed, err)
	}
	return proof, nil
}

func decodeInclusionProof(bstr []byte) (MMRiverInclusionProof, error) {
	var zero MMRiverInclusionProof
	if m, ok := cborMajorType(bstr); !ok || m != cborMajorByteString {
		return zero, errors.New("not a byte string")
	}
	var inner []byte
	if err := receiptDecMode.Unmarshal(bstr, &inner); err != nil {
		return zero, err
	}
	if m, ok := cborMajorType(inner); !ok || m != cborMajorArray {
		return zero, errors.New("the proof is not an array (the -00 map form is retired)")
	}
	var fields []cbor.RawMessage
	if err := receiptDecMode.Unmarshal(inner, &fields); err != nil {
		return zero, err
	}
	if len(fields) != 2 && len(fields) != 3 {
		return zero, fmt.Errorf("the proof has %d elements, want 2 or 3", len(fields))
	}
	var proof MMRiverInclusionProof
	if m, _ := cborMajorType(fields[0]); m != 0 {
		return zero, errors.New("the index is not an unsigned integer")
	}
	if err := receiptDecMode.Unmarshal(fields[0], &proof.Index); err != nil {
		return zero, err
	}
	if m, _ := cborMajorType(fields[1]); m != cborMajorArray {
		return zero, errors.New("the path is not an array")
	}
	var elements []cbor.RawMessage
	if err := receiptDecMode.Unmarshal(fields[1], &elements); err != nil {
		return zero, err
	}
	proof.InclusionPath = make([][]byte, len(elements))
	for i, e := range elements {
		if m, _ := cborMajorType(e); m != cborMajorByteString {
			return zero, fmt.Errorf("path element %d is not a byte string", i)
		}
		if err := receiptDecMode.Unmarshal(e, &proof.InclusionPath[i]); err != nil {
			return zero, err
		}
	}
	if len(fields) == 3 {
		if m, _ := cborMajorType(fields[2]); m != cborMajorByteString {
			return zero, errors.New("ts-leaf-data is not a byte string")
		}
		if err := receiptDecMode.Unmarshal(fields[2], &proof.TsLeafData); err != nil {
			return zero, err
		}
	}
	// Shortest-form heads and the omitted empty ts-leaf-data have no decode
	// option: re-encode and compare, as DecodeConsistencyProof does.
	again, err := EncodeInclusionProof(proof)
	if err != nil {
		return zero, err
	}
	if !bytes.Equal(again, bstr) {
		return zero, errors.New("not canonically encoded")
	}
	return proof, nil
}

// EncodeInclusionReceipt encodes a receipt of inclusion: a tagged COSE_Sign1
// with its proofs in the unprotected header and a nil, detached payload.
// protectedHeader is the already encoded protected header, carried verbatim.
// r.Extras are merged into the unprotected header beside the proofs. With no
// proofs, the verifiable-proofs label (396) is omitted. Several proofs must be
// in increasing order of position (ADR-0072 D10.3), else ErrReceiptMalformed.
func EncodeInclusionReceipt(r InclusionReceipt) ([]byte, error) {
	if err := requireIncreasingProofs(r.Proofs); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrReceiptMalformed, err)
	}
	unprotected := map[int64]cbor.RawMessage{}
	for label, value := range r.Extras {
		if label == checkpointLabelVDP {
			return nil, fmt.Errorf("extra unprotected label %d is the verifiable-proofs label", label)
		}
		if err := requireDeterministicItem(value); err != nil {
			return nil, fmt.Errorf("extra unprotected label %d: %w", label, err)
		}
		unprotected[label] = value
	}
	if len(r.Proofs) > 0 {
		encoded := make([]cbor.RawMessage, len(r.Proofs))
		for i, p := range r.Proofs {
			var err error
			if encoded[i], err = EncodeInclusionProof(p); err != nil {
				return nil, err
			}
		}
		proofs, err := canonicalReceiptCBOR.Marshal(encoded)
		if err != nil {
			return nil, fmt.Errorf("encode inclusion proofs array: %w", err)
		}
		verifiableProofs, err := canonicalReceiptCBOR.Marshal(
			map[int64]cbor.RawMessage{checkpointKeyInclusionProof: proofs})
		if err != nil {
			return nil, fmt.Errorf("encode verifiable-proofs: %w", err)
		}
		unprotected[checkpointLabelVDP] = verifiableProofs
	}
	sign1 := []any{r.ProtectedHeader, unprotected, nil, r.Signature}
	out, err := canonicalReceiptCBOR.Marshal(cbor.Tag{Number: 18, Content: sign1})
	if err != nil {
		return nil, fmt.Errorf("encode inclusion receipt: %w", err)
	}
	return out, nil
}

// DecodeInclusionReceipt decodes a receipt of inclusion, strictly (ADR-0072
// D6, D10): deterministic encodings throughout and a nil payload (an attached
// one is refused). It decodes any number of proofs, as the draft permits
// several and a signed peak waiting for its proof has none, so that a holder
// can set them and re-encode: none when the verifiable-proofs label (396) is
// absent, else one or more, in increasing order of position (D10.3). Every
// refusal is ErrReceiptMalformed. It does not read the protected header or
// the proofs' ts-leaf-data, and does not require exactly one proof;
// verification does.
func DecodeInclusionReceipt(data []byte) (InclusionReceipt, error) {
	r, err := decodeInclusionReceipt(data)
	if err != nil {
		if errors.Is(err, ErrReceiptMalformed) {
			return InclusionReceipt{}, err
		}
		return InclusionReceipt{}, fmt.Errorf("%w: %w", ErrReceiptMalformed, err)
	}
	return r, nil
}

func decodeInclusionReceipt(data []byte) (InclusionReceipt, error) {
	var zero InclusionReceipt
	if m, _ := cborMajorType(data); m == cborMajorTag && data[0] != coseSign1Tag {
		// Only tag 18 in its shortest form; fxamacker would strip any other
		// tag it does not know on the untagged path below.
		return zero, errors.New("the tag is not exactly COSE_Sign1 (18)")
	}
	if len(data) > 0 && data[0] == coseSign1Tag {
		var tag cbor.RawTag
		if err := receiptDecMode.Unmarshal(data, &tag); err != nil {
			return zero, err
		}
		data = tag.Content
	}
	var arr []cbor.RawMessage
	if err := receiptDecMode.Unmarshal(data, &arr); err != nil {
		return zero, err
	}
	if len(arr) != 4 {
		return zero, fmt.Errorf("COSE Sign1 must have 4 elements, got %d", len(arr))
	}
	// The array head and the byte-string heads have no decode option for
	// shortest form: re-encode and compare, as the maps are.
	if canonical, err := canonicalReceiptCBOR.Marshal(arr); err != nil {
		return zero, err
	} else if !bytes.Equal(canonical, data) {
		return zero, errors.New("the COSE Sign1 array is not canonically encoded")
	}
	var r InclusionReceipt
	if m, _ := cborMajorType(arr[0]); m != cborMajorByteString {
		return zero, errors.New("the protected header is not a byte string")
	}
	if err := receiptDecMode.Unmarshal(arr[0], &r.ProtectedHeader); err != nil {
		return zero, err
	}
	if canonical, err := canonicalReceiptCBOR.Marshal(r.ProtectedHeader); err != nil {
		return zero, err
	} else if !bytes.Equal(canonical, arr[0]) {
		return zero, errors.New("the protected header is not canonically encoded")
	}
	if !bytes.Equal(arr[2], []byte{0xf6}) {
		return zero, errors.New("the payload is not nil: it is always detached")
	}
	if m, _ := cborMajorType(arr[3]); m != cborMajorByteString {
		return zero, errors.New("the signature is not a byte string")
	}
	if err := receiptDecMode.Unmarshal(arr[3], &r.Signature); err != nil {
		return zero, err
	}
	if canonical, err := canonicalReceiptCBOR.Marshal(r.Signature); err != nil {
		return zero, err
	} else if !bytes.Equal(canonical, arr[3]) {
		return zero, errors.New("the signature is not canonically encoded")
	}

	if m, _ := cborMajorType(arr[1]); m != 5 {
		return zero, errors.New("the unprotected header is not a map")
	}
	vp, err := decodeCanonicalIntMap(arr[1], "unprotected header")
	if err != nil {
		return zero, err
	}
	for label, value := range vp {
		if label == checkpointLabelVDP {
			continue
		}
		if err := requireDeterministicItem(value); err != nil {
			return zero, fmt.Errorf("unprotected label %d: %w", label, err)
		}
		if r.Extras == nil {
			r.Extras = map[int64]cbor.RawMessage{}
		}
		r.Extras[label] = value
	}
	vpRaw, ok := vp[checkpointLabelVDP]
	if !ok {
		// A signed peak waiting for its proof (SignPeakReceipts).
		return r, nil
	}
	if m, _ := cborMajorType(vpRaw); m != 5 {
		return zero, errors.New("verifiable-proofs is not a map")
	}
	proofs, err := decodeCanonicalIntMap(vpRaw, "verifiable-proofs")
	if err != nil {
		return zero, err
	}
	if len(proofs) != 1 {
		return zero, errors.New("verifiable-proofs has a key other than the inclusion proof")
	}
	raw, ok := proofs[checkpointKeyInclusionProof]
	if !ok {
		return zero, fmt.Errorf("verifiable-proofs has no inclusion proof (key %d)", checkpointKeyInclusionProof)
	}
	if m, _ := cborMajorType(raw); m != cborMajorArray {
		return zero, errors.New("inclusion proofs are not an array")
	}
	var encoded []cbor.RawMessage
	if err := receiptDecMode.Unmarshal(raw, &encoded); err != nil {
		return zero, err
	}
	if len(encoded) == 0 {
		return zero, errors.New("the inclusion proofs array is empty: the draft requires one or more")
	}
	if canonical, err := canonicalReceiptCBOR.Marshal(encoded); err != nil {
		return zero, err
	} else if !bytes.Equal(canonical, raw) {
		return zero, errors.New("inclusion proofs are not canonically encoded")
	}
	r.Proofs = make([]MMRiverInclusionProof, len(encoded))
	for i, e := range encoded {
		if r.Proofs[i], err = DecodeInclusionProof(e); err != nil {
			return zero, fmt.Errorf("inclusion proof %d: %w", i, err)
		}
	}
	if err := requireIncreasingProofs(r.Proofs); err != nil {
		return zero, err
	}
	return r, nil
}

// requireIncreasingProofs requires several proofs to be in strictly
// increasing order of position, as the generic primitives accept them
// (ADR-0072 D10.3), so that a set of proofs has one encoding.
func requireIncreasingProofs(proofs []MMRiverInclusionProof) error {
	for i := 1; i < len(proofs); i++ {
		if proofs[i].Index <= proofs[i-1].Index {
			return fmt.Errorf("inclusion proof %d (index %d) does not follow index %d",
				i, proofs[i].Index, proofs[i-1].Index)
		}
	}
	return nil
}

// requireDeterministicItem requires v to be exactly one CBOR item in the
// deterministic form (ADR-0072 D6.1). Raw values are written back verbatim, so
// nothing else checks inside them. This is the envelope's rule, which ADR-0075
// D4 leaves strict; the protected header walker no longer applies it.
func requireDeterministicItem(v []byte) error {
	w := deterministicWalker{b: v}
	if f := w.skipItem(0); f != nil {
		return f
	}
	if w.pos != len(v) {
		return errors.New("trailing bytes after the item")
	}
	return nil
}

// decodeCanonicalIntMap decodes a map with integer keys and requires its
// bytes to be what the deterministic encoder writes for it.
func decodeCanonicalIntMap(raw cbor.RawMessage, what string) (map[int64]cbor.RawMessage, error) {
	var m map[int64]cbor.RawMessage
	if err := receiptDecMode.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("decode %s: %w", what, err)
	}
	canonical, err := canonicalReceiptCBOR.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("re-encode %s: %w", what, err)
	}
	if !bytes.Equal(canonical, raw) {
		return nil, fmt.Errorf("%s is not canonically encoded", what)
	}
	return m, nil
}

// VerifiedInclusion is what a verified receipt of inclusion establishes about
// its entry.
type VerifiedInclusion struct {
	// MMRIndex is the node index the leaf is stored at.
	MMRIndex uint64
	// IDTimestamp is read from the proof's ts-leaf-data (ADR-0072 D1); the
	// caller never supplies it.
	IDTimestamp uint64
	// Peak is the accumulator peak the proof reaches and the signature covers.
	Peak []byte
}

// VerifyInclusionReceipt verifies a -01 receipt of inclusion for an entry.
//
// The caller supplies the entry-digest, computed from the entry it holds,
// never read from the receipt (ADR-0072 D10.5). The leaf is rebuilt from it
// and the proof's own index and ts-leaf-data with mmr.LeafValue, the one path
// is walked with mmr.IncludedRootChecked, and the signature is checked over
// the peak it reaches. No check is made of where the path ends: every -01
// node value commits its position, so matching a signed peak pins it (V35).
//
// A refusal wraps one of: ErrReceiptMalformed (also for a path element that
// is not 32 bytes), ErrProtectedHeaderInvalid, ErrVDSUnsupported,
// ErrTsLeafDataUnsupported, ErrPathTooLong, or ErrSealVerifyFailed
// (ErrSignatureMalleable for a high-s signature too).
func VerifyInclusionReceipt(
	receipt []byte, verifier cose.Verifier, entryDigest []byte,
) (*VerifiedInclusion, error) {
	if verifier == nil {
		return nil, ErrVerifierRequired
	}
	r, header, err := decodeForVerification(receipt)
	if err != nil {
		return nil, err
	}
	// ts-leaf-data is present exactly for a leaf (D10.1), so on an interior
	// node it is a malformed proof, whatever its shape. 2^64-1 is exempt:
	// IndexHeight reports it as non-leaf, and V35 requires path_too_long for
	// it. An interior node without ts-leaf-data names no entry, and the read
	// below refuses it.
	p := r.Proofs[0]
	if len(p.TsLeafData) != 0 &&
		p.Index != math.MaxUint64 && mmr.IndexHeight(p.Index) != 0 {
		return nil, fmt.Errorf("%w: ts-leaf-data on interior mmr index %d",
			ErrReceiptMalformed, p.Index)
	}
	idtimestamp, err := IDTimestampFromTsLeafData(p.TsLeafData)
	if err != nil {
		return nil, err
	}
	leaf, err := mmr.LeafValue(p.Index, p.TsLeafData, entryDigest)
	if err != nil {
		if errors.Is(err, mmr.ErrLeafIndexOverflow) {
			// The same refusal IncludedRootChecked makes for this index.
			return nil, fmt.Errorf("%w: %w", ErrPathTooLong, err)
		}
		return nil, err
	}
	peak, err := verifyInclusionPathAlg(r, header, leaf, verifier, true)
	if err != nil {
		return nil, err
	}
	return &VerifiedInclusion{MMRIndex: p.Index, IDTimestamp: idtimestamp, Peak: peak}, nil
}

// decodeForVerification decodes a receipt of inclusion and walks its
// protected header under D6 and D7 (a supported vds), requiring exactly one
// proof (D10.3). An absent or non-integer alg is not refused here:
// verifyInclusionPathAlg refuses it in the reference's order.
func decodeForVerification(receipt []byte) (InclusionReceipt, protectedHeader, error) {
	return decodeReceiptAs(receipt, inclusionHeader)
}

// decodePeakReceiptForVerification is decodeForVerification for a peak
// receipt, whose reference verifier checks no crit.
func decodePeakReceiptForVerification(receipt []byte) (InclusionReceipt, protectedHeader, error) {
	return decodeReceiptAs(receipt, peakHeader)
}

func decodeReceiptAs(receipt []byte, profile headerProfile) (InclusionReceipt, protectedHeader, error) {
	r, err := DecodeInclusionReceipt(receipt)
	if err != nil {
		return InclusionReceipt{}, protectedHeader{}, err
	}
	header, err := parseProtectedHeaderAs(r.ProtectedHeader, false, profile)
	if err != nil {
		return InclusionReceipt{}, protectedHeader{}, err
	}
	if len(r.Proofs) != 1 {
		return InclusionReceipt{}, protectedHeader{}, fmt.Errorf(
			"%w: a Forestrie receipt carries exactly one inclusion proof, got %d (D10.3)",
			ErrReceiptMalformed, len(r.Proofs))
	}
	return r, header, nil
}

// verifyInclusionPath walks the receipt's one path from node and checks the
// signature over the peak it reaches, without comparing alg: a peak receipt
// (ADR-0072 D9) is checked this way, as the reference verifier's
// verify_peak_receipt does. It maps mmr.IncludedRootChecked's errors to their
// stable reasons.
func verifyInclusionPath(
	r InclusionReceipt, header protectedHeader, node []byte, verifier cose.Verifier,
) ([]byte, error) {
	return verifyInclusionPathAlg(r, header, node, verifier, false)
}

// verifyInclusionPathAlg is verifyInclusionPath; with requireES256 a protected
// alg that is not the integer -7 is refused as signature_invalid
// (ErrSealVerifyFailed), after the high-s check, in the reference's order.
func verifyInclusionPathAlg(
	r InclusionReceipt, header protectedHeader, node []byte, verifier cose.Verifier,
	requireES256 bool,
) ([]byte, error) {
	peak, err := mmr.IncludedRootChecked(sha256.New(), r.Proofs[0].Index, node, r.Proofs[0].InclusionPath)
	if err != nil {
		if errors.Is(err, mmr.ErrPathElementLength) {
			return nil, fmt.Errorf("%w: %w", ErrReceiptMalformed, err)
		}
		return nil, err
	}
	what := fmt.Sprintf("inclusion receipt for mmr index %d", r.Proofs[0].Index)
	if requireES256 {
		if err := refuseHighS(r.Signature, what); err != nil {
			return nil, err
		}
		if !header.hasAlg || header.algNotInt || header.alg != int64(cose.AlgorithmES256) {
			return nil, fmt.Errorf("%w: %s: alg is not the integer ES256 (-7)",
				ErrSealVerifyFailed, what)
		}
	}
	if err := verifySignatureOver(r.ProtectedHeader, r.Signature, peak, verifier, what); err != nil {
		return nil, err
	}
	return peak, nil
}
