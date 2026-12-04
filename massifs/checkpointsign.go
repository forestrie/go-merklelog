package massifs

import (
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"math/big"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

var (
	p256N     = elliptic.P256().Params().N
	p256HalfN = new(big.Int).Rsh(elliptic.P256().Params().N, 1)
)

// normalizeSignatureLowS returns the low-s form of an ES256 signature
// (r || s, 64 bytes): (r, N-s) verifies for exactly the same digest and key.
// ECDSA backends (crypto/ecdsa, KMS) make no low-s guarantee, while the
// univocity on-chain P256 verifier rejects malleable high-s signatures, so
// checkpoint material is always emitted in low-s form. Non-ES256 signatures
// are returned unchanged.
func normalizeSignatureLowS(alg cose.Algorithm, sig []byte) []byte {
	if alg != cose.AlgorithmES256 || len(sig) != 64 {
		return sig
	}
	s := new(big.Int).SetBytes(sig[32:])
	if s.Cmp(p256HalfN) <= 0 {
		return sig
	}
	s.Sub(p256N, s)
	out := make([]byte, 64)
	copy(out, sig[:32])
	s.FillBytes(out[32:])
	return out
}

// CheckpointSignOption configures optional checkpoint receipt content.
type CheckpointSignOption func(*checkpointSignOptions)

type checkpointSignOptions struct {
	peakReceipts [][]byte
	extras       map[int64]cbor.RawMessage
}

// WithPeakReceipts carries encoded peak receipts, verbatim and in the order
// given, under the private SealPeakReceiptsLabel in the checkpoint's
// unprotected header. They ride outside the checkpoint's signature.
//
// The issuer composes them (see SignPeakReceipts). ADR-0072 D9 requires one
// per peak of the accumulator this checkpoint signs, in accumulator order,
// each a complete receipt of inclusion carrying its peak's empty-path proof.
func WithPeakReceipts(receipts [][]byte) CheckpointSignOption {
	return func(o *checkpointSignOptions) {
		o.peakReceipts = receipts
	}
}

// WithUnprotectedExtras attaches additional unprotected header labels to the
// encoded checkpoint (delegation material, certificates). The values are
// carried verbatim and do not affect the checkpoint signature.
func WithUnprotectedExtras(extras map[int64]cbor.RawMessage) CheckpointSignOption {
	return func(o *checkpointSignOptions) {
		o.extras = extras
	}
}

// SignCheckpointReceipt produces a format-v3 checkpoint object carrying a
// single consistency proof. See SignCheckpointReceiptChain, of which this is
// the one-proof case.
func SignCheckpointReceipt(
	signer cose.Signer, proof ConsistencyProof, accumulator [][]byte,
	opts ...CheckpointSignOption,
) ([]byte, error) {
	return SignCheckpointReceiptChain(
		signer, []ConsistencyProof{proof}, accumulator, opts...)
}

// SignCheckpointReceiptChain produces a format-v3 checkpoint object
// (draft-bryce COSE Receipt of Consistency, ADR-0046): it signs the detached
// raw-concat payload of the accumulator for the seal's mmr size, over the
// COSE Sig_structure the univocity contract verifies, and encodes the receipt
// with the consistency proofs in the unprotected header.
//
// proofs is the chain in fold order, one per sealed step, and accumulator is
// the accumulator of the last proof's tree-size-2 - the size the protected
// header carries, and the only size the signature binds (ADR-0066 D2). The
// intermediate sizes are checked against the verifier's own trusted state as
// the chain is folded, so they need no signature of their own, and a
// publisher may re-base a step under the original signature.
//
// The signer is the log's COSE signer (the sealer's delegated ES256/KMS key,
// or a root key). The protected header is
// {1: alg, 395: vds=3, -65933: tree-size-2}: the contract reads the algorithm
// from label 1 and derives the same detached payload from the proof, so the
// signature verifies on-chain, and tree-size-2, the size the accumulator was
// read at, is signed alongside it (ADR-0066). Without that the same signed
// accumulator is accepted at every size with the same peak count. The
// contract and every off-chain verifier require the signed tree-size-2 to
// equal the declared one; tree-size-1 is unsigned prover context and a
// verifier takes the origin from state it already trusts. The delegation
// proof and CWT claims are added by the sealer/consumer layers as needed.
//
// With WithPeakReceipts, the issuer's peak receipts ride in the unprotected
// header, enabling any holder of the checkpoint and replicated log data to
// mint inclusion receipts without the signing key (see NewReceipt).
func SignCheckpointReceiptChain(
	signer cose.Signer, proofs []ConsistencyProof, accumulator [][]byte,
	opts ...CheckpointSignOption,
) ([]byte, error) {
	if len(proofs) == 0 {
		return nil, ErrProofChainEmpty
	}
	var options checkpointSignOptions
	for _, opt := range opts {
		opt(&options)
	}

	protected, err := canonicalReceiptCBOR.Marshal(map[int64]any{
		checkpointLabelAlg:       int64(signer.Algorithm()),
		checkpointLabelVDS:       VDSMMRProfile,
		CheckpointLabelTreeSize2: proofs[len(proofs)-1].TreeSize2,
	})
	if err != nil {
		return nil, fmt.Errorf("encode protected header: %w", err)
	}

	// The signature is over Sig_structure(protected, detached payload); the
	// COSE signer applies the algorithm's hash before signing, matching the
	// contract's sha256/keccak of the same Sig_structure bytes.
	sigStructure := SigStructure(protected, DetachedPayload(accumulator))
	signature, err := signer.Sign(rand.Reader, sigStructure)
	if err != nil {
		return nil, fmt.Errorf("sign checkpoint receipt: %w", err)
	}
	signature = normalizeSignatureLowS(signer.Algorithm(), signature)

	extras := map[int64]cbor.RawMessage{}
	for label, value := range options.extras {
		extras[label] = value
	}
	if options.peakReceipts != nil {
		encoded, err := canonicalReceiptCBOR.Marshal(options.peakReceipts)
		if err != nil {
			return nil, fmt.Errorf("encode peak receipts: %w", err)
		}
		extras[SealPeakReceiptsLabel] = encoded
	}
	if len(extras) == 0 {
		return EncodeCheckpointReceiptChain(protected, proofs, signature)
	}
	return EncodeCheckpointReceiptChain(protected, proofs, signature, extras)
}

// SignPeakReceipts signs one -01 receipt of inclusion per accumulator peak
// (ADR-0072 D9): the signature is over the slim protected header and the peak
// node value as the detached payload, per the draft-bryce Receipt of
// Inclusion. It returns each receipt encoded with no proof, so with no
// verifiable-proofs label (396). Proofs ride in the unprotected header,
// outside the signature: the issuer decodes each receipt
// (DecodeInclusionReceipt), sets its proof and re-encodes it
// (EncodeInclusionReceipt), and a holder mints a receipt for any node under
// the peak by replacing it (see NewReceipt).
//
// What the signed peaks mean is the issuer's responsibility, above this
// package:
//   - -01 section 6: sign only the peaks of an accumulator the issuer has
//     proved consistent and signed in a receipt of consistency.
//   - ADR-0072 D9: the receipts a checkpoint carries (WithPeakReceipts) are
//     each complete, with the empty-path proof of the peak (mmr.Peaks gives
//     its index) and, when the peak is a leaf, that leaf's ts-leaf-data
//     (NewTsLeafData).
//
// It is a specific property of MMR based logs that inclusion proofs always
// lead to an accumulator peak, so signing each peak once pre-signs a receipt
// for every possible inclusion proof in the sealed state. And due to the Low
// Update Frequency property (https://eprint.iacr.org/2015/718.pdf) the signed
// peak for any element changes less and less frequently (log base 2) as the
// log grows, so old receipts remain useful.
//
// The protected header is slim - {1: alg, 4: kid, 395: vds} - carrying no key
// material; verifiers obtain the log's public key the same way as for the
// checkpoint itself. kid may be nil, in which case label 4 is omitted.
func SignPeakReceipts(signer cose.Signer, kid []byte, accumulator [][]byte) ([][]byte, error) {
	headers := map[int64]any{
		checkpointLabelAlg: int64(signer.Algorithm()),
		checkpointLabelVDS: VDSMMRProfile,
	}
	if len(kid) > 0 {
		headers[int64(cose.HeaderLabelKeyID)] = kid
	}
	protected, err := canonicalReceiptCBOR.Marshal(headers)
	if err != nil {
		return nil, fmt.Errorf("encode peak receipt protected header: %w", err)
	}

	receipts := make([][]byte, len(accumulator))
	for i, peak := range accumulator {
		signature, err := signer.Sign(rand.Reader, SigStructure(protected, peak))
		if err != nil {
			return nil, fmt.Errorf("sign peak receipt %d: %w", i, err)
		}
		receipts[i], err = EncodeInclusionReceipt(InclusionReceipt{
			ProtectedHeader: protected,
			Signature:       normalizeSignatureLowS(signer.Algorithm(), signature),
		})
		if err != nil {
			return nil, fmt.Errorf("encode peak receipt %d: %w", i, err)
		}
	}
	return receipts, nil
}

// ProtectedHeaderAlgorithm reads the COSE algorithm from a checkpoint receipt's
// protected header (label 1), as the contract does. The header is walked under
// ADR-0072 D6 as ADR-0075 amends it first: the map head and labels must be
// deterministic CBOR and values are stepped over, with the algorithm read by
// value. A header the profile refuses has no algorithm. Useful for consumers
// selecting a verification path.
func ProtectedHeaderAlgorithm(protectedHeader []byte) (int64, error) {
	h, err := readProtectedHeaderLabels(protectedHeader)
	if err != nil {
		return 0, err
	}
	if !h.hasAlg {
		return 0, fmt.Errorf("%w: protected header has no algorithm (label %d)",
			ErrProtectedHeaderInvalid, checkpointLabelAlg)
	}
	return h.alg, nil
}

// ProtectedHeaderTreeSize reads the signed tree-size-2 from a checkpoint
// receipt's protected header (label CheckpointLabelTreeSize2, ADR-0066). It
// returns ErrSignedSizeMissing when the label is absent, which is the case
// for any header signed before ADR-0066 (the {1, 395} form), and
// ErrProtectedHeaderInvalid when the header breaks ADR-0072 D6 as ADR-0075
// amends it (the map head and labels are strict, values are stepped over and
// the size is read by value, so a non-shortest encoding is accepted) or the
// value is not an unsigned integer.
func ProtectedHeaderTreeSize(protectedHeader []byte) (uint64, error) {
	h, err := readProtectedHeaderLabels(protectedHeader)
	if err != nil {
		return 0, err
	}
	if !h.hasTreeSize2 {
		return 0, fmt.Errorf("%w: label %d", ErrSignedSizeMissing, CheckpointLabelTreeSize2)
	}
	return h.treeSize2, nil
}
