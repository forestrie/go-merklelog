package massifs

import (
	"context"
	"fmt"

	"github.com/forestrie/go-merklelog/mmr"
	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

// NewReceipt mints a -01 receipt of inclusion for mmrIndex from replicated
// log data alone: the checkpoint's pre-signed peak receipt for the peak
// committing mmrIndex, with its proof replaced by the inclusion proof for
// mmrIndex (-01 section 6). No signing key is involved - any party holding the
// checkpoint and massif data can produce receipts, in a privacy preserving
// way: the entry of interest is never revealed to the log service.
//
// A leaf's proof carries its ts-leaf-data, built from the idtimestamp in the
// massif's leaf table (ADR-0072 D1); an interior node's carries none. The
// proof is computed against the checkpoint's sealed size, a complete size
// (D10.6).
//
// The verifier is used to verify the massif context against its checkpoint
// before the proof is generated. A leaf's receipt is verified by relying
// parties with VerifyInclusionReceipt and the log public key. An interior
// node's receipt has no exported verifier here: a verifier that checks an
// entry requires a leaf index (spec section 4).
func NewReceipt(
	ctx context.Context,
	reader ObjectReader,
	verifier cose.Verifier,
	massifHeight uint8,
	mmrIndex uint64,
) ([]byte, error) {
	massifIndex := uint32(MassifIndexFromMMRIndex(massifHeight, mmrIndex))

	verified, err := GetContextVerified(ctx, reader, verifier, massifIndex)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: failed to get verified context %d", err, massifIndex)
	}
	check := verified.Checkpoint

	if mmrIndex >= check.MMRSize {
		return nil, fmt.Errorf(
			"mmr index %d is not covered by the checkpoint for massif %d (sealed size %d)",
			mmrIndex, massifIndex, check.MMRSize)
	}
	if len(check.Receipt.PeakReceipts) == 0 {
		return nil, fmt.Errorf(
			"checkpoint for massif %d carries no pre-signed peak receipts (label %d)",
			massifIndex, SealPeakReceiptsLabel)
	}

	proof, err := mmr.InclusionProof(&verified.MassifContext, check.MMRSize-1, mmrIndex)
	if err != nil {
		return nil, fmt.Errorf(
			"failed to generate inclusion proof: %d in MMR(%d), %v",
			mmrIndex, check.MMRSize, err)
	}

	// NOTE: The old-accumulator compatibility property, from
	// https://eprint.iacr.org/2015/718.pdf, along with the COSE protected &
	// unprotected buckets, is why we can just pre sign the receipts.
	// As long as the receipt consumer is convinced of the logs consistency (not split view),
	// it does not matter which accumulator state the receipt is signed against.
	//
	// The peak committing any node (leaf or interior) is the first peak whose
	// position is >= the node's position: peaks ascend in position and each
	// covers the range between its predecessor and itself.
	peakPositions := mmr.Peaks(check.MMRSize - 1)
	peakIndex := -1
	for i, position := range peakPositions {
		if mmrIndex <= position {
			peakIndex = i
			break
		}
	}
	if peakIndex < 0 || peakIndex >= len(check.Receipt.PeakReceipts) {
		return nil, fmt.Errorf(
			"checkpoint for massif %d has no peak receipt committing mmr index %d",
			massifIndex, mmrIndex)
	}

	peakReceipt, err := DecodeInclusionReceipt(check.Receipt.PeakReceipts[peakIndex])
	if err != nil {
		return nil, fmt.Errorf(
			"%w: failed to decode pre-signed peak receipt for: %d in MMR(%d)",
			err, mmrIndex, check.MMRSize)
	}
	// Only the signature and protected header are reused; any proof the
	// carried receipt holds is replaced, and names its peak (D9).
	for _, p := range peakReceipt.Proofs {
		if p.Index != peakPositions[peakIndex] {
			return nil, fmt.Errorf(
				"peak receipt %d of massif %d is for mmr index %d, want peak %d",
				peakIndex, massifIndex, p.Index, peakPositions[peakIndex])
		}
	}

	minted := MMRiverInclusionProof{Index: mmrIndex, InclusionPath: proof}
	// Under a delegated sealer the label-1000 certificate is the only route
	// from the root to the sealing key (spec sections 2 and 4): copy it.
	var extras map[int64]cbor.RawMessage
	if cert, ok := check.Receipt.Extras[checkpointLabelDelegationCertificate]; ok {
		extras = map[int64]cbor.RawMessage{checkpointLabelDelegationCertificate: cert}
	}
	if mmr.IndexHeight(mmrIndex) == 0 {
		idtimestamp, err := verified.MassifContext.LeafIDTimestamp(mmrIndex)
		if err != nil {
			return nil, fmt.Errorf("idtimestamp of leaf %d: %w", mmrIndex, err)
		}
		minted.TsLeafData = NewTsLeafData(idtimestamp)
	}
	return EncodeInclusionReceipt(InclusionReceipt{
		ProtectedHeader: peakReceipt.ProtectedHeader,
		Proofs:          []MMRiverInclusionProof{minted},
		Signature:       peakReceipt.Signature,
		Extras:          extras,
	})
}
