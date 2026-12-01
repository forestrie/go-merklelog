package mmr

import (
	"bytes"
	"errors"
	"fmt"
	"hash"
)

var (
	ErrVerifyInclusionFailed = errors.New("verify inclusion failed")
)

func VerifyInclusion(
	store indexStoreGetter, hasher hash.Hash, mmrSize uint64, leafHash []byte, iNode uint64, proof [][]byte,
) (bool, error) {

	// Refuse a malformed path before reading the store (see IncludedRootChecked).
	root, err := IncludedRootChecked(hasher, iNode, leafHash, proof)
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrVerifyInclusionFailed, err)
	}

	peaks, err := PeakHashes(store, mmrSize-1)
	if err != nil {
		return false, err
	}

	// Get the index of the peak commiting the proven element. The depth below
	// the peak is the node's own height plus the path length, so interior
	// nodes (and peaks) find their peak too. IncludedRootChecked has bounded
	// the sum.
	ipeak := PeakIndex(LeafCount(mmrSize), int(IndexHeight(iNode))+len(proof))

	if ipeak >= len(peaks) {
		return false, fmt.Errorf(
			"%w: accumulator index for proof out of range for the provided mmr size", ErrVerifyInclusionFailed)
	}

	// The depth selects a peak, but the walk must also end at that peak's
	// index. Otherwise a peak value with an empty path verifies at every index
	// of its height, including indexes beyond mmrSize. This also rejects a
	// depth whose bit is not set in LeafCount(mmrSize).
	if includedPathEnd(iNode, len(proof)) != Peaks(mmrSize - 1)[ipeak] {
		return false, fmt.Errorf(
			"%w: path does not end at the accumulator peak", ErrVerifyInclusionFailed)
	}

	if !bytes.Equal(root, peaks[ipeak]) {
		return false, fmt.Errorf(
			"%w: proven root not present in the accumulator", ErrVerifyInclusionFailed)
	}
	return true, nil
}

// includedPathEnd returns the index at which a path of n elements from i ends.
// The caller has bounded i and n (IncludedRootChecked), so nothing wraps.
func includedPathEnd(i uint64, n int) uint64 {
	g := IndexHeight(i)
	for ; n > 0; n-- {
		if IndexHeight(i+1) > g {
			i++
		} else {
			i += 2 << g
		}
		g++
	}
	return i
}

// VerifyInclusionPath returns true if the leafHash combined with path, reproduces the provided root
//
// To facilitate the concatenated proof paths used for consistency proofs, it
// returns the count of path elements used to reach the root.
//
// root: The local "peak" root in which leafHash is recorded. This root is a
// member of the current mmr accumulator, or is itself a node which can be verified
// for inclusion in a future accumulator.
func VerifyInclusionPath(
	mmrSize uint64, hasher hash.Hash, leafHash []byte, iNode uint64, proof [][]byte, root []byte,
) (bool, int) {

	// Deal with the degenerate case where iNode is a perfect peak. The proof will be nil.
	if len(proof) == 0 && bytes.Equal(leafHash, root) {
		return true, 0
	}

	pos := iNode + 1
	heightIndex := PosHeight(pos) // allows for proofs of interior nodes
	elementHash := leafHash

	for iProof, p := range proof {

		hasher.Reset()

		// If the next node is higher, are at the right child, and the left otherwise
		if PosHeight(pos+1) > heightIndex {
			// we are at the right child

			pos += 1
			HashWriteUint64(hasher, pos) // pos is now the parent pos, which was also the commit value
			hasher.Write(p)
			hasher.Write(elementHash)
		} else {
			// we are at the left child

			pos += 2 << heightIndex
			HashWriteUint64(hasher, pos) // pos is now the parent pos, which was also the commit value
			hasher.Write(elementHash)
			hasher.Write(p)
		}

		elementHash = hasher.Sum(nil)

		if bytes.Equal(elementHash, root) {
			// If we have the root then we have successfully completed the
			// current proof.  Return the index for the start of the next
			return true, iProof + 1
		}

		heightIndex += 1
	}
	return false, len(proof)
}
