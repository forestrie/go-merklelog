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

	// The path ends at height d, the node's own height plus the path length,
	// which IncludedRootChecked has bounded at 62. The only peak it can reach
	// is the peak of height d, present when mmrSize is complete and bit d of
	// its leaf count is set. That peak is the last node of the MMR holding the
	// leaves up to and including its tree, so it alone is read from the store.
	d := IndexHeight(iNode) + uint64(len(proof))
	leafCount := LeafCount(mmrSize)
	if MMRSizeForLeafCount(leafCount) != mmrSize || leafCount&(uint64(1)<<d) == 0 {
		return false, fmt.Errorf(
			"%w: mmr size %d has no peak of height %d", ErrVerifyInclusionFailed, mmrSize, d)
	}
	peak, err := store.Get(MMRSizeForLeafCount(leafCount&^(uint64(1)<<d-1)) - 1)
	if err != nil {
		return false, err
	}

	// The walk's end index needs no separate check. Every -01 node value
	// commits its position (ADR-0072 D1): with a path, the last hash commits
	// the position the walk ends at, so matching the peak's value pins it;
	// with an empty path, the caller's value is bound to iNode (LeafValue
	// for a leaf).
	if !bytes.Equal(root, peak) {
		return false, fmt.Errorf(
			"%w: proven root not present in the accumulator", ErrVerifyInclusionFailed)
	}
	return true, nil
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
