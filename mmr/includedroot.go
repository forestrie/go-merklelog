package mmr

import (
	"errors"
	"fmt"
	"hash"
)

// IncludedRoot calculates the accumulator peak for the provided
// proof and node value. Note that both interior and leaf nodes are handled
// identically
//
// Arguments:
//   - i is the index the nodeHash is to be shown at
//   - nodehash the value whose inclusion is to be shown
//   - proof is the path of ibling values committing i. They recreate the unique
//     accumulator peak that committed i to the MMR state from which the proof was
//     produced.
func IncludedRoot(hasher hash.Hash, i uint64, nodeHash []byte, proof [][]byte) []byte {

	root := nodeHash

	g := IndexHeight(i)

	for _, sibling := range proof {

		// If the index after i is higher, it is the left parent,
		// and i is the right sibling

		if IndexHeight(i+1) > g {

			// The parent of a right sibling is stored immediately after
			i = i + 1

			// Set `root` to `H(i+1 || sibling || root)`
			root = HashPosPair64(hasher, i+1, sibling, root)
		} else {

			// The parent of a left sibling is stored immediately after
			// its right sibling.

			i = i + (2 << g)

			//  Set `root` to `H(i+1 || root || sibling)`
			root = HashPosPair64(hasher, i+1, root, sibling)
		}

		// Set g to the height of the next item in the path.
		g = g + 1
	}

	return root
}

const (
	// MaxIncludedPathHeight bounds IndexHeight(i) + len(path) for a single
	// inclusion path (draft -01 section 6.1, protocol ADR-0072 D10.4).
	MaxIncludedPathHeight = 62
	// IncludedPathElementLen is the length of every path element (SHA-256).
	IncludedPathElementLen = 32
)

var (
	ErrPathTooLong       = errors.New("index height plus path length exceeds 62")
	ErrPathElementLength = errors.New("path element is not 32 bytes")
)

// IncludedRootChecked is IncludedRoot for a single inclusion path from an
// untrusted source. It returns an error where -01 requires a named refusal:
//   - ErrPathTooLong if IndexHeight(i) + len(proof) exceeds 62 (the reason
//     path_too_long). The index 2^64-1, whose position wraps, has no height
//     within the bound and is refused the same way;
//   - ErrPathElementLength if a path element is not 32 bytes (the reason
//     receipt_malformed).
//
// For a 32-byte node value (every -01 node value, and what LeafValue builds)
// neither changes a verdict. A path over the bound cannot reproduce a peak,
// because every -01 node value commits its position. A wrong-length element
// gives a hash input of the wrong length, so reaching a peak would need a
// SHA-256 second preimage. The errors name the refusal, as the shared
// path_bounds and inclusion_receipts vectors require. For a node value of
// another length, the element check is what keeps the walk sound. Hash inputs
// are unframed (BE8(pos) || left || right), so a long sibling and a short node
// value could otherwise re-split an honest parent's preimage.
//
// IncludedRoot and the functions that walk catenated paths stay unbounded:
// consistency verification uses them (protocol ADR-0072 D10.9).
func IncludedRootChecked(hasher hash.Hash, i uint64, nodeHash []byte, proof [][]byte) ([]byte, error) {

	// The index 2^64-1 has no height (its position wraps to 0); the other two
	// comparisons are written so that they cannot wrap.
	g := IndexHeight(i)
	if i+1 == 0 || g > MaxIncludedPathHeight || uint64(len(proof)) > MaxIncludedPathHeight-g {
		return nil, fmt.Errorf("%w: height %d, path %d", ErrPathTooLong, g, len(proof))
	}
	root := nodeHash
	for k, sibling := range proof {
		if len(sibling) != IncludedPathElementLen {
			return nil, fmt.Errorf("%w: element %d has %d bytes", ErrPathElementLength, k, len(sibling))
		}
		if IndexHeight(i+1) > g {
			// i is a right sibling: the parent is stored at i+1
			i++
			root = HashPosPair64(hasher, i+1, sibling, root)
		} else {
			// i is a left sibling: the parent is stored 2<<g later
			i += 2 << g
			root = HashPosPair64(hasher, i+1, root, sibling)
		}
		g++
	}
	return root, nil
}
