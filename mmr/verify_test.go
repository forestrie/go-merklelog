package mmr

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestVerifyLeavesIn38 checks that we can obtain and verify proofs for all 38 leaves
func TestVerifyLeavesIn38(t *testing.T) {
	hasher := sha256.New()
	db := NewCanonicalTestDB(t)
	mmrMaxSize := db.Next()
	numLeafs := LeafCount(mmrMaxSize)

	for iLeaf := range numLeafs {

		mmrIndex := MMRIndex(iLeaf)

		for s := FirstMMRSize(MMRIndex(iLeaf)); s <= mmrMaxSize; s = FirstMMRSize(s + 1) {

			// Verify each leaf in all complete mmr sizes up to the size of the canonical mmr
			// for iLeaf := uint64(0); iLeaf < numLeafs; iLeaf++ {

			proof, err := InclusionProof(db, s-1, mmrIndex)
			require.NoError(t, err)

			nodeHash, err := db.Get(mmrIndex)
			require.NoError(t, err)

			accumulator, err := PeakHashes(db, s-1)
			require.NoError(t, err)
			iacc := PeakIndex(LeafCount(s), len(proof))
			require.Less(t, iacc, len(accumulator))

			peak := accumulator[iacc]
			root := IncludedRoot(hasher, mmrIndex, nodeHash, proof)
			if !bytes.Equal(root, peak) {
				fmt.Printf("%d %d TestVerifyLeavesIn38 failed\n", mmrIndex, iLeaf)
			}
			assert.Equal(t, root, peak)
		}
	}
	// fmt.Printf("VerifyInclusion() ok size=%d, leaves=%d, ok=%d\n", mmrSize, numLeafs, verifiedOk)
}

// TestVerifyAccumulatorPaths proves leaves and interior nodes, across MMR
// sizes, against the accumulator peak each path reaches.
func TestVerifyAccumulatorPaths(t *testing.T) {
	hasher := sha256.New()
	db := NewCanonicalTestDB(t)

	for _, tt := range []struct {
		name     string
		mmrSize  uint64
		mmrIndex uint64
	}{
		{"node 0 in MMR(3)", 3, 0},
		{"node 0 in MMR(7)", 7, 0},
		{"interior node 2", 26, 2},
		{"leaf 23 in MMR(25)", 25, 23},
		{"leaf 7 in MMR(11)", 11, 7},
		{"leaf 7 in MMR(19)", 19, 7},
		{"leaf 22 in MMR(26)", 26, 22},
		{"leaf 19 in MMR(26)", 26, 19},
		{"leaf 23 in MMR(26)", 26, 23},
		{"leaf 1 in MMR(26)", 26, 1},
		{"mid range, sibling mountains either side", 26, 16},
		{"the solo leaf at the end of the range", 39, 25},
		{"the first leaf in the tree", 26, 0},
		{"a singleton", 1, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			proof, err := InclusionProof(db, tt.mmrSize-1, tt.mmrIndex)
			require.NoError(t, err)

			// The depth below the peak is the node's height plus the path length.
			d := len(proof) + int(IndexHeight(tt.mmrIndex))
			peakHashes, err := PeakHashes(db, tt.mmrSize-1)
			require.NoError(t, err)
			iPeak := PeakIndex(LeafCount(tt.mmrSize), d)
			require.Less(t, iPeak, len(peakHashes))

			ok, _ := VerifyInclusionPath(
				tt.mmrSize, hasher, db.mustGet(tt.mmrIndex), tt.mmrIndex, proof, peakHashes[iPeak])
			require.True(t, ok)
		})
	}
}
