package massifs

import (
	"fmt"

	"github.com/forestrie/go-merklelog/mmr"
	"github.com/forestrie/go-merklelog/urkle"
)

// LeafIDTimestamp returns the idtimestamp recorded for the leaf stored at
// mmrIndex, read from the massif's Urkle leaf table. It is the key the leaf
// was indexed under, so it is what the leaf's ts-leaf-data commits (ADR-0072
// D1).
func (mc MassifContext) LeafIDTimestamp(mmrIndex uint64) (uint64, error) {
	if mmr.IndexHeight(mmrIndex) != 0 {
		return 0, fmt.Errorf("%w: mmr index %d", ErrNotleaf, mmrIndex)
	}
	ordinal, err := mc.GetMassifLeafIndex(mmr.LeafIndex(mmrIndex))
	if err != nil {
		return 0, err
	}
	leafTable, err := mc.UrkleLeafTableRegion()
	if err != nil {
		return 0, err
	}
	return urkle.LeafKey(leafTable, uint32(ordinal)), nil
}
