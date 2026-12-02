package massifs

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"maps"

	"github.com/forestrie/go-merklelog/massifs/snowflakeid"
	"github.com/forestrie/go-merklelog/mmr"
	"github.com/forestrie/go-merklelog/urkle"
)

type MassifData struct {
	Data []byte
}

// MassifContext enables appending to the log
//
// The returned context is ready to accept new log entries.
//
// It is constructed entirely from data held in the massif blob and the blob
// immediately prior to it. Given the blob itself and only the 'tail nodes' from
// the preceding blob, it is possible to extend the log without knowledge of any
// further blobs.
//
// Massif blobs are defined by the _fixed_ number of _leaves_ they contain. We
// require that count to be a power of 2 and > 1. Given that, the number of
// nodes in a massif is just: n + n - 1. This follows from the binary nature of
// the tree.
//
// For example, with n leaves = 4 we get:  4 + 3 = 7
//
// This is the corresponding 'position' tree, with indication of how the MMR is
// 'chunked' into sub mountain ranges which we call 'massifs'
//
//	3        \   15   massif 1 \
//	          \/    \           \
//	 massif 0 /\     \           |    'alpine zone' is above the massif tree line
//	         /   \    \          |
//	2 ..... 7.....|....14........|...... 22 ..... Massif Root Index identifies the massif root
//	      /   \   |   /   \      |      /
//	1    3     6  | 10     13    |    18     21
//	    / \  /  \ | / \    /  \  |   /  \
//	   1   2 4   5| 8   9 11   12| 16   17 19 20
//	   0   1 3   4| 7   8 10   11| 15   16 18 19
//	   | massif 0 |  massif 1 .  | massif 2 ....>
//
//	1 << 3 - 1 << 2 = 8 - 4 = 4
//	1 << 4 - 1 << 3 = 16 - 8 = 8
//
// Massif Root Index                7-1 |       8+7-2  |              16 + 7-2
// Massif Last Leaf Index           5-1 |       8+5-2  |              16 + 5-2
//
// In order to require the power 2 property for the leaf count, we configure the
// massif size by its 'height'. Here, our 4 leaf tree has height 3 (level index 2)
//
// So typically instead of n + n -1, where n is the massif leaf count we instead do
//
// Massif Root Index      = (1 << h) - 2
// Massif Last Leaf Index = (1 << h) - h - 1
type MassifContext struct {
	MassifData

	// This context deals with the three different massif states:
	// 1. no blobs exist                                   -> creating = true
	// 2. a previous full blob exists, starting a new blob -> creating = true
	// 3. the most recent blob is not full                 -> creating = false
	Creating bool

	// Read from the first log entry in the blob. If Creating is true and Found
	// > 0, this is the Start header of the *previous* massif
	Start MassifStart

	// the following properties are for dealing with addition of the last leaf
	// in the massif they are only valid during the call to AddHashedLeaf which
	// appends the last leaf of the massif (other appends are guaranteed not to
	// reference nodes from earlier massif blobs)

	// Set to the peak stack index containing the *next* ancestor node that will
	// be needed. Initialized in AddLeafHash and only valid during that call
	nextAncestor int

	PeakStackMap map[uint64]int
}

func (mc *MassifContext) CopyPeakStack() map[uint64]int {
	if mc.PeakStackMap == nil {
		return nil
	}
	m := map[uint64]int{}
	maps.Copy(m, mc.PeakStackMap)
	return m
}

// CreatePeakStackMap generates a mapping of the peaks carried over from previous
// mmrs. This makes how the Get method accesses the peak stack be compatible
// with how peak reads (mmr.PeakHashes) access the store. The default configuration works only for
// how leaf addition accesses the stack.
func (mc *MassifContext) CreatePeakStackMap() error {
	mc.PeakStackMap = PeakStackMap(mc.Start.MassifHeight, mc.Start.FirstIndex)
	if mc.PeakStackMap == nil {
		return fmt.Errorf("invalid massif height or first index in start record")
	}
	return nil
}

func (mc *MassifContext) StartNextMassif() error {
	// The successor is stamped with the current version, so a head of any
	// other version would put two leaf formulas in one log (ADR-0072 D8).
	if mc.Start.Version != MassifCurrentVersion {
		return fmt.Errorf("%w: massif version %d, need %d",
			ErrMassifVersionAppend, mc.Start.Version, MassifCurrentVersion)
	}

	// re-create Start for the new blob

	var err error

	// From here, mc.Start is logically the *previous* massif blob. And we start
	// the next massif based on the header of the previous.
	nextPeakStack, err := mc.NextPeakStack()
	if err != nil {
		return err
	}

	nextStart := NewMassifStart(
		// last id from *previous* blob is the initial value for this new blob.
		mc.Start.LastID,
		mc.Start.CommitmentEpoch, mc.Start.MassifHeight,
		// Note: at this point mc.Start and mc.Data refer to the *previous*
		// massif blob, so we can use it to compute the first index of the new
		// blob we are about to create.
		mc.Start.MassifIndex+1, mc.RangeCount())

	nextData, err := nextStart.MarshalBinary()
	if err != nil {
		return err
	}
	// NOTICE: At this point, provider implementations would read the new tag from the start header.

	// We pre-allocate zero filled data for the index. When the blob is
	// complete, the index will be fully populated. We store a trie key in it,
	// which provides for data recovery & additional proof types, and also the
	// minimal information we need to retain in order to update confirmation
	// status. The fixed increase on read size is expected to *improve*
	// performance: It turns out, according to the azure guidance, this should
	// actually make the blobs perform better.  If this causes the blob to be
	// greater than 256k, it will get placed in higher throughput storage from
	// the start.  See
	// https://learn.microsoft.com/en-us/azure/storage/blobs/storage-performance-checklist#partitioning
	nextData = append(nextData, mc.InitIndexData()...)

	// PeakStackLen is _not_ marshaled into the header, we can always compute it when needed
	nextStart.PeakStackLen = uint64(len(nextPeakStack) / ValueBytes)
	nextData = append(nextData, nextPeakStack...)

	if nextStart.Version > 0 {
		// Pad the fixed allocation with zero bytes
		padBytes := make([]byte, MaxMMRHeight*ValueBytes-(nextStart.PeakStackLen*ValueBytes))
		nextData = append(nextData, padBytes...)
	}

	// store the updated data and update the start configuration for the new stack
	mc.Start = nextStart
	mc.Data = nextData

	// Initialize v2 index regions for the new massif.
	if err := mc.initIndexV2(); err != nil {
		return fmt.Errorf("failed to init v2 index: %w", err)
	}

	return nil
}

func (mc MassifContext) InitIndexData() []byte {
	return make([]byte, IndexHeaderBytes+mc.IndexSize())
}

// NextPeakStack accepts the peak stack from the previous massif and returns the
// start data and stack for the current massif start details.
func (mc MassifContext) NextPeakStack() ([]byte, error) {
	var err error

	// Remembering that the 'push' to the stack is always the last log entry so
	// we just leave it where it is naturally and gather it into the stack only
	// when we propagate the stack to the next massif here. And we need to do
	// that before we pop.
	peakStack, err := mc.GetAncestorPeakStack()
	if err != nil {
		return nil, err
	}
	stackLen := uint64(len(peakStack) / ValueBytes)
	if false {
		// Note: we don't need to compute the stack length here, but it serves as a
		// good early detector for data corruption issues.
		if stackLen != mmr.LeafMinusSpurSum(uint64(mc.Start.MassifIndex)) {
			return nil, fmt.Errorf("%w: computed stack length doesn't match accumulated stack length", ErrAncestorStackInvalid)
		}
	}

	pop := mmr.SpurHeightLeaf(uint64(mc.Start.MassifIndex))

	// do the stack pop, the append happens naturally when the last leaf is added
	// due to our always collecting it from the end of the log (via GetPeakStack
	// above)
	peakStack = peakStack[:(stackLen-pop)*ValueBytes]

	// Now we have popped the ancestors we are done with, we can push the last
	// value from the previous massif.
	peakStack = append(peakStack, mc.GetLastValue()...)
	return peakStack, nil
}

// GetPeakStack returns the ancestor peak stack plus the last value of the
// current massif. This method should only be called on a complete massif. The
// caller is responsible for ensuring this condition is met.
func (mc MassifContext) GetPeakStack() ([]byte, error) {
	ancestors, err := mc.GetAncestorPeakStack()
	if err != nil {
		return nil, err
	}
	return append(ancestors, mc.GetLastValue()...), nil
}

// Get returns the value associated with the node at MMR index i
//
// Note that due to the structure of the MMR we are guaranteed that adding a
// node will only reference other nodes in the *current* massif, OR it will
// reference some subset of the roots of the previous massifs. The ancestor
// roots we need periodically reset due to the structure of the mmr. The are
// perfectly determined by the current mmr size. We maintain them in a stack and
// always carry the stack forward from blob to blob. The size of the stack we
// need is <= mmr height - massif height
//
// Similarly *proving* or *verifying* a node in the current massif benefits from
// the same property.
//
//	3        \   15   massif 1 \ . massif 2
//	          \/    \           \
//	 massif 0 /\     \           |
//	         /   \    \          |
//	2 ..... 7.....|....14........|...... 22 .....
//	      /   \   |   /   \      |      /
//	1    3     6  | 10     13    |    18     21
//	    / \  /  \ | / \    /  \  |   /  \
//	   1   2 4   5| 8   9 11   12| 16   17 19 20
//	   0   1 3   4| 7   8 10   11| 15   16 18 19
//	   | massif 0 |  massif 1 .  | massif 2 ....>
//
// This method satisfies the Get method of the MMR NodeAdder interface
func (mc *MassifContext) Get(i uint64) ([]byte, error) {
	value, err := mc.get(i)
	return value, err
}

func (mc *MassifContext) get(i uint64) ([]byte, error) {
	// Normal case, reference to a node included in the current massif
	if i >= mc.Start.FirstIndex {
		return IndexedLogValue(mc.Data[mc.LogStart():], i-mc.Start.FirstIndex), nil
	}

	// Ok, its a reference to a peak carried over from a previous massif or this is an error case

	if mc.Start.FirstIndex == 0 {
		return nil, fmt.Errorf("%w: the first massif has no ancestors", ErrGetIndexUnavailable)
	}

	peakStackIndex, err := mc.peakStackIndex(i)
	if err != nil {
		return nil, err
	}
	value, err := mc.GetStackedPeak(peakStackIndex)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid context, requesting %d", err, i)
	}

	return value, nil
}

func (mc *MassifContext) GetStackedPeak(peakStackIndex int) ([]byte, error) {
	stackTop := mc.LogStart()
	stackStart := mc.PeakStackStart()
	if stackStart > stackTop {
		return nil, ErrAncestorStackInvalid
	}

	valueStart := stackStart + uint64(peakStackIndex)*ValueBytes
	valueEnd := valueStart + ValueBytes
	if valueEnd > stackTop {
		return nil, fmt.Errorf("%w: exceeded the data range of the ancestor peak stack", ErrAncestorStackInvalid)
	}

	return mc.Data[valueStart:valueEnd], nil
}

func (mc *MassifContext) peakStackIndex(i uint64) (int, error) {
	if mc.PeakStackMap != nil {
		peakIndex, ok := mc.PeakStackMap[i]
		if !ok {
			return 0, fmt.Errorf("%w: %d is not in the peak map", ErrAncestorStackInvalid, i)
		}
		return peakIndex, nil
	}

	// Because the peakStackMap is relatively expensive to create, we only use
	// it for the confirmor. When adding nodes, we rely on the known structure
	// of the stack and the known order nodes will be asked for.  The ancestor
	// stack is maintained so that the nodes we need, when adding leaves, are
	// listed in the order they will be asked for. And we initialize
	// nextAncestor in AddLeafHash to the top of the stack
	if mc.nextAncestor < 0 {
		return 0, fmt.Errorf("%w: exceeded the data range of the ancestor peak stack, requesting %d", ErrAncestorStackInvalid, i)
	}
	next := mc.nextAncestor
	mc.nextAncestor--
	return next, nil
}

// massifNodes adapts a MassifContext to mmr.NodeAppender. It is unexported so
// that the only way to add a leaf to a massif is AddIndexedEntry, which gates
// the version and binds the leaf to its index.
type massifNodes struct{ mc *MassifContext }

func (n massifNodes) Get(i uint64) ([]byte, error) { return n.mc.Get(i) }

// Append adds the node value to the log and returns the MMR index of the _next_ node
// This method satisfies the Append method of the MMR NodeAppender interface
func (n massifNodes) Append(value []byte) (uint64, error) {
	mc := n.mc
	if len(value) != ValueBytes {
		return 0, ErrLogValueBadSize
	}

	// fmt.Printf("mc.Append: node=%x, i=%d, mi=%d\n", value, mc.RangeCount()-1, mc.Start.MassifIndex)

	// XXX: TODO: ideally we would check for over flow here. But it is awkward
	// and log base 2 n to work out the actual limit of this context. If we want
	// that, we would capture it in GetAppendContext The add leaf method
	// pre-flight checks on the highest leaf index which can be computed
	// directly at any time. Over flow after that check is only possible if our
	// basic mmr add is bust and that is extensively covered by unit tests.

	mc.Data = append(mc.Data, value...)
	return mc.RangeCount(), nil
}

// AddIndexedEntry appends one log entry to the MMR, binding its leaf to the
// index it lands at (protocol ADR-0072 D1, D3).
//
// The leaf is mmr.LeafValue(i, tsLeafData, entryDigest), where i is derived
// here from the massif context, so a caller can neither supply a precomputed
// leaf nor a stale index. Every call recomputes i: after ErrMassifFull the
// caller commits the full massif, calls InitAppendContext (which calls
// StartNextMassif and rebuilds the peak stack the new massif needs) and
// calls again, and the leaf is bound to its index in the next massif. A
// failed batch that is redelivered lands at new indices and is bound to those.
//
// tsLeafData must be 0x01 followed by the 8 byte idtimestamp, the only form a
// Forestrie leaf takes (ADR-0072 D1); any other shape is refused with
// ErrTsLeafDataUnsupported, so no leaf is written that a receipt cannot
// reproduce. entryDigest must be 32 bytes.
//
// It refuses a massif of any version other than MassifCurrentVersion
// (ErrMassifVersionAppend): -01 leaves never join a -00 massif, and there is
// no migration (ADR-0072 D8).
//
// On error, the current data buffer should be discarded entirely (not written
// back to storage).
//
// IMPORTANT:
//   - The caller is responsible for updating the corresponding v2 index data
//     (Urkle + Bloom) after a successful append. Use `mc.AddEntry(...)`, or
//     `mc.IndexLeaf(...)`, or the more granular `InsertUrkleMonotone(...)` /
//     `UpdateBloomFilters(...)`.
//   - If the caller wants the massif start record updated with the last id
//     timestamp, they must call `mc.SetLastIDTimestamp(...)` after a successful
//     append.
func (mc *MassifContext) AddIndexedEntry(tsLeafData, entryDigest []byte) (uint64, error) {
	if mc.Start.Version != MassifCurrentVersion {
		return 0, fmt.Errorf("%w: massif version %d, need %d",
			ErrMassifVersionAppend, mc.Start.Version, MassifCurrentVersion)
	}
	if len(tsLeafData) != 9 || tsLeafData[0] != 0x01 {
		return 0, fmt.Errorf("%w: %d bytes", ErrTsLeafDataUnsupported, len(tsLeafData))
	}
	if len(entryDigest) != ValueBytes {
		return 0, ErrLogValueBadSize
	}
	count := mc.Count()
	iLast := mc.LastLeafMMRIndex()

	if mc.Start.FirstIndex+count > iLast {
		return 0, ErrMassifFull
	}

	// The next leaf lands at the current end of the log.
	leaf, err := mmr.LeafValue(mc.RangeCount(), tsLeafData, entryDigest)
	if err != nil {
		return 0, err
	}

	// If we are about to add the last leaf, initialize the index into the peak
	// stack. Each interior node added for the last leaf takes the 'next' item
	// from the stack.
	if mc.Start.FirstIndex+count == iLast {
		mc.nextAncestor = int(mc.Start.PeakStackLen) - 1
	}

	// Returns the new MMR size if the new leaf is added successfully
	return mmr.AddHashedLeaf(massifNodes{mc}, sha256.New(), leaf)
}

// AddEntry appends a log entry and its v2 index data (Urkle + Bloom) to the
// log. On error, the current data buffer should be discarded entirely (not
// written back to storage).
//
// The MMR leaf is built from tsLeafData and entryDigest at the index it lands
// at; see AddIndexedEntry. tsLeafData must be 0x01 || BE8(idTimestamp), so
// that the leaf can be rebuilt from the leaf table; anything else is refused
// with ErrTsLeafDataUnsupported.
//
//   - `idTimestamp` is the Urkle key (strictly increasing). The Urkle leaf
//     table keeps it and the entry-digest for every leaf.
//   - `entryDigest` MUST be exactly 32 bytes. It is the Urkle `valueBytes` (and
//     default Bloom filter 0 element).
//   - `extraBytes0` is forwarded as bloom0 override (`extraData[0]`) and is NOT stored
//     in the Urkle leaf record.
//   - Up to 3 auxiliary extra fields are stored in the Urkle leaf record: the last 3
//     of (`logID`, `appID`, `extraBytes...`).
//   - Bloom filters 1..3 are updated only for stored extras that are exactly 32 bytes.
//
// Returns the resulting MMR size if the leaf is added successfully.
func (mc *MassifContext) AddEntry(
	tsLeafData []byte,
	idTimestamp uint64,
	extraBytes0 []byte,
	logID []byte,
	appID []byte,
	entryDigest []byte,
	extraBytes ...[]byte,
) (uint64, error) {
	if len(entryDigest) != ValueBytes {
		return 0, ErrLogValueBadSize
	}

	if len(tsLeafData) != 9 || binary.BigEndian.Uint64(tsLeafData[1:]) != idTimestamp {
		return 0, fmt.Errorf("%w: does not match idtimestamp %d", ErrTsLeafDataUnsupported, idTimestamp)
	}

	if err := mc.requireV2Index(); err != nil {
		return 0, err
	}

	// Append the MMR leaf first.
	mmrSize, err := mc.AddIndexedEntry(tsLeafData, entryDigest)
	if err != nil {
		return 0, err
	}
	value := entryDigest

	// Update v2 index structures (Urkle + Bloom).
	//
	// The valueBytes parameter is stored directly in the trie leaf record as the entry-digest.
	// This is the entry digest (not the MMR leaf value, which also binds the index),
	// enabling direct verification of (idtimestamp, entry-digest) pair exclusion.
	//
	// We store the last 3 of (logID, appID, extraBytes...) in the Urkle leaf record,
	// but only attempt to insert 32-byte extras into bloom filters 1..3.
	extrasAll := make([][]byte, 0, 2+len(extraBytes))
	extrasAll = append(extrasAll, logID, appID)
	extrasAll = append(extrasAll, extraBytes...)

	stored := extrasAll
	if len(stored) > 3 {
		stored = stored[len(stored)-3:]
	}

	// Urkle leaf record extras: preserve provided bytes (any length <= 32 supported by LeafSetExtra).
	extraDataTrie := append([][]byte{extraBytes0}, stored...)
	leafOrdinal, err := mc.InsertUrkleMonotone(idTimestamp, value, extraDataTrie...)
	if err != nil {
		return 0, err
	}
	// Best-effort consistency check: leafOrdinal should match the just-appended leaf index.
	if mc.MassifLeafCount() > 0 {
		want := uint32(mc.MassifLeafCount() - 1)
		if leafOrdinal != want {
			return 0, fmt.Errorf("urkle leaf ordinal mismatch: got=%d want=%d", leafOrdinal, want)
		}
	}

	// Bloom filters: only insert 32-byte extras for filters 1..3.
	extraDataBloom := make([][]byte, 0, 1+len(stored))
	extraDataBloom = append(extraDataBloom, extraBytes0)
	for _, x := range stored {
		if len(x) != ValueBytes {
			extraDataBloom = append(extraDataBloom, nil)
			continue
		}
		extraDataBloom = append(extraDataBloom, x)
	}
	if err := mc.UpdateBloomFilters(value, extraDataBloom...); err != nil {
		return 0, err
	}

	// Persist last idtimestamp in the massif start header.
	mc.SetLastIDTimestamp(idTimestamp)
	return mmrSize, nil
}

// CheckConsistency checks that the data in the massif is consistent with the provided state.
//
// This generates a consistency proof from the mmr index identified by the state
// size to the last mmr index present in the context. That proof is then
// verified as consistent with the accumulator provided in the base state.
//
// Returns:
//   - the latest accumulator on success
//   - an error otherwise (the returned accumulator is nil)
func (mc *MassifContext) CheckConsistency(
	baseState MMRState,
) ([][]byte, error) {
	if baseState.Peaks == nil {
		return nil, ErrStateRootMissing
	}

	// Note: this can never be 0, because we always create a new massif with at least one node
	mmrSizeCurrent := mc.RangeCount()

	if mmrSizeCurrent < baseState.MMRSize {
		return nil, ErrStateSizeBeforeMassifStart
	}

	// If the size has not advanced return the previously signed state.
	if mmrSizeCurrent == baseState.MMRSize {
		// There are two cases of note, but we can treat them equivalently here
		// 1. The massif is complete
		// 2. There have been no further entries on an incomplete massif
		return nil, nil
	}

	ok, peaksB, err := mmr.CheckConsistency(
		mc, sha256.New(), baseState.MMRSize, mmrSizeCurrent, baseState.Peaks)
	if err != nil {
		return nil,
			fmt.Errorf("%w: proof verification error: err=%s, massif=%d",
				ErrConsistencyProofCheck,
				err.Error(), mc.Start.MassifIndex)
	}
	if !ok {
		return nil,
			fmt.Errorf("%w: proof verification check, massif=%d",
				ErrInconsistentState,
				mc.Start.MassifIndex)
	}

	return peaksB, nil
}

// SetLastIDTimestamp updates the massif start record with the idTimestamp of
// the last entry appended to the log.
func (mc *MassifContext) SetLastIDTimestamp(idTimestamp uint64) {
	mc.Start.LastID = idTimestamp
	// Note: must 'write through' to the data, so commit only has to put the
	// bytes and doesn't care about the details of the format and its maintenance
	binary.BigEndian.PutUint64(mc.Data[MassifStartKeyLastIDFirstByte:MassifStartKeyLastIDEnd], idTimestamp)
}

// GetLastIDTimestamp returns the idTimestamp of the last entry in the log
// Note that this reads directly from the massif start data
func (mc *MassifContext) GetLastIDTimestamp() uint64 {
	idTimestamp := binary.BigEndian.Uint64(mc.Data[MassifStartKeyLastIDFirstByte:MassifStartKeyLastIDEnd])
	return idTimestamp
}

// GetAncestorPeakStack returns the stack of ancestor peaks accumulated and
// retained from previous massifs. These are all the nodes that will be (or
// were) referenced when adding the last leaf to the current massif. Note that
// when carrying this stack forward to the next massif header, the last leaf is
// considered to have been 'pushed' on the stack and should be copied forward as
// the new accumulated stack head.
func (mc MassifContext) GetAncestorPeakStack() ([]byte, error) {
	peakStackStart := mc.PeakStackStart()

	peakStackEnd := mc.IndexEnd() + ValueBytes*mc.Start.PeakStackLen
	if peakStackStart == peakStackEnd {
		return nil, nil
	}

	// It must be empty or have room for at least one item
	if peakStackStart+ValueBytes > peakStackEnd {
		return nil, fmt.Errorf("%w: peakStackEnd + entry size > logStart:  %d > %d", ErrAncestorStackInvalid, peakStackStart+ValueBytes, peakStackEnd)
	}

	// Must be properly aligned
	if (peakStackEnd-peakStackStart)%ValueBytes != 0 {
		return nil, fmt.Errorf("%w: size %% entry size=%d", ErrAncestorStackInvalid, (peakStackEnd-peakStackStart)%ValueBytes)
	}

	if mc.Data == nil {
		return nil, fmt.Errorf("%w: no data available", ErrAncestorStackInvalid)
	}

	return mc.Data[peakStackStart:peakStackEnd], nil
}

func (mc MassifContext) LastCommitUnixMS(idTimestampEpoch uint8) (int64, error) {
	id := mc.GetLastIDTimestamp()
	return snowflakeid.IDUnixMilli(id, idTimestampEpoch)
}

// GetMassifLeafIndex returns the leafIndex into the whole log relative to the start of the massif leaf index.
func (mc MassifContext) GetMassifLeafIndex(leafIndex uint64) (uint64, error) {
	// Note: FirstIndex is also the MMRSize at the end of the previous massif, so LeafCount is used.
	// similarly RangeCount (below) will always return a valid MMRSize
	firstLeafIndex := mmr.LeafCount(mc.Start.FirstIndex)
	if leafIndex < firstLeafIndex {
		return 0, fmt.Errorf("index %d: %w", leafIndex, ErrBeforeFirstLeaf)
	}
	leafEnd := mmr.LeafCount(mc.RangeCount())
	if leafIndex >= leafEnd {
		return 0, fmt.Errorf("index %d: %w", leafIndex, ErrLeafRange)
	}
	return leafIndex - firstLeafIndex, nil
}

// MassifLeafCount returns the number of leaves in the current blob (If you want
// the number of leaves in the entire mmr call mmr.LeafCount directly)
func (mc MassifContext) MassifLeafCount() uint64 {
	// Get the count of leaves in the entire mmr, RangeCount always returns a valid MMRSize
	count := mmr.LeafCount(mc.RangeCount())
	// Subtract the number of leaves in the mmr defined by the end of the last
	// blob to get the count of leaves in the current blob. FirstIndex is the
	// valid MMRSize of the end of the preceding massif.
	return count - mmr.LeafCount(mc.Start.FirstIndex)
}

// FixedHeaderEnd returns the end of the fixed header
// TODO: deprecate/remove the use of these methods
func (mc MassifContext) FixedHeaderEnd() uint64 {
	return FixedHeaderEnd()
}

// IndexHeaderStart returns the start of the bytes reserved for the index
func (mc MassifContext) IndexHeaderStart() uint64 {
	return TrieHeaderStart()
}

// IndexHeaderEnd returns the end of the bytes reserved for the index header.
// Currently, nothing is stored in this.
// XXX: TODO: Consider removing the field all together
func (mc MassifContext) IndexHeaderEnd() uint64 {
	return mc.IndexHeaderStart() + IndexHeaderBytes
}

// IndexStart returns the index of the first **byte** of index data.
func (mc MassifContext) IndexStart() uint64 {
	return mc.IndexHeaderEnd()
}

func (mc MassifContext) IndexLen() uint64 {
	// IndexLen is meaningful only for v2 (Bloom+Urkle) where index sizing is expressed
	// in terms of leaf capacity N = 2^(h-1).
	if !mc.hasV2Index() {
		return 0
	}
	if mc.Start.MassifHeight == 0 {
		return 0
	}
	return urkle.LeafCountForMassifHeight(mc.Start.MassifHeight)
}

func (mc MassifContext) IndexSize() uint64 {
	// IndexSize is the byte size of the index *data* region (excluding the fixed 32B index header).
	//
	// For v2 this is the Bloom bitsets + Urkle frontier + leaf table + node store.
	//
	// For legacy massif blob formats (v0/v1), the v2 index data region is not present.
	// We return 0 so that log offsets are computed correctly for read/verify-only support.
	if !mc.hasV2Index() {
		return 0
	}
	//
	// NOTE: The safety of the MassifHeight-implied leaf capacity is assured when the context is
	// created. Provided callers do not mutate `mc.Start.MassifHeight`, this computation remains safe.
	if mc.Start.MassifHeight == 0 {
		return 0
	}
	leafCount := urkle.LeafCountForMassifHeight(mc.Start.MassifHeight)
	sz, err := indexDataBytesV2(leafCount)
	if err != nil {
		return 0
	}
	return sz
}

// IndexEnd returns the byte index of the end of index data
func (mc MassifContext) IndexEnd() uint64 {
	return mc.IndexStart() + mc.IndexSize()
}

func (mc MassifContext) PeakStackStart() uint64 {
	return mc.IndexEnd()
}

func (mc MassifContext) LogStart() uint64 {
	// Version 1 and later reserve the fixed peak stack allocation.
	if mc.Start.Version >= 1 {
		return mc.IndexEnd() + ValueBytes*MaxMMRHeight
	}
	return mc.IndexEnd() + ValueBytes*mc.Start.PeakStackLen
}

func (mc MassifContext) GetLastValue() []byte {
	if len(mc.Data) < ValueBytes {
		return nil
	}
	return mc.Data[len(mc.Data)-ValueBytes:]
}

// Count returns the number of log entries in the massif
func (mc MassifContext) Count() uint64 {
	logStart := mc.LogStart()
	if logStart > uint64(len(mc.Data)) {
		return (uint64(len(mc.Data)) - logStart) / LogEntryBytes
	}
	return (uint64(len(mc.Data)) - logStart) / LogEntryBytes
}

// RangeCount returns the total number of log entries in the MMR up to and including this context
func (mc MassifContext) RangeCount() uint64 {
	return mc.Start.FirstIndex + mc.Count()
}

// LastLeafMMRIndex returns the *MMR* index for the last leaf entry that can be
// added to the mmr. This is typically used to check if the last entry is being
// added.
func (mc MassifContext) LastLeafMMRIndex() uint64 {
	return RangeLastLeafIndex(mc.Start.FirstIndex, mc.Start.MassifHeight)
}
