# Changelog

Notable, consumer-affecting changes to the `go-merklelog` modules
(`mmr`, `massifs`, `urkle`, `bloom`). Each module is versioned independently;
entries note the affected module.

## Unreleased

### Breaking

- **mmr:** `VerifyInclusion` now refuses a malformed path before reading the
  store: an index whose position wraps, an index height plus path length
  above 62, or a path element that is not 32 bytes. It also finds the
  accumulator peak of an interior node from its height plus the path length
  (it assumed a leaf), and reads only that peak from the store rather than
  every peak. A size that is not complete, or has no peak at that height,
  is refused. The errors wrap `ErrVerifyInclusionFailed`.

- **mmr:** the bagged-root family is removed. Neither draft -00 nor -01
  verifies against a single bagged root; both use the accumulator of peaks.
  Gone: `VerifyInclusionBagged`, `VerifyFirstInclusionPathBagged`,
  `VerifyInclusionOld`, `VerifyConsistencyBagged`, `CheckConsistencyBagged`,
  `IndexConsistencyProofBagged`, `InclusionProofBagged`, `GetRoot`,
  `BagPeaksRHS`, `PeakBagRHS`, `HashPeaksRHS`, `PeaksLHS`,
  `InclusionProofLocal`, `InclusionProofLocalOld`, `PeaksOld`, and the
  `PathBagged` field of `ConsistencyProof`. Use `VerifyInclusion` or
  `VerifyInclusionPath` against `PeakHashes`, and `IndexConsistencyProof`.

- **massifs:** a log entry is appended from its ts-leaf-data and
  entry-digest, never as a precomputed leaf. The MMR leaf is
  `mmr.LeafValue` at the index the entry lands at, derived from the massif
  context on every call, so a caller retrying after `ErrMassifFull` gets a
  leaf bound to the next massif's index. Changed exported signatures:
  `(*MassifContext).AddIndexedEntry(value)` becomes
  `AddIndexedEntry(tsLeafData, entryDigest)`, and
  `(*MassifContext).AddHashedLeaf(hasher, idTimestamp, extraBytes0, logID,
  appID, value, extraBytes...)` is renamed and becomes
  `AddEntry(tsLeafData, idTimestamp, extraBytes0, logID, appID,
  entryDigest, extraBytes...)`. The Urkle leaf table still keeps each
  leaf's idtimestamp and entry-digest. `(*MassifContext).Append` is
  removed, so `mmr.AddHashedLeaf` can no longer add a precomputed leaf to a
  massif. `AddIndexedEntry` and `AddEntry` refuse ts-leaf-data that is not
  `0x01` followed by the 8 byte idtimestamp (`ErrTsLeafDataUnsupported`),
  and `AddEntry` refuses ts-leaf-data that disagrees with its idTimestamp.
  `IndexLeaf` and `InsertUrkleMonotone` refuse a leaf table row that does
  not rebuild the last appended leaf (`ErrLeafTableRowMismatch`), so `AddIndexedEntry` followed by
  `IndexLeaf` cannot write a leaf its table cannot reproduce.

- **massifs:** `MassifCurrentVersion` is 3, marking -01 leaves. Version 3
  has the version 2 layout (`MassifVersionV2`), and every layout check
  accepts both, so v2 massifs stay readable. Appending to a massif of any
  version other than 3 fails with `ErrMassifVersionAppend`, from
  `GetAppendContext` and from `AddIndexedEntry`; there is no migration, a
  -01 log starts on fresh storage.

- **massifs:** the receipt encoder orders map keys bytewise (RFC 8949
  section 4.2.1, core deterministic), not length first, and the decoders'
  re-encode check requires that order. A map whose keys differ in length,
  such as `{24, -1}`, now encodes as `{24, -1}` where it was `{-1, 24}`.
  The protected headers `SignCheckpointReceipt` emits keep their bytes.
- **massifs:** `SignCheckpointReceipt` now signs the consistency proof's
  `tree-size-2` in the protected header under the private label
  `CheckpointLabelTreeSize2` (-65933) (ADR-0066). `tree-size-1`
  stays unsigned in the consistency proof; verifiers take the origin from
  state they trust. `VerifyCheckpointReceipt` requires the label and rejects
  a receipt whose signed size differs from the declared one
  (`ErrSignedSizeMismatch`), a header without it (`ErrSignedSizeMissing`), a
  non-canonical header (`ErrProtectedHeaderInvalid`) and an incomplete
  signed size (`mmr.ErrIncompleteTreeSize`); receipts signed with the
  previous `{alg, vds}` header no longer verify. Read the signed size with
  `ProtectedHeaderTreeSize`. `ProtectedHeaderAlgorithm` now also requires a
  canonical header.
- **massifs:** A checkpoint receipt carries a chain of consistency proofs
  rather than one (ADR-0066 D2). `CheckpointReceipt.Proofs` is the
  chain; `CheckpointReceipt.Proof` is retained as a read-only copy of its
  last element for callers written against the single-proof receipt, and is
  not what verification reads. Producers write the draft's
  `consistency-proofs = [ + consistency-proof ]` array, including for a
  single proof; decoders accept the array (1..N) and, for receipts sealed
  before it, a bare consistency-proof byte string. An empty array is
  rejected (`ErrProofChainEmpty`), as is a chain whose links do not join
  (`ErrProofChainNotContiguous`).
- **massifs:** `DecodeCheckpointReceipt` now decodes strictly (GML15-F1):
  duplicate map keys, indefinite-length items, a non-canonical map key order
  and a non-shortest-form integer are rejected, as is a consistency-proofs
  array element that is not a byte string and a CBOR tag wrapping the
  consistency-proofs value.
- **massifs:** `checkProofChain` (used by both `VerifyCheckpointReceipt` and
  `VerifyCheckpointReceiptFromState`) now also requires each proof's
  `tree-size-2` to exceed its `tree-size-1` (GML15-F2): a zero-length or
  backwards link in a relayed chain is rejected with
  `ErrConsistencyProofCheck` wrapping `mmr.ErrSizesNotIncreasing`, matching
  the univocity contract and the draft.
- **massifs:** `EncodeConsistencyProof` now writes a nil inner path (a
  tree-size-1 accumulator peak above the split) as an empty array, not CBOR
  null (GML15-F3): null has no place in the draft CDDL there, and the TS
  twin decoder rejects it. `DecodeConsistencyProof` rejects null as well;
  an object sealed with the null form is re-sealed, not tolerated.
- **mmr:** `VerifyConsistency` now folds through `ConsistentRootsForSizes`:
  `MMRSizeB` must be a complete MMR size and every path must have exactly
  the length the two sizes imply. Failures wrap the new sentinels
  `ErrIncompleteTreeSize`, `ErrConsistencyPathLength`,
  `ErrConsistencyPeakCount` and `ErrConsistencyRootMismatch`.
- **massifs:** receipts of inclusion are draft -01's (protocol ADR-0072 D9,
  D10), and the verifier takes the entry-digest, not the leaf.
  - `MMRiverInclusionProof` is `{Index, InclusionPath, TsLeafData}` and
    encodes as `bstr .cbor [index, path, ? ts-leaf-data]`
    (`EncodeInclusionProof`, `DecodeInclusionProof`); the `{1, 2}` map form,
    `MMRiverVerifiableProofs`, `MMRiverVerifiableProofsHeader` and
    `MMRiverConsistencyProof` are removed. `InclusionReceipt.Proofs`
    replaces the single proof: `EncodeInclusionReceipt` and
    `DecodeInclusionReceipt` carry any number of proofs, in increasing
    order of position (ADR-0072 D10.3), and a nil, detached payload. A
    receipt with no proof has no label 396, so a signed peak can be
    decoded, given a proof and re-encoded; an empty proofs array, proofs
    out of order and an attached payload are `ErrReceiptMalformed`.
  - `VerifyInclusionReceipt(receipt, verifier, entryDigest)` replaces
    `VerifySignedInclusionReceipt` and `VerifySignedInclusionReceipts`. It
    requires exactly one proof (D10.3), rebuilds the leaf with
    `mmr.LeafValue` from the entry-digest and the proof's index and
    ts-leaf-data, walks the one path with
    `mmr.IncludedRootChecked`, and checks the signature over the peak. It
    returns `ErrPathTooLong`, `ErrReceiptMalformed` (also for a path element
    that is not 32 bytes, and for ts-leaf-data on an interior-node proof),
    `ErrTsLeafDataUnsupported`, `ErrVDSUnsupported`,
    `ErrProtectedHeaderInvalid`, or `ErrSealVerifyFailed`
    (`ErrSignatureMalleable` for a high-s signature).
  - `NewReceipt` returns the encoded receipt (`[]byte`), not a
    `*cose.CoseSign1Message`, and fills a leaf's ts-leaf-data from the
    massif's leaf table (`MassifContext.LeafIDTimestamp`).
  - `SignPeakReceipts` still returns each peak's receipt encoded with no
    proof. `WithPeakReceipts(receipts [][]byte)` carries the issuer's
    encoded peak receipts verbatim, and no longer signs. A sealer composes
    ADR-0072 D9's form: sign the accumulator's peaks, decode each receipt,
    give it the empty-path proof of its peak (with the leaf's ts-leaf-data
    for a leaf peak), re-encode it, and carry them.
- **massifs:** one walker reads every receipt's protected header (ADR-0072
  D6, D7), for inclusion and consistency receipts. It replaces the
  allowlist of value types: unread labels of any type are skipped with deep
  checks and a nesting limit of 16, labels are integers or text strings,
  `crit` is honoured, and `vds` must be the profile's one value, 3
  (`ErrVDSUnsupported`; `ErrVDSMismatch` for another value when verifying
  from trusted state). `ProtectedHeaderAlgorithm` and
  `ProtectedHeaderTreeSize` walk the header the same way, without the vds
  check.
- **massifs:** the receipt protected header walker steps over the value of
  a label it does not read (protocol ADR-0075, amending ADR-0072 D6). It
  checks only that the value is well-formed CBOR, indefinite lengths and
  the break code included, and nests at most 16 deep (an indefinite array
  or map is one level, string chunks none). Shortest-form heads, floats,
  nested map key order and UTF-8 are no longer checked inside values, and
  `invalid_utf8` is no longer a reason. The map head and the labels stay
  strict, but a text label is not checked as UTF-8. `alg`, `vds`,
  `tree-size-2` and `crit` are read by value whatever their head length;
  `crit` may be an indefinite-length array, and a text string in it is
  `crit_unsupported`. A header that is not a map is `malformed`. A
  non-integer `alg` matches `ErrSealVerifyFailed`. Every header the
  package emits keeps its bytes, and the envelope's raw values stay
  core deterministic. The test copies of the KAT-39 and -01 vectors are
  protocol commit a81bbd4.
- **massifs:** `CheckpointVDSConsistency` is renamed `VDSMMRProfile`:
  receipts of inclusion and of consistency both carry it, and it is the
  only vds the package implements.

### Added

- **massifs:** `NewTsLeafData`, `IDTimestampFromTsLeafData` and
  `MassifContext.LeafIDTimestamp`.

- **mmr:** `LeafValue(i, tsLeafData, entryDigest)`, the draft -01 leaf value
  (section 4.3), which refuses an index whose position wraps
  (`ErrLeafIndexOverflow`) and an entry digest that is not 32 bytes
  (`ErrEntryDigestLength`). `IncludedRootChecked`, a checked single-path
  `IncludedRoot` (`ErrPathTooLong`, which also refuses the index 2^64-1,
  and `ErrPathElementLength`). `IncludedRoot` and the catenated-path walkers stay
  unbounded for consistency verification.
- **mmr:** `ConsistentRootsForSizes`, the size-driven consistency fold of
  draft-bryce-cose-receipts-mmr-profile (a port of the univocity and Python
  references, pinned to the same KAT-39 vectors), and `MMRSizeForLeafCount`.
- **massifs:** `VerifyCheckpointReceiptFromState` verifies a checkpoint
  receipt from a trusted `(size, accumulator)` without log data; every proof
  node must be the hash width (`ErrNodeWidth`). It folds every proof of a
  relayed chain in order, each from the state the previous one reached.
- **massifs:** `SignCheckpointReceiptChain` and
  `EncodeCheckpointReceiptChain` produce a receipt relaying several sealed
  steps under one signature: the protected header carries the last step's
  `tree-size-2` and the signature covers the accumulator that step reaches.
  `SignCheckpointReceipt` and `EncodeCheckpointReceipt` are the one-proof
  case of each.

- **urkle:** Removed exported errors `ErrLeafCountDoesNotFit32` and
  `ErrLeafOrdinalDoesNotFit16`. All leaf-ordinal / capacity failures now wrap
  the single base error `ErrLeafOrdinalDoesNotFit`; detect them with
  `errors.Is(err, urkle.ErrLeafOrdinalDoesNotFit)` and inspect the wrapped
  message for context.
- **urkle:** Removed the unused `KeyData` stub. Use `KeyFields` for key
  iteration over the leaf table.
- **bloom:** Removed the unused exported error `ErrSizeOverflow`. Overflow-
  related sizing failures report `ErrMBitsOverflow`.

### Fixed

- **massifs:** `VerifyInclusionReceipt` refuses a receipt of inclusion
  whose protected `alg` is not the integer -7 (ES256), as
  `ErrSealVerifyFailed` (signature_invalid in the protocol's reason table).
  It used to verify one signed under another alg, such as -35, with an
  ES256 key. The high-s check now runs whatever the alg (it ran only for
  ES256), for every signature of 64 bytes, checkpoint receipts included;
  a high-s signature still matches `ErrSignatureMalleable` too. Peak
  receipts keep the reference verifier's rule: low-s, no alg comparison.

- **massifs:** `VerifyCheckpointReceipt` and
  `VerifyCheckpointReceiptFromState` refuse a checkpoint receipt whose
  protected `alg` is not ES256 (-7) or KS256 (-65799), or is not the
  verifier's `Algorithm()`, as `ErrSealVerifyFailed`, before any signature
  check. Protocol section 3 allows those two only, and univocity reverts
  `UnsupportedAlgorithm`; a receipt with alg -35, -8 or 1 used to verify
  under an ES256 key.

- **massifs:** `VerifyInclusionReceipt` checks a receipt's `crit` against
  the labels {1, 4, 395}, and no longer reads or type-checks `tree-size-2`
  (-65933 is an unread label). `crit` [-65933] is now `crit_unsupported`
  and `crit` [4] is accepted. Peak receipts check no `crit`, as the
  reference verifier does. A checkpoint receipt keeps {1, 395, -65933}.

- **urkle:** `NewBuilderFromFrontier` now rejects a decoded frontier whose
  `Pending` node ref is out of range (`>= Next`, or `NoRef` on a non-empty
  trie) with `ErrFrontierBadState`, instead of panicking on out-of-bounds node
  access when resuming from a corrupted frontier block.
- **urkle:** `CheckMassifHeight` now fails closed for `massifHeight > 64`
  (previously the `1 << (massifHeight-1)` shift wrapped to `0` and spuriously
  passed). `NewIndexViewFromMassifHeight` now enforces this bound.
- **urkle:** `DecodeFrontierV1` reports an out-of-range `Depth` as
  `ErrFrontierBadState` (was `ErrFrontierBadSize`), matching
  `NewBuilderFromFrontier`.
