package massifs

import "errors"

var ErrNotleaf = errors.New("mmr node not a leaf")

var (
	ErrGetIndexUnavailable      = errors.New("requested mmr index not available")
	ErrBeforeFirstLeaf          = errors.New("the requested leaf index is below the first leaf indexed in the blob")
	ErrMassifDataLengthInvalid  = errors.New("the length of data is incorrect given the provided mmr parameters")
	ErrLeafRange                = errors.New("the requested leaf is not in the blob (and is *after* the first leaf indexed)")
	ErrMassifFull               = errors.New("the current massif is full")
	ErrMassifVersionAppend      = errors.New("appending needs a massif at the current version")
	ErrTsLeafDataUnsupported    = errors.New("ts-leaf-data must be 0x01 followed by the 8 byte idtimestamp")
	ErrLeafTableRowMismatch     = errors.New("the leaf table row does not rebuild its leaf")
	ErrAncestorStackUnderfilled = errors.New("the ancestor stack data is to short to be valid")
	ErrAncestorStackInvalid     = errors.New("the ancestor stack is invalid due to bad header information")
	ErrIndexNotInMassif         = errors.New("mmr index not in the massif")
	ErrStateRootMissing         = errors.New("the root field of a state struct was nil when it should have been provided")
)

var (
	ErrStateSizeBeforeMassifStart = errors.New("the massif index in the mmr state must at least cover the start of the massif")
	ErrStateSizeExceedsData       = errors.New("there is insufficient data in the massif context to generate a consistency proof against the provided state")
	ErrSealGetterNotProvided      = errors.New("a seal getter was required but not provided")
	ErrCBORCodecNotProvided       = errors.New("a CBOR codec was required but not provided")
	ErrSealNotFound               = errors.New("seal not found")
	ErrSealVerifyFailed           = errors.New("the seal signature verification failed")
	ErrSignedSizeMismatch         = errors.New("the signed tree-size-2 does not match the declared consistency proof size")
	ErrSignedSizeMissing          = errors.New("the protected header carries no signed tree-size-2")
	ErrProtectedHeaderInvalid     = errors.New("the protected header is not canonical cbor of the expected shape")
	ErrNodeWidth                  = errors.New("a consistency proof node is not the hash width")
	ErrGeneratingConsistencyProof = errors.New("error while  creating a consistency proof")
	ErrConsistencyProofCheck      = errors.New("verification error while checking a consistency proof")
	ErrProofChainEmpty            = errors.New("the checkpoint receipt carries no consistency proof")
	ErrProofChainNotContiguous    = errors.New("a consistency proof does not start where the previous one ends")
	ErrInconsistentState          = errors.New("verification failed for a consistency proof")
	ErrRemoteSealKeyMatchFailed   = errors.New("the provided public key did not match the remote sealing key")
)
