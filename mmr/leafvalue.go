package mmr

import (
	"crypto/sha256"
	"errors"
	"fmt"
)

var (
	// ErrLeafIndexOverflow is returned when mmrIndex + 1 does not fit in 64 bits.
	ErrLeafIndexOverflow = errors.New("mmr index + 1 overflows 64 bits")
	// ErrEntryDigestLength is returned when entryDigest is not 32 bytes.
	ErrEntryDigestLength = errors.New("entry digest is not 32 bytes")
)

// LeafValue returns the draft -01 leaf value (section 4.3) for the node at
// mmrIndex:
//
//	sha256(0x00 || BE8(mmrIndex + 1) || sha256(tsLeafData) || entryDigest)
//
// tsLeafData is opaque here: it is hashed, never read, and may be empty. What
// it holds is the caller's contract (protocol ADR-0072 D1). entryDigest is the
// entry's digest, exactly 32 bytes for SHA-256, so the concatenation is
// unambiguous.
//
// It refuses an index whose position (mmrIndex + 1) wraps
// (ErrLeafIndexOverflow) and a digest that is not 32 bytes
// (ErrEntryDigestLength).
func LeafValue(mmrIndex uint64, tsLeafData []byte, entryDigest []byte) ([]byte, error) {
	if mmrIndex+1 == 0 {
		return nil, ErrLeafIndexOverflow
	}
	if len(entryDigest) != 32 {
		return nil, fmt.Errorf("%w: %d bytes", ErrEntryDigestLength, len(entryDigest))
	}
	tsHash := sha256.Sum256(tsLeafData)
	h := sha256.New()
	h.Write([]byte{0x00})
	HashWriteUint64(h, mmrIndex+1)
	h.Write(tsHash[:])
	h.Write(entryDigest)
	return h.Sum(nil), nil
}
