package massifs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// A receipt of inclusion checks crit against {alg, kid, vds} and never reads
// tree-size-2, as the reference verifier does (protocol
// scripts/check-vectors.py verify_inclusion_receipt at a81bbd4). -65933 is an
// unread label there, stepped over per ADR-0075. A peak receipt's reference
// verifier checks no crit at all. Each row re-signs accept/statement-at-7
// over its peak with the vectors' sealer key under another protected header.
func TestInclusionReceiptCritSet(t *testing.T) {
	f := mp01Load(t)
	verifier := mp01SealerVerifier(t, f)
	var row = f.InclusionReceipts[0]
	for _, r := range f.InclusionReceipts {
		if r.Name == "accept/statement-at-7" {
			row = r
		}
	}
	require.Equal(t, "accept/statement-at-7", row.Name)
	entry := kat39Bytes(t, row.Entry.EntryDigestHex)
	peak := kat39Bytes(t, row.Expect.PeakHex)

	d := new(big.Int).SetBytes(kat39Bytes(t, f.Keys.Sealer.PrivateHex))
	key := &ecdsa.PrivateKey{D: d, PublicKey: ecdsa.PublicKey{Curve: elliptic.P256()}}
	key.PublicKey.X, key.PublicKey.Y = elliptic.P256().ScalarBaseMult(d.Bytes())
	n := elliptic.P256().Params().N

	original, err := DecodeInclusionReceipt(kat39Bytes(t, row.ReceiptHex))
	require.NoError(t, err)
	kid := kat39Bytes(t, "5b342dbc6841236c8ba13135db640c59")

	resign := func(t *testing.T, fields map[int64]any) []byte {
		t.Helper()
		protected, err := canonicalReceiptCBOR.Marshal(fields)
		require.NoError(t, err)
		digest := sha256.Sum256(SigStructure(protected, peak))
		rr, ss, err := ecdsa.Sign(rand.Reader, key, digest[:])
		require.NoError(t, err)
		if ss.Cmp(new(big.Int).Rsh(n, 1)) > 0 {
			ss = new(big.Int).Sub(n, ss)
		}
		sig := make([]byte, 64)
		rr.FillBytes(sig[:32])
		ss.FillBytes(sig[32:])
		r := original
		r.ProtectedHeader, r.Signature = protected, sig
		out, err := EncodeInclusionReceipt(r)
		require.NoError(t, err)
		return out
	}
	base := func() map[int64]any {
		return map[int64]any{1: int64(-7), 4: kid, 395: 3}
	}

	t.Run("crit [4] is accepted", func(t *testing.T) {
		h := base()
		h[2] = []int64{4}
		got, err := VerifyInclusionReceipt(resign(t, h), verifier, entry)
		require.NoError(t, err)
		require.Equal(t, peak, got.Peak)
	})
	t.Run("crit [1, 4, 395] is accepted", func(t *testing.T) {
		h := base()
		h[2] = []int64{1, 4, 395}
		_, err := VerifyInclusionReceipt(resign(t, h), verifier, entry)
		require.NoError(t, err)
	})
	t.Run("crit [-65933] is crit_unsupported", func(t *testing.T) {
		h := base()
		h[2] = []int64{-65933}
		h[-65933] = 7
		_, err := VerifyInclusionReceipt(resign(t, h), verifier, entry)
		require.ErrorIs(t, err, ErrProtectedHeaderInvalid)
		require.Contains(t, err.Error(), "crit_unsupported")
	})
	t.Run("crit [4] naming an absent kid is crit_invalid", func(t *testing.T) {
		h := base()
		delete(h, 4)
		h[2] = []int64{4}
		_, err := VerifyInclusionReceipt(resign(t, h), verifier, entry)
		require.ErrorIs(t, err, ErrProtectedHeaderInvalid)
		require.Contains(t, err.Error(), "crit_invalid")
	})
	t.Run("tree-size-2 is not read: a text string there verifies", func(t *testing.T) {
		h := base()
		h[-65933] = "not a size"
		_, err := VerifyInclusionReceipt(resign(t, h), verifier, entry)
		require.NoError(t, err)
	})
	t.Run("a peak receipt checks no crit", func(t *testing.T) {
		h := base()
		h[2] = []int64{-65933}
		h[-65933] = 7
		_, _, err := decodePeakReceiptForVerification(resign(t, h))
		require.NoError(t, err)
	})
}
