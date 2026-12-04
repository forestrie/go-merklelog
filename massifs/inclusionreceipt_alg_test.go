package massifs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// A receipt of inclusion is ES256 only: protocol checkpoints-and-receipts.md
// section 1.3 refuses a protected alg that is not the integer -7 as
// signature_invalid, and the low-s check applies whatever the alg (the
// reference verifier, check-vectors.py verify_inclusion_receipt). Each row
// re-signs accept/statement-at-7 over its peak with the vectors' sealer key
// under another protected header, then verifies it with the sealer's ES256
// key.
func TestInclusionReceiptRefusesAlgOtherThanES256(t *testing.T) {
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

	// re-sign signs the Sig_structure of protected over the peak, low-s or
	// its high-s twin.
	resign := func(t *testing.T, protected []byte, highS bool) []byte {
		t.Helper()
		r, err := DecodeInclusionReceipt(kat39Bytes(t, row.ReceiptHex))
		require.NoError(t, err)
		digest := sha256.Sum256(SigStructure(protected, peak))
		rr, ss, err := ecdsa.Sign(rand.Reader, key, digest[:])
		require.NoError(t, err)
		if (ss.Cmp(new(big.Int).Rsh(n, 1)) > 0) != highS {
			ss = new(big.Int).Sub(n, ss)
		}
		sig := make([]byte, 64)
		rr.FillBytes(sig[:32])
		ss.FillBytes(sig[32:])
		r.ProtectedHeader, r.Signature = protected, sig
		out, err := EncodeInclusionReceipt(r)
		require.NoError(t, err)
		return out
	}
	original, err := DecodeInclusionReceipt(kat39Bytes(t, row.ReceiptHex))
	require.NoError(t, err)

	// {1: -35, 4: kid, 395: 3}
	alg35 := kat39Bytes(t, "a301382204505b342dbc6841236c8ba13135db640c5919018b03")

	// {4: kid, 395: 3}: no alg
	noAlg := kat39Bytes(t, "a204505b342dbc6841236c8ba13135db640c5919018b03")
	// {1: -7.0 as a half float, 4: kid, 395: 3}: an alg that is not an integer
	algFloat := kat39Bytes(t, "a301f9c70004505b342dbc6841236c8ba13135db640c5919018b03")

	t.Run("alg -7 still verifies", func(t *testing.T) {
		got, err := VerifyInclusionReceipt(resign(t, original.ProtectedHeader, false), verifier, entry)
		require.NoError(t, err)
		require.Equal(t, peak, got.Peak)
	})
	t.Run("alg -35 is signature_invalid", func(t *testing.T) {
		_, err := VerifyInclusionReceipt(resign(t, alg35, false), verifier, entry)
		require.ErrorIs(t, err, ErrSealVerifyFailed)
		require.NotErrorIs(t, err, ErrSignatureMalleable)
	})
	t.Run("alg -35 high-s twin is refused", func(t *testing.T) {
		_, err := VerifyInclusionReceipt(resign(t, alg35, true), verifier, entry)
		require.ErrorIs(t, err, ErrSealVerifyFailed)
		require.ErrorIs(t, err, ErrSignatureMalleable)
	})
	t.Run("no alg is signature_invalid", func(t *testing.T) {
		_, err := VerifyInclusionReceipt(resign(t, noAlg, false), verifier, entry)
		require.ErrorIs(t, err, ErrSealVerifyFailed)
		require.NotErrorIs(t, err, ErrSignatureMalleable)
	})
	t.Run("no alg high-s twin is refused", func(t *testing.T) {
		_, err := VerifyInclusionReceipt(resign(t, noAlg, true), verifier, entry)
		require.ErrorIs(t, err, ErrSignatureMalleable)
	})
	t.Run("non-integer alg high-s twin is refused", func(t *testing.T) {
		_, err := VerifyInclusionReceipt(resign(t, algFloat, true), verifier, entry)
		require.ErrorIs(t, err, ErrSignatureMalleable)
	})
	// The alg refusal comes after the path walk: a receipt whose path is
	// refused keeps that reason whatever its protected header says. No
	// re-signing, the refusal precedes the signature check.
	for _, name := range []string{"reject/path-bound-63", "reject/short-path-element"} {
		var receiptHex, digestHex string
		for _, r := range f.InclusionReceipts {
			if r.Name == name {
				receiptHex, digestHex = r.ReceiptHex, r.Entry.EntryDigestHex
			}
		}
		require.NotEmpty(t, receiptHex, name)
		for hname, protected := range map[string][]byte{"no alg": noAlg, "alg -35": alg35} {
			t.Run(name+" with "+hname+" keeps its path reason", func(t *testing.T) {
				r, err := DecodeInclusionReceipt(kat39Bytes(t, receiptHex))
				require.NoError(t, err)
				r.ProtectedHeader = protected
				out, err := EncodeInclusionReceipt(r)
				require.NoError(t, err)
				_, err = VerifyInclusionReceipt(out, verifier, kat39Bytes(t, digestHex))
				require.Error(t, err)
				require.NotErrorIs(t, err, ErrSealVerifyFailed)
				require.True(t, errors.Is(err, ErrPathTooLong) || errors.Is(err, ErrReceiptMalformed), "%v", err)
			})
		}
	}
}
