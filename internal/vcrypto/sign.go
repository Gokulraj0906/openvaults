package vcrypto

import (
	"crypto"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
)

// Hybrid signatures: Ed25519 (classical) plus ML-DSA-65 (FIPS 204,
// post-quantum). A hybrid signature verifies only if BOTH halves verify,
// so a break of either scheme alone does not allow forgery.
//
// Signature layout: [ed25519 sig: 64][ml-dsa-65 sig: 3309]
// Public key layout: [ed25519 pub: 32][ml-dsa-65 pub: 1952]
// Private key (seed) layout: [ed25519 seed: 32][ml-dsa seed: 32]

const (
	HybridSeedSize      = ed25519.SeedSize + 32
	HybridPublicKeySize = ed25519.PublicKeySize + mldsa.MLDSA65PublicKeySize
	HybridSignatureSize = ed25519.SignatureSize + mldsa.MLDSA65SignatureSize
)

var ErrBadSignature = errors.New("vcrypto: signature verification failed")

// HybridKey is an Ed25519 + ML-DSA-65 key pair.
type HybridKey struct {
	ed  ed25519.PrivateKey
	pq  *mldsa.PrivateKey
	ctx string
}

// NewHybridSeed returns a fresh random seed for a hybrid key.
func NewHybridSeed() ([]byte, error) { return RandomBytes(HybridSeedSize) }

// HybridFromSeed builds a hybrid key. context is an application domain
// separator (for example "openvault-audit-v1"), max 255 bytes.
func HybridFromSeed(seed []byte, context string) (*HybridKey, error) {
	if len(seed) != HybridSeedSize {
		return nil, errors.New("vcrypto: bad hybrid seed size")
	}
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[ed25519.SeedSize:])
	if err != nil {
		return nil, err
	}
	return &HybridKey{ed: ed25519.NewKeyFromSeed(seed[:ed25519.SeedSize]), pq: pq, ctx: context}, nil
}

// PublicKey returns the concatenated public key.
func (k *HybridKey) PublicKey() []byte {
	out := make([]byte, 0, HybridPublicKeySize)
	out = append(out, k.ed.Public().(ed25519.PublicKey)...)
	return append(out, k.pq.PublicKey().Bytes()...)
}

// Sign produces a hybrid signature over msg.
func (k *HybridKey) Sign(msg []byte) ([]byte, error) {
	edSig, err := k.ed.Sign(nil, msg, &ed25519.Options{Context: k.ctx, Hash: crypto.Hash(0)})
	if err != nil {
		return nil, err
	}
	pqSig, err := k.pq.Sign(nil, msg, &mldsa.Options{Context: k.ctx})
	if err != nil {
		return nil, err
	}
	return append(edSig, pqSig...), nil
}

// VerifyHybrid checks a hybrid signature against a concatenated public key.
func VerifyHybrid(pub, msg, sig []byte, context string) error {
	if len(pub) != HybridPublicKeySize || len(sig) != HybridSignatureSize {
		return ErrBadSignature
	}
	edPub := ed25519.PublicKey(pub[:ed25519.PublicKeySize])
	if err := ed25519.VerifyWithOptions(edPub, msg, sig[:ed25519.SignatureSize], &ed25519.Options{Context: context}); err != nil {
		return ErrBadSignature
	}
	pqPub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub[ed25519.PublicKeySize:])
	if err != nil {
		return ErrBadSignature
	}
	if err := mldsa.Verify(pqPub, msg, sig[ed25519.SignatureSize:], &mldsa.Options{Context: context}); err != nil {
		return ErrBadSignature
	}
	return nil
}

// DeriveKey derives a sub-key with HKDF-SHA256.
func DeriveKey(secret, salt []byte, info string, n int) ([]byte, error) {
	return hkdf.Key(sha256.New, secret, salt, info, n)
}

// HMACSHA256 computes HMAC-SHA256(key, msg).
func HMACSHA256(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}
