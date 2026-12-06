// Package vcrypto is OpenVault's crypto core. It wraps Go standard library
// primitives only; it never implements a cipher or signature scheme itself.
//
// Every ciphertext produced here carries a self-describing header:
//
//	[format_version:1][algo_id:1][key_id:4 big-endian][nonce][ciphertext||tag]
//
// The header is authenticated as part of the AEAD additional data, so a
// tampered header fails decryption. The header is the crypto-agility
// mechanism: a new algorithm gets a new algo_id, old data stays readable.
package vcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// FormatV1 is the current ciphertext header format.
	FormatV1 byte = 0x01

	// AlgAES256GCM is AES-256 in GCM mode with a random 96-bit nonce.
	AlgAES256GCM byte = 0x01

	// KeySize is the size of every symmetric key in the hierarchy.
	KeySize = 32

	headerLen = 1 + 1 + 4
	gcmNonce  = 12
	gcmTag    = 16
)

var (
	ErrCiphertextTooShort = errors.New("vcrypto: ciphertext too short")
	ErrUnknownFormat      = errors.New("vcrypto: unknown ciphertext format")
	ErrUnknownAlgorithm   = errors.New("vcrypto: unknown algorithm")
	ErrDecrypt            = errors.New("vcrypto: message authentication failed")
	ErrKeySize            = errors.New("vcrypto: key must be 32 bytes")
)

// RandomBytes returns n bytes from the operating system CSPRNG.
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("vcrypto: reading random bytes: %w", err)
	}
	return b, nil
}

// NewKey returns a fresh 256-bit key.
func NewKey() ([]byte, error) { return RandomBytes(KeySize) }

// Header describes a parsed ciphertext header.
type Header struct {
	Format byte
	Alg    byte
	KeyID  uint32
}

// ParseHeader reads the header of a ciphertext without decrypting it.
func ParseHeader(blob []byte) (Header, error) {
	if len(blob) < headerLen {
		return Header{}, ErrCiphertextTooShort
	}
	h := Header{Format: blob[0], Alg: blob[1], KeyID: binary.BigEndian.Uint32(blob[2:6])}
	if h.Format != FormatV1 {
		return h, ErrUnknownFormat
	}
	if h.Alg != AlgAES256GCM {
		return h, ErrUnknownAlgorithm
	}
	return h, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, ErrKeySize
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func fullAAD(header, aad []byte) []byte {
	out := make([]byte, 0, len(header)+len(aad))
	out = append(out, header...)
	return append(out, aad...)
}

// Encrypt seals plaintext under key with AES-256-GCM. keyID is recorded in
// the header so the caller can find the right key version on decrypt. aad
// binds the ciphertext to its context (for example namespace and path).
func Encrypt(key []byte, keyID uint32, plaintext, aad []byte) ([]byte, error) {
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, headerLen+gcmNonce, headerLen+gcmNonce+len(plaintext)+gcmTag)
	out[0] = FormatV1
	out[1] = AlgAES256GCM
	binary.BigEndian.PutUint32(out[2:6], keyID)
	nonce := out[headerLen : headerLen+gcmNonce]
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("vcrypto: nonce: %w", err)
	}
	return aead.Seal(out, nonce, plaintext, fullAAD(out[:headerLen], aad)), nil
}

// Decrypt opens a ciphertext produced by Encrypt. The same aad must be given.
func Decrypt(key []byte, blob, aad []byte) ([]byte, error) {
	if _, err := ParseHeader(blob); err != nil {
		return nil, err
	}
	if len(blob) < headerLen+gcmNonce+gcmTag {
		return nil, ErrCiphertextTooShort
	}
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := blob[headerLen : headerLen+gcmNonce]
	pt, err := aead.Open(nil, nonce, blob[headerLen+gcmNonce:], fullAAD(blob[:headerLen], aad))
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// Zero overwrites b with zeros. Best effort: the Go GC may have copied it.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
	// Prevent the compiler from optimising the loop away.
	_ = b
}
