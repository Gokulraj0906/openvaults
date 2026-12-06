// Package transit is encryption-as-a-service: applications send data to be
// encrypted, decrypted, signed or verified, and never see key material.
//
// Ciphertexts and signatures are strings of the form
//
//	ov:v<version>:<base64>
//
// so they are safe to store in any database column, and record which key
// version produced them (crypto agility and lazy rotation).
package transit

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gokulraj0906/openvaults/internal/barrier"
	"github.com/gokulraj0906/openvaults/internal/vcrypto"
)

const (
	ns = "transit"

	TypeAES256GCM = "aes256-gcm"
	TypeEd25519   = "ed25519"
	TypeECDSAP256 = "ecdsa-p256"
	TypeMLDSA65   = "ml-dsa-65"
	TypeHybrid    = "hybrid-ed25519-ml-dsa-65"

	sigContext = "openvault-transit-v1"

	// AES-GCM with random 96-bit nonces: rotate well before 2^32 messages.
	maxEncryptionsPerVersion = 1 << 32
	rotateAt                 = maxEncryptionsPerVersion - (1 << 24)
	reserveBlock             = 4096
)

var (
	ErrKeyNotFound    = errors.New("transit key not found")
	ErrKeyExists      = errors.New("transit key already exists")
	ErrUnsupported    = errors.New("operation not supported by this key type")
	ErrBadCiphertext  = errors.New("invalid ciphertext")
	ErrVersionTooOld  = errors.New("ciphertext key version is below min_decryption_version")
	ErrDeleteDisabled = errors.New("deletion is not allowed for this key; set deletion_allowed=true first")
	nameRe            = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
)

// KeyTypes lists supported key types.
var KeyTypes = []string{TypeAES256GCM, TypeEd25519, TypeECDSAP256, TypeMLDSA65, TypeHybrid}

type keyVersion struct {
	Material []byte `json:"material"`
	Created  int64  `json:"created"`
}

// Key is the stored form of a transit key.
type Key struct {
	Name                 string              `json:"name"`
	Type                 string              `json:"type"`
	Versions             map[int]*keyVersion `json:"versions"`
	Latest               int                 `json:"latest"`
	MinDecryptionVersion int                 `json:"min_decryption_version"`
	MinEncryptionVersion int                 `json:"min_encryption_version"`
	DeletionAllowed      bool                `json:"deletion_allowed"`
	AutoRotatePeriod     int64               `json:"auto_rotate_period"` // seconds, 0 = off
	EncCount             uint64              `json:"enc_count"`          // reserved encryptions on Latest
	Created              int64               `json:"created"`

	reserved uint64 // in-memory: remaining encryptions in the current reservation
}

// KeyInfo is the public description of a key (no private material).
type KeyInfo struct {
	Name                 string            `json:"name"`
	Type                 string            `json:"type"`
	LatestVersion        int               `json:"latest_version"`
	MinDecryptionVersion int               `json:"min_decryption_version"`
	MinEncryptionVersion int               `json:"min_encryption_version"`
	DeletionAllowed      bool              `json:"deletion_allowed"`
	AutoRotatePeriod     string            `json:"auto_rotate_period"`
	SupportsEncryption   bool              `json:"supports_encryption"`
	SupportsSigning      bool              `json:"supports_signing"`
	Versions             map[string]int64  `json:"versions"`
	PublicKeys           map[string]string `json:"public_keys,omitempty"`
	CreatedTime          time.Time         `json:"created_time"`
}

// Engine is the transit engine.
type Engine struct {
	b     *barrier.Barrier
	mu    sync.Mutex // guards cache and serialises key mutations
	cache map[string]*Key
}

// New returns a transit engine.
func New(b *barrier.Barrier) *Engine { return &Engine{b: b, cache: map[string]*Key{}} }

// Reset drops cached key material (called on seal).
func (e *Engine) Reset() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, k := range e.cache {
		for _, v := range k.Versions {
			vcrypto.Zero(v.Material)
		}
	}
	e.cache = map[string]*Key{}
}

// ValidName reports whether a key name is acceptable.
func ValidName(n string) bool { return nameRe.MatchString(n) }

func isEncryption(t string) bool { return t == TypeAES256GCM }

func genMaterial(t string) ([]byte, error) {
	switch t {
	case TypeAES256GCM, TypeEd25519, TypeMLDSA65:
		return vcrypto.RandomBytes(32)
	case TypeHybrid:
		return vcrypto.NewHybridSeed()
	case TypeECDSAP256:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		return k.Bytes()
	}
	return nil, fmt.Errorf("unsupported key type %q (supported: %s)", t, strings.Join(KeyTypes, ", "))
}

// loadLocked returns the key, from cache or storage. e.mu must be held.
func (e *Engine) loadLocked(ctx context.Context, name string) (*Key, error) {
	if !ValidName(name) {
		return nil, fmt.Errorf("invalid key name")
	}
	if k := e.cache[name]; k != nil {
		return k, nil
	}
	raw, err := e.b.Get(ctx, ns, "key/"+name)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, ErrKeyNotFound
	}
	var k Key
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, err
	}
	e.cache[name] = &k
	return &k, nil
}

func (e *Engine) saveLocked(ctx context.Context, k *Key) error {
	raw, err := json.Marshal(k)
	if err != nil {
		return err
	}
	defer vcrypto.Zero(raw)
	if err := e.b.Put(ctx, ns, "key/"+k.Name, raw); err != nil {
		delete(e.cache, k.Name) // force reload from storage
		return err
	}
	e.cache[k.Name] = k
	return nil
}

// CreateKey creates a named key.
func (e *Engine) CreateKey(ctx context.Context, name, typ string, autoRotate time.Duration) (*KeyInfo, error) {
	if typ == "" {
		typ = TypeAES256GCM
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, err := e.loadLocked(ctx, name); err == nil {
		return nil, ErrKeyExists
	} else if !errors.Is(err, ErrKeyNotFound) {
		return nil, err
	}
	mat, err := genMaterial(typ)
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	k := &Key{
		Name: name, Type: typ, Latest: 1, MinDecryptionVersion: 1,
		Versions:         map[int]*keyVersion{1: {Material: mat, Created: now}},
		AutoRotatePeriod: int64(autoRotate / time.Second), Created: now,
	}
	if err := e.saveLocked(ctx, k); err != nil {
		return nil, err
	}
	return k.info()
}

func (k *Key) info() (*KeyInfo, error) {
	ki := &KeyInfo{
		Name: k.Name, Type: k.Type, LatestVersion: k.Latest,
		MinDecryptionVersion: k.MinDecryptionVersion, MinEncryptionVersion: k.MinEncryptionVersion,
		DeletionAllowed: k.DeletionAllowed, SupportsEncryption: isEncryption(k.Type),
		SupportsSigning: !isEncryption(k.Type), Versions: map[string]int64{},
		AutoRotatePeriod: (time.Duration(k.AutoRotatePeriod) * time.Second).String(),
		CreatedTime:      time.Unix(k.Created, 0).UTC(),
	}
	if !isEncryption(k.Type) {
		ki.PublicKeys = map[string]string{}
	}
	for v, kv := range k.Versions {
		ki.Versions[strconv.Itoa(v)] = kv.Created
		if !isEncryption(k.Type) {
			pub, err := publicKey(k.Type, kv.Material)
			if err != nil {
				return nil, err
			}
			ki.PublicKeys[strconv.Itoa(v)] = base64.StdEncoding.EncodeToString(pub)
		}
	}
	return ki, nil
}

// publicKey returns the public key encoding for a signing key:
// ed25519 raw 32 bytes; ecdsa PKIX DER; ml-dsa raw; hybrid ed25519||ml-dsa.
func publicKey(typ string, mat []byte) ([]byte, error) {
	switch typ {
	case TypeEd25519:
		return ed25519.NewKeyFromSeed(mat).Public().(ed25519.PublicKey), nil
	case TypeECDSAP256:
		k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), mat)
		if err != nil {
			return nil, err
		}
		return x509.MarshalPKIXPublicKey(&k.PublicKey)
	case TypeMLDSA65:
		k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mat)
		if err != nil {
			return nil, err
		}
		return k.PublicKey().Bytes(), nil
	case TypeHybrid:
		k, err := vcrypto.HybridFromSeed(mat, sigContext)
		if err != nil {
			return nil, err
		}
		return k.PublicKey(), nil
	}
	return nil, ErrUnsupported
}

// ReadKey returns public information about a key.
func (e *Engine) ReadKey(ctx context.Context, name string) (*KeyInfo, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	k, err := e.loadLocked(ctx, name)
	if err != nil {
		return nil, err
	}
	if err := e.maybeAutoRotateLocked(ctx, k); err != nil {
		return nil, err
	}
	return k.info()
}

// ListKeys returns key names.
func (e *Engine) ListKeys(ctx context.Context) ([]string, error) {
	out, err := e.b.List(ctx, ns, "key/")
	sort.Strings(out)
	return out, err
}

// KeyConfig holds optional key settings.
type KeyConfig struct {
	MinDecryptionVersion *int    `json:"min_decryption_version"`
	MinEncryptionVersion *int    `json:"min_encryption_version"`
	DeletionAllowed      *bool   `json:"deletion_allowed"`
	AutoRotatePeriod     *string `json:"auto_rotate_period"`
}

// Configure updates key settings.
func (e *Engine) Configure(ctx context.Context, name string, c KeyConfig, parseTTL func(string) (time.Duration, error)) (*KeyInfo, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	k, err := e.loadLocked(ctx, name)
	if err != nil {
		return nil, err
	}
	cp := *k
	if c.MinDecryptionVersion != nil {
		v := *c.MinDecryptionVersion
		if v < 1 || v > k.Latest {
			return nil, fmt.Errorf("min_decryption_version must be between 1 and %d", k.Latest)
		}
		cp.MinDecryptionVersion = v
	}
	if c.MinEncryptionVersion != nil {
		v := *c.MinEncryptionVersion
		if v != 0 && (v < cp.MinDecryptionVersion || v > k.Latest) {
			return nil, fmt.Errorf("min_encryption_version must be 0 (latest) or between min_decryption_version and %d", k.Latest)
		}
		cp.MinEncryptionVersion = v
	}
	if c.DeletionAllowed != nil {
		cp.DeletionAllowed = *c.DeletionAllowed
	}
	if c.AutoRotatePeriod != nil {
		d, err := parseTTL(*c.AutoRotatePeriod)
		if err != nil {
			return nil, err
		}
		if d != 0 && d < time.Hour {
			return nil, fmt.Errorf("auto_rotate_period must be 0 (off) or at least 1h")
		}
		cp.AutoRotatePeriod = int64(d / time.Second)
	}
	if err := e.saveLocked(ctx, &cp); err != nil {
		return nil, err
	}
	return cp.info()
}

// DeleteKey removes a key permanently (requires deletion_allowed).
func (e *Engine) DeleteKey(ctx context.Context, name string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	k, err := e.loadLocked(ctx, name)
	if err != nil {
		return err
	}
	if !k.DeletionAllowed {
		return ErrDeleteDisabled
	}
	if err := e.b.Delete(ctx, ns, "key/"+name); err != nil {
		return err
	}
	delete(e.cache, name)
	return nil
}

// Rotate adds a new key version.
func (e *Engine) Rotate(ctx context.Context, name string) (*KeyInfo, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	k, err := e.loadLocked(ctx, name)
	if err != nil {
		return nil, err
	}
	if err := e.rotateLocked(ctx, k); err != nil {
		return nil, err
	}
	return e.cache[name].info()
}

func (e *Engine) rotateLocked(ctx context.Context, k *Key) error {
	mat, err := genMaterial(k.Type)
	if err != nil {
		return err
	}
	cp := *k
	cp.Versions = make(map[int]*keyVersion, len(k.Versions)+1)
	for v, kv := range k.Versions {
		cp.Versions[v] = kv
	}
	cp.Latest = k.Latest + 1
	cp.Versions[cp.Latest] = &keyVersion{Material: mat, Created: time.Now().Unix()}
	cp.EncCount, cp.reserved = 0, 0
	return e.saveLocked(ctx, &cp)
}

func (e *Engine) maybeAutoRotateLocked(ctx context.Context, k *Key) error {
	if k.AutoRotatePeriod <= 0 {
		return nil
	}
	if time.Since(time.Unix(k.Versions[k.Latest].Created, 0)) >= time.Duration(k.AutoRotatePeriod)*time.Second {
		return e.rotateLocked(ctx, k)
	}
	return nil
}

// encryptionKey picks the version for a new encryption, enforcing the
// per-version message limit for AES-GCM (auto-rotating near the limit).
func (e *Engine) encryptionKey(ctx context.Context, name string) (int, []byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	k, err := e.loadLocked(ctx, name)
	if err != nil {
		return 0, nil, err
	}
	if !isEncryption(k.Type) {
		return 0, nil, ErrUnsupported
	}
	if err := e.maybeAutoRotateLocked(ctx, k); err != nil {
		return 0, nil, err
	}
	k = e.cache[name]
	if k.MinEncryptionVersion == 0 || k.MinEncryptionVersion == k.Latest {
		if k.reserved == 0 {
			if k.EncCount+reserveBlock >= rotateAt {
				if err := e.rotateLocked(ctx, k); err != nil {
					return 0, nil, err
				}
				k = e.cache[name]
			}
			cp := *k
			cp.EncCount += reserveBlock
			if err := e.saveLocked(ctx, &cp); err != nil {
				return 0, nil, err
			}
			k = e.cache[name]
			k.reserved = reserveBlock
		}
		k.reserved--
		return k.Latest, k.Versions[k.Latest].Material, nil
	}
	v := k.MinEncryptionVersion
	return v, k.Versions[v].Material, nil
}

func (e *Engine) versionKey(ctx context.Context, name string, v int, forDecrypt bool) (*Key, []byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	k, err := e.loadLocked(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	if forDecrypt && v < k.MinDecryptionVersion {
		return nil, nil, ErrVersionTooOld
	}
	kv := k.Versions[v]
	if kv == nil {
		return nil, nil, fmt.Errorf("%w: unknown key version %d", ErrBadCiphertext, v)
	}
	return k, kv.Material, nil
}

func aad(name string, context []byte) []byte {
	out := []byte("transit\x00" + name + "\x00")
	return append(out, context...)
}

func encode(v int, blob []byte) string {
	return "ov:v" + strconv.Itoa(v) + ":" + base64.StdEncoding.EncodeToString(blob)
}

func decode(s string) (int, []byte, error) {
	parts := strings.SplitN(s, ":", 3)
	if len(parts) != 3 || parts[0] != "ov" || !strings.HasPrefix(parts[1], "v") {
		return 0, nil, ErrBadCiphertext
	}
	v, err := strconv.Atoi(parts[1][1:])
	if err != nil || v < 1 {
		return 0, nil, ErrBadCiphertext
	}
	blob, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return 0, nil, ErrBadCiphertext
	}
	return v, blob, nil
}

// Encrypt encrypts plaintext. context is optional AAD that must be given
// again on decrypt.
func (e *Engine) Encrypt(ctx context.Context, name string, plaintext, context []byte) (string, int, error) {
	v, key, err := e.encryptionKey(ctx, name)
	if err != nil {
		return "", 0, err
	}
	if v < 1 || uint64(v) > math.MaxUint32 {
		return "", 0, fmt.Errorf("transit: key version %d out of range", v)
	}
	blob, err := vcrypto.Encrypt(key, uint32(v), plaintext, aad(name, context))
	if err != nil {
		return "", 0, err
	}
	return encode(v, blob), v, nil
}

// Decrypt reverses Encrypt.
func (e *Engine) Decrypt(ctx context.Context, name, ciphertext string, context []byte) ([]byte, error) {
	v, blob, err := decode(ciphertext)
	if err != nil {
		return nil, err
	}
	h, err := vcrypto.ParseHeader(blob)
	if err != nil || int(h.KeyID) != v {
		return nil, ErrBadCiphertext
	}
	k, key, err := e.versionKey(ctx, name, v, true)
	if err != nil {
		return nil, err
	}
	if !isEncryption(k.Type) {
		return nil, ErrUnsupported
	}
	pt, err := vcrypto.Decrypt(key, blob, aad(name, context))
	if err != nil {
		return nil, fmt.Errorf("%w: authentication failed (wrong key, context or tampered data)", ErrBadCiphertext)
	}
	return pt, nil
}

// Rewrap re-encrypts a ciphertext under the latest key version without
// returning the plaintext to the caller.
func (e *Engine) Rewrap(ctx context.Context, name, ciphertext string, context []byte) (string, int, error) {
	pt, err := e.Decrypt(ctx, name, ciphertext, context)
	if err != nil {
		return "", 0, err
	}
	defer vcrypto.Zero(pt)
	return e.Encrypt(ctx, name, pt, context)
}

// DataKey generates a fresh 256-bit data key and returns it wrapped by the
// named key (envelope encryption, like a cloud KMS GenerateDataKey).
func (e *Engine) DataKey(ctx context.Context, name string, context []byte, bits int) ([]byte, string, int, error) {
	if bits == 0 {
		bits = 256
	}
	if bits != 128 && bits != 256 && bits != 512 {
		return nil, "", 0, fmt.Errorf("bits must be 128, 256 or 512")
	}
	dk, err := vcrypto.RandomBytes(bits / 8)
	if err != nil {
		return nil, "", 0, err
	}
	ct, v, err := e.Encrypt(ctx, name, dk, context)
	if err != nil {
		return nil, "", 0, err
	}
	return dk, ct, v, nil
}

func hmacKey(material []byte) ([]byte, error) {
	return vcrypto.DeriveKey(material, nil, "openvault-transit-hmac-v1", 32)
}

// HMAC computes HMAC-SHA256 with a key derived from the named key.
func (e *Engine) HMAC(ctx context.Context, name string, input []byte) (string, error) {
	e.mu.Lock()
	k, err := e.loadLocked(ctx, name)
	var v int
	var mat []byte
	if err == nil {
		v = k.Latest
		mat = k.Versions[v].Material
	}
	e.mu.Unlock()
	if err != nil {
		return "", err
	}
	if !isEncryption(k.Type) {
		return "", ErrUnsupported
	}
	hk, err := hmacKey(mat)
	if err != nil {
		return "", err
	}
	defer vcrypto.Zero(hk)
	return encode(v, vcrypto.HMACSHA256(hk, input)), nil
}

// VerifyHMAC checks an HMAC produced by HMAC.
func (e *Engine) VerifyHMAC(ctx context.Context, name string, input []byte, mac string) (bool, error) {
	v, want, err := decode(mac)
	if err != nil {
		return false, err
	}
	k, mat, err := e.versionKey(ctx, name, v, true)
	if err != nil {
		return false, err
	}
	if !isEncryption(k.Type) {
		return false, ErrUnsupported
	}
	hk, err := hmacKey(mat)
	if err != nil {
		return false, err
	}
	defer vcrypto.Zero(hk)
	return hmac.Equal(vcrypto.HMACSHA256(hk, input), want), nil
}

// Sign signs input with the latest version of a signing key.
func (e *Engine) Sign(ctx context.Context, name string, input []byte) (string, int, error) {
	e.mu.Lock()
	k, err := e.loadLocked(ctx, name)
	if err == nil {
		err = e.maybeAutoRotateLocked(ctx, k)
		k = e.cache[name]
	}
	var v int
	var mat []byte
	var typ string
	if err == nil && k != nil {
		v, typ = k.Latest, k.Type
		mat = k.Versions[v].Material
	}
	e.mu.Unlock()
	if err != nil {
		return "", 0, err
	}
	var sig []byte
	switch typ {
	case TypeEd25519:
		sig = ed25519.Sign(ed25519.NewKeyFromSeed(mat), input)
	case TypeECDSAP256:
		pk, perr := ecdsa.ParseRawPrivateKey(elliptic.P256(), mat)
		if perr != nil {
			return "", 0, perr
		}
		d := sha256.Sum256(input)
		sig, err = ecdsa.SignASN1(rand.Reader, pk, d[:])
	case TypeMLDSA65:
		pk, perr := mldsa.NewPrivateKey(mldsa.MLDSA65(), mat)
		if perr != nil {
			return "", 0, perr
		}
		sig, err = pk.Sign(rand.Reader, input, &mldsa.Options{Context: sigContext})
	case TypeHybrid:
		hk, herr := vcrypto.HybridFromSeed(mat, sigContext)
		if herr != nil {
			return "", 0, herr
		}
		sig, err = hk.Sign(input)
	default:
		return "", 0, ErrUnsupported
	}
	if err != nil {
		return "", 0, err
	}
	return encode(v, sig), v, nil
}

// Verify checks a signature produced by Sign.
func (e *Engine) Verify(ctx context.Context, name string, input []byte, signature string) (bool, error) {
	v, sig, err := decode(signature)
	if err != nil {
		return false, err
	}
	k, mat, err := e.versionKey(ctx, name, v, false)
	if err != nil {
		return false, err
	}
	pub, err := publicKey(k.Type, mat)
	if err != nil {
		return false, err
	}
	switch k.Type {
	case TypeEd25519:
		return ed25519.Verify(ed25519.PublicKey(pub), input, sig), nil
	case TypeECDSAP256:
		pk, err := x509.ParsePKIXPublicKey(pub)
		if err != nil {
			return false, err
		}
		d := sha256.Sum256(input)
		return ecdsa.VerifyASN1(pk.(*ecdsa.PublicKey), d[:], sig), nil
	case TypeMLDSA65:
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pub)
		if err != nil {
			return false, err
		}
		return mldsa.Verify(pk, input, sig, &mldsa.Options{Context: sigContext}) == nil, nil
	case TypeHybrid:
		return vcrypto.VerifyHybrid(pub, input, sig, sigContext) == nil, nil
	}
	return false, ErrUnsupported
}
