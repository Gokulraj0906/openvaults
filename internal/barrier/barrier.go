// Package barrier is the single encrypt/decrypt boundary between OpenVault
// and physical storage. No engine touches storage directly: everything
// goes through Barrier, which only ever hands ciphertext to the backend.
//
// Key hierarchy:
//
//	unseal key (never stored; Shamir-split)
//	  └─ keyring: KEK versions          stored at core/keyring, encrypted by the unseal key
//	       └─ namespace keys (per ns)   stored at core/nskey/<ns>, encrypted by the active KEK
//	            └─ DEK (per write)      wrapped by the active namespace key, stored inline
//	                 └─ value           AES-256-GCM, AAD = ns + path
package barrier

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gokulraj0906/openvaults/internal/storage"
	"github.com/gokulraj0906/openvaults/internal/vcrypto"
)

const (
	keyKeyring  = "core/keyring"
	prefixNSKey = "core/nskey/"
	prefixData  = "d/"

	envelopeMagic byte = 0x02
)

var (
	ErrSealed         = errors.New("vault is sealed")
	ErrNotInitialized = errors.New("vault is not initialized")
	ErrAlreadyInit    = errors.New("vault is already initialized")
	ErrBadUnsealKey   = errors.New("unseal key is invalid")
	ErrBadPath        = errors.New("invalid path")
	ErrCorrupt        = errors.New("stored entry is corrupt or was tampered with")
)

var nsRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ring is a versioned set of keys with one active version.
type ring struct {
	Active  uint32            `json:"active"`
	Keys    map[uint32][]byte `json:"keys"`
	Created map[uint32]int64  `json:"created"`
}

func newRing() (*ring, error) {
	k, err := vcrypto.NewKey()
	if err != nil {
		return nil, err
	}
	return &ring{Active: 1, Keys: map[uint32][]byte{1: k}, Created: map[uint32]int64{1: time.Now().Unix()}}, nil
}

func (r *ring) rotate() (uint32, error) {
	k, err := vcrypto.NewKey()
	if err != nil {
		return 0, err
	}
	next := r.Active + 1
	r.Keys[next] = k
	r.Created[next] = time.Now().Unix()
	r.Active = next
	return next, nil
}

func (r *ring) zero() {
	for _, k := range r.Keys {
		vcrypto.Zero(k)
	}
}

// Barrier encrypts everything written to the backend.
type Barrier struct {
	be storage.Backend

	mu        sync.RWMutex
	sealed    bool
	unsealKey []byte // held only while unsealed; zeroed on seal
	keyring   *ring
	ns        map[string]*ring
	nsMu      sync.Mutex // serialises namespace key creation/rotation
}

// New returns a sealed barrier over be.
func New(be storage.Backend) *Barrier {
	return &Barrier{be: be, sealed: true, ns: make(map[string]*ring)}
}

// Backend exposes the raw backend for unencrypted bookkeeping that must be
// readable while sealed (seal configuration). Engines must not use it.
func (b *Barrier) Backend() storage.Backend { return b.be }

// Initialized reports whether a keyring exists.
func (b *Barrier) Initialized(ctx context.Context) (bool, error) {
	e, err := b.be.Get(ctx, keyKeyring)
	return e != nil, err
}

// Initialize creates the keyring protected by unsealKey. The barrier stays sealed.
func (b *Barrier) Initialize(ctx context.Context, unsealKey []byte) error {
	r, err := newRing()
	if err != nil {
		return err
	}
	defer r.zero()
	blob, err := sealRing(unsealKey, 0, r, keyKeyring)
	if err != nil {
		return err
	}
	if err := b.be.CAS(ctx, keyKeyring, 0, 1, blob); err != nil {
		if errors.Is(err, storage.ErrCASMismatch) {
			return ErrAlreadyInit
		}
		return err
	}
	return nil
}

func sealRing(key []byte, keyID uint32, r *ring, aad string) ([]byte, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	defer vcrypto.Zero(raw)
	return vcrypto.Encrypt(key, keyID, raw, []byte(aad))
}

func openRing(key, blob []byte, aad string) (*ring, error) {
	raw, err := vcrypto.Decrypt(key, blob, []byte(aad))
	if err != nil {
		return nil, err
	}
	defer vcrypto.Zero(raw)
	var r ring
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, ErrCorrupt
	}
	if r.Keys == nil || r.Keys[r.Active] == nil {
		return nil, ErrCorrupt
	}
	if r.Created == nil {
		r.Created = map[uint32]int64{}
	}
	return &r, nil
}

// VerifyUnsealKey checks a candidate unseal key without unsealing.
func (b *Barrier) VerifyUnsealKey(ctx context.Context, unsealKey []byte) error {
	e, err := b.be.Get(ctx, keyKeyring)
	if err != nil {
		return err
	}
	if e == nil {
		return ErrNotInitialized
	}
	r, err := openRing(unsealKey, e.Value, keyKeyring)
	if err != nil {
		return ErrBadUnsealKey
	}
	r.zero()
	return nil
}

// Unseal decrypts the keyring and opens the barrier.
func (b *Barrier) Unseal(ctx context.Context, unsealKey []byte) error {
	e, err := b.be.Get(ctx, keyKeyring)
	if err != nil {
		return err
	}
	if e == nil {
		return ErrNotInitialized
	}
	r, err := openRing(unsealKey, e.Value, keyKeyring)
	if err != nil {
		return ErrBadUnsealKey
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.keyring != nil {
		b.keyring.zero()
	}
	vcrypto.Zero(b.unsealKey)
	b.unsealKey = append([]byte(nil), unsealKey...)
	b.keyring = r
	b.ns = make(map[string]*ring)
	b.sealed = false
	return nil
}

// Rekey re-encrypts the keyring under a new unseal key. The KEKs and all
// data are unchanged, so this is cheap.
func (b *Barrier) Rekey(ctx context.Context, newUnsealKey []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sealed {
		return ErrSealed
	}
	blob, err := sealRing(newUnsealKey, 0, b.keyring, keyKeyring)
	if err != nil {
		return err
	}
	if err := b.be.Put(ctx, &storage.Entry{Key: keyKeyring, Value: blob}); err != nil {
		return err
	}
	vcrypto.Zero(b.unsealKey)
	b.unsealKey = append([]byte(nil), newUnsealKey...)
	return nil
}

// Seal zeroes all in-memory key material.
func (b *Barrier) Seal() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.keyring != nil {
		b.keyring.zero()
		b.keyring = nil
	}
	vcrypto.Zero(b.unsealKey)
	b.unsealKey = nil
	for _, r := range b.ns {
		r.zero()
	}
	b.ns = make(map[string]*ring)
	b.sealed = true
}

// Sealed reports whether the barrier is sealed.
func (b *Barrier) Sealed() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.sealed
}

// --- namespace keys ---------------------------------------------------

func (b *Barrier) loadNS(ctx context.Context, ns string, create bool) (*ring, error) {
	if !nsRe.MatchString(ns) {
		return nil, fmt.Errorf("%w: bad namespace %q", ErrBadPath, ns)
	}
	b.mu.RLock()
	if b.sealed {
		b.mu.RUnlock()
		return nil, ErrSealed
	}
	r := b.ns[ns]
	b.mu.RUnlock()
	if r != nil {
		return r, nil
	}

	b.nsMu.Lock()
	defer b.nsMu.Unlock()
	b.mu.RLock()
	r = b.ns[ns]
	b.mu.RUnlock()
	if r != nil {
		return r, nil
	}

	e, err := b.be.Get(ctx, prefixNSKey+ns)
	if err != nil {
		return nil, err
	}
	if e != nil {
		r, err = b.openWithKEK(e.Value, prefixNSKey+ns)
		if err != nil {
			return nil, err
		}
	} else {
		if !create {
			return nil, nil
		}
		r, err = newRing()
		if err != nil {
			return nil, err
		}
		blob, err := b.sealWithKEK(r, prefixNSKey+ns)
		if err != nil {
			return nil, err
		}
		if err := b.be.CAS(ctx, prefixNSKey+ns, 0, 1, blob); err != nil {
			return nil, err
		}
	}
	b.mu.Lock()
	if b.sealed {
		b.mu.Unlock()
		r.zero()
		return nil, ErrSealed
	}
	b.ns[ns] = r
	b.mu.Unlock()
	return r, nil
}

func (b *Barrier) sealWithKEK(r *ring, aad string) ([]byte, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.sealed {
		return nil, ErrSealed
	}
	return sealRing(b.keyring.Keys[b.keyring.Active], b.keyring.Active, r, aad)
}

func (b *Barrier) openWithKEK(blob []byte, aad string) (*ring, error) {
	h, err := vcrypto.ParseHeader(blob)
	if err != nil {
		return nil, ErrCorrupt
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.sealed {
		return nil, ErrSealed
	}
	kek := b.keyring.Keys[h.KeyID]
	if kek == nil {
		return nil, fmt.Errorf("%w: unknown KEK version %d", ErrCorrupt, h.KeyID)
	}
	r, err := openRing(kek, blob, aad)
	if err != nil {
		return nil, ErrCorrupt
	}
	return r, nil
}

// --- data path ----------------------------------------------------------

// ValidatePath rejects paths that could escape their namespace or are
// otherwise unsafe.
func ValidatePath(p string) error {
	if p == "" || len(p) > 1024 || strings.HasPrefix(p, "/") || strings.Contains(p, "//") ||
		strings.ContainsAny(p, "\x00\\") {
		return ErrBadPath
	}
	for _, seg := range strings.Split(strings.TrimSuffix(p, "/"), "/") {
		if seg == "." || seg == ".." {
			return ErrBadPath
		}
	}
	return nil
}

func aad(label, ns, path string) []byte {
	return []byte(label + "\x00" + ns + "\x00" + path)
}

func storageKey(ns, path string) string { return prefixData + ns + "/" + path }

func (b *Barrier) encrypt(r *ring, ns, path string, val []byte) ([]byte, error) {
	b.mu.RLock()
	nsID := r.Active
	nsKey := r.Keys[nsID]
	sealed := b.sealed
	b.mu.RUnlock()
	if sealed {
		return nil, ErrSealed
	}
	dek, err := vcrypto.NewKey()
	if err != nil {
		return nil, err
	}
	defer vcrypto.Zero(dek)
	wrapped, err := vcrypto.Encrypt(nsKey, nsID, dek, aad("dek", ns, path))
	if err != nil {
		return nil, err
	}
	data, err := vcrypto.Encrypt(dek, 0, val, aad("data", ns, path))
	if err != nil {
		return nil, err
	}
	if len(wrapped) > math.MaxUint16 {
		return nil, errors.New("barrier: wrapped DEK too large")
	}
	out := make([]byte, 0, 1+4+2+len(wrapped)+len(data))
	out = append(out, envelopeMagic)
	out = binary.BigEndian.AppendUint32(out, nsID)
	out = binary.BigEndian.AppendUint16(out, uint16(len(wrapped))) // #nosec G115 -- bounded by the MaxUint16 check above
	out = append(out, wrapped...)
	return append(out, data...), nil
}

type envelope struct {
	nsID    uint32
	wrapped []byte
	data    []byte
}

func parseEnvelope(blob []byte) (*envelope, error) {
	if len(blob) < 7 || blob[0] != envelopeMagic {
		return nil, ErrCorrupt
	}
	nsID := binary.BigEndian.Uint32(blob[1:5])
	wl := int(binary.BigEndian.Uint16(blob[5:7]))
	if len(blob) < 7+wl {
		return nil, ErrCorrupt
	}
	return &envelope{nsID: nsID, wrapped: blob[7 : 7+wl], data: blob[7+wl:]}, nil
}

func (b *Barrier) unwrapDEK(r *ring, ns, path string, env *envelope) ([]byte, error) {
	b.mu.RLock()
	nsKey := r.Keys[env.nsID]
	sealed := b.sealed
	b.mu.RUnlock()
	if sealed {
		return nil, ErrSealed
	}
	if nsKey == nil {
		return nil, fmt.Errorf("%w: unknown namespace key version %d", ErrCorrupt, env.nsID)
	}
	dek, err := vcrypto.Decrypt(nsKey, env.wrapped, aad("dek", ns, path))
	if err != nil {
		return nil, ErrCorrupt
	}
	return dek, nil
}

func (b *Barrier) decrypt(r *ring, ns, path string, blob []byte) ([]byte, error) {
	env, err := parseEnvelope(blob)
	if err != nil {
		return nil, err
	}
	dek, err := b.unwrapDEK(r, ns, path, env)
	if err != nil {
		return nil, err
	}
	defer vcrypto.Zero(dek)
	pt, err := vcrypto.Decrypt(dek, env.data, aad("data", ns, path))
	if err != nil {
		return nil, ErrCorrupt
	}
	return pt, nil
}

// Get reads and decrypts ns/path. It returns (nil, nil) if it does not exist.
func (b *Barrier) Get(ctx context.Context, ns, path string) ([]byte, error) {
	if err := ValidatePath(path); err != nil {
		return nil, err
	}
	r, err := b.loadNS(ctx, ns, false)
	if err != nil || r == nil {
		return nil, err
	}
	e, err := b.be.Get(ctx, storageKey(ns, path))
	if err != nil || e == nil {
		return nil, err
	}
	return b.decrypt(r, ns, path, e.Value)
}

// Put encrypts and writes ns/path.
func (b *Barrier) Put(ctx context.Context, ns, path string, val []byte) error {
	return b.Txn(ctx, ns, []Op{{Path: path, Value: val}})
}

// Delete removes ns/path.
func (b *Barrier) Delete(ctx context.Context, ns, path string) error {
	return b.Txn(ctx, ns, []Op{{Path: path, Delete: true}})
}

// Op is a barrier transaction step.
type Op struct {
	Path   string
	Value  []byte
	Delete bool
}

// Txn atomically applies ops inside one namespace.
func (b *Barrier) Txn(ctx context.Context, ns string, ops []Op) error {
	r, err := b.loadNS(ctx, ns, true)
	if err != nil {
		return err
	}
	sops := make([]storage.Op, 0, len(ops))
	for _, op := range ops {
		if err := ValidatePath(op.Path); err != nil {
			return err
		}
		if op.Delete {
			sops = append(sops, storage.Op{Type: storage.OpDelete, Key: storageKey(ns, op.Path)})
			continue
		}
		blob, err := b.encrypt(r, ns, op.Path, op.Value)
		if err != nil {
			return err
		}
		sops = append(sops, storage.Op{Type: storage.OpPut, Key: storageKey(ns, op.Path), Value: blob})
	}
	return b.be.Txn(ctx, sops)
}

// List returns immediate children of prefix within ns.
func (b *Barrier) List(ctx context.Context, ns, prefix string) ([]string, error) {
	if prefix != "" {
		if err := ValidatePath(prefix); err != nil {
			return nil, err
		}
	}
	if b.Sealed() {
		return nil, ErrSealed
	}
	if !nsRe.MatchString(ns) {
		return nil, ErrBadPath
	}
	return b.be.List(ctx, storageKey(ns, prefix))
}

// --- rotation -------------------------------------------------------------

// KeyInfo describes the active key versions.
type KeyInfo struct {
	KEKVersion        uint32            `json:"kek_version"`
	KEKCreated        int64             `json:"kek_created"`
	NamespaceVersions map[string]uint32 `json:"namespace_versions"`
}

// Info returns key version information (never key material).
func (b *Barrier) Info(ctx context.Context) (*KeyInfo, error) {
	if b.Sealed() {
		return nil, ErrSealed
	}
	names, err := b.be.List(ctx, prefixNSKey)
	if err != nil {
		return nil, err
	}
	info := &KeyInfo{NamespaceVersions: map[string]uint32{}}
	for _, n := range names {
		r, err := b.loadNS(ctx, n, false)
		if err != nil {
			return nil, err
		}
		if r != nil {
			b.mu.RLock()
			info.NamespaceVersions[n] = r.Active
			b.mu.RUnlock()
		}
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.sealed {
		return nil, ErrSealed
	}
	info.KEKVersion = b.keyring.Active
	info.KEKCreated = b.keyring.Created[b.keyring.Active]
	return info, nil
}

// RotateKEK adds a new KEK version and re-wraps every namespace key under
// it. Data is not touched, so this is cheap.
func (b *Barrier) RotateKEK(ctx context.Context) (uint32, error) {
	b.nsMu.Lock()
	defer b.nsMu.Unlock()

	// Load every namespace ring with the old KEK first.
	names, err := b.be.List(ctx, prefixNSKey)
	if err != nil {
		return 0, err
	}
	rings := map[string]*ring{}
	for _, n := range names {
		e, err := b.be.Get(ctx, prefixNSKey+n)
		if err != nil || e == nil {
			return 0, fmt.Errorf("loading namespace %s: %v", n, err)
		}
		r, err := b.openWithKEK(e.Value, prefixNSKey+n)
		if err != nil {
			return 0, err
		}
		rings[n] = r
	}

	b.mu.Lock()
	if b.sealed {
		b.mu.Unlock()
		return 0, ErrSealed
	}
	next, err := b.keyring.rotate()
	if err != nil {
		b.mu.Unlock()
		return 0, err
	}
	krBlob, err := sealRing(b.unsealKey, 0, b.keyring, keyKeyring)
	kek := b.keyring.Keys[next]
	b.mu.Unlock()
	if err != nil {
		return 0, err
	}

	ops := []storage.Op{{Type: storage.OpPut, Key: keyKeyring, Value: krBlob}}
	for n, r := range rings {
		blob, err := sealRing(kek, next, r, prefixNSKey+n)
		if err != nil {
			return 0, err
		}
		ops = append(ops, storage.Op{Type: storage.OpPut, Key: prefixNSKey + n, Value: blob})
	}
	if err := b.be.Txn(ctx, ops); err != nil {
		return 0, err
	}
	return next, nil
}

// RotateNamespace adds a new key version for ns. New writes use it at once;
// existing entries are re-wrapped by Rewrap.
func (b *Barrier) RotateNamespace(ctx context.Context, ns string) (uint32, error) {
	r, err := b.loadNS(ctx, ns, true)
	if err != nil {
		return 0, err
	}
	b.nsMu.Lock()
	defer b.nsMu.Unlock()
	b.mu.Lock()
	// Work on a copy so a failed write leaves memory consistent with storage.
	cp := &ring{Active: r.Active, Keys: map[uint32][]byte{}, Created: map[uint32]int64{}}
	for k, v := range r.Keys {
		cp.Keys[k] = v
	}
	for k, v := range r.Created {
		cp.Created[k] = v
	}
	b.mu.Unlock()
	next, err := cp.rotate()
	if err != nil {
		return 0, err
	}
	blob, err := b.sealWithKEK(cp, prefixNSKey+ns)
	if err != nil {
		return 0, err
	}
	if err := b.be.Put(ctx, &storage.Entry{Key: prefixNSKey + ns, Value: blob}); err != nil {
		return 0, err
	}
	b.mu.Lock()
	b.ns[ns] = cp
	b.mu.Unlock()
	return next, nil
}

// Rewrap re-wraps the DEK of every entry in ns that is not under the active
// namespace key. Values are never decrypted. Returns the number rewrapped.
func (b *Barrier) Rewrap(ctx context.Context, ns string) (int, error) {
	r, err := b.loadNS(ctx, ns, false)
	if err != nil || r == nil {
		return 0, err
	}
	count := 0
	var walk func(prefix string) error
	walk = func(prefix string) error {
		children, err := b.be.List(ctx, storageKey(ns, prefix))
		if err != nil {
			return err
		}
		for _, c := range children {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			full := prefix + c
			if strings.HasSuffix(c, "/") {
				if err := walk(full); err != nil {
					return err
				}
				continue
			}
			e, err := b.be.Get(ctx, storageKey(ns, full))
			if err != nil || e == nil {
				continue
			}
			env, err := parseEnvelope(e.Value)
			if err != nil {
				return fmt.Errorf("%s: %w", full, err)
			}
			b.mu.RLock()
			active := r.Active
			activeKey := r.Keys[active]
			b.mu.RUnlock()
			if env.nsID == active {
				continue
			}
			dek, err := b.unwrapDEK(r, ns, full, env)
			if err != nil {
				return fmt.Errorf("%s: %w", full, err)
			}
			wrapped, err := vcrypto.Encrypt(activeKey, active, dek, aad("dek", ns, full))
			vcrypto.Zero(dek)
			if err != nil {
				return err
			}
			if len(wrapped) > math.MaxUint16 {
				return fmt.Errorf("%s: wrapped DEK too large", full)
			}
			out := make([]byte, 0, 7+len(wrapped)+len(env.data))
			out = append(out, envelopeMagic)
			out = binary.BigEndian.AppendUint32(out, active)
			out = binary.BigEndian.AppendUint16(out, uint16(len(wrapped))) // #nosec G115 -- bounded by the MaxUint16 check above
			out = append(out, wrapped...)
			out = append(out, env.data...)
			// CAS so a concurrent write (already under the new key) wins.
			if err := b.be.CAS(ctx, e.Key, e.Version, e.Version+1, out); err == nil {
				count++
			} else if !errors.Is(err, storage.ErrCASMismatch) {
				return err
			}
		}
		return nil
	}
	return count, walk("")
}
