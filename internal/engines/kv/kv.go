// Package kv is the versioned key/value secrets engine (KV v2 semantics):
// every write creates a new version; versions can be soft-deleted,
// undeleted or permanently destroyed; old versions are pruned past
// max_versions; check-and-set (cas) prevents lost updates.
package kv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gokulraj0906/openvaults/internal/barrier"
)

const (
	ns                 = "kv"
	DefaultMaxVersions = 10
	maxSecretBytes     = 512 * 1024
)

var (
	ErrNotFound    = errors.New("secret not found")
	ErrCAS         = errors.New("check-and-set parameter did not match the current version")
	ErrCASRequired = errors.New("check-and-set parameter required for this path")
	ErrTooLarge    = errors.New("secret is too large (max 512 KiB)")
)

// VersionMeta describes one version.
type VersionMeta struct {
	CreatedTime  time.Time  `json:"created_time"`
	DeletionTime *time.Time `json:"deletion_time"`
	Destroyed    bool       `json:"destroyed"`
}

// Metadata describes all versions of a secret.
type Metadata struct {
	CurrentVersion int                     `json:"current_version"`
	OldestVersion  int                     `json:"oldest_version"`
	MaxVersions    int                     `json:"max_versions"`
	CASRequired    bool                    `json:"cas_required"`
	CreatedTime    time.Time               `json:"created_time"`
	UpdatedTime    time.Time               `json:"updated_time"`
	CustomMetadata map[string]string       `json:"custom_metadata"`
	Versions       map[string]*VersionMeta `json:"versions"`
}

// Secret is a read result.
type Secret struct {
	Data     map[string]any `json:"data"`
	Metadata VersionInfo    `json:"metadata"`
}

// VersionInfo is the per-version metadata returned with reads and writes.
type VersionInfo struct {
	Version        int               `json:"version"`
	CreatedTime    time.Time         `json:"created_time"`
	DeletionTime   *time.Time        `json:"deletion_time"`
	Destroyed      bool              `json:"destroyed"`
	CustomMetadata map[string]string `json:"custom_metadata"`
}

// Engine is the KV engine.
type Engine struct {
	b     *barrier.Barrier
	locks [64]sync.Mutex
}

// New returns a KV engine.
func New(b *barrier.Barrier) *Engine { return &Engine{b: b} }

func (e *Engine) lock(path string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(path)) // hash.Hash.Write never returns an error
	return &e.locks[h.Sum32()%uint32(len(e.locks))]
}

// ValidatePath checks a secret path.
func ValidatePath(p string) error {
	if strings.HasSuffix(p, "/") {
		return fmt.Errorf("%w: secret path must not end with /", barrier.ErrBadPath)
	}
	return barrier.ValidatePath(p)
}

func metaKey(p string) string           { return "meta/" + p }
func versionKey(p string, v int) string { return "ver/" + p + "/" + strconv.Itoa(v) }

func (e *Engine) loadMeta(ctx context.Context, p string) (*Metadata, error) {
	raw, err := e.b.Get(ctx, ns, metaKey(p))
	if err != nil || raw == nil {
		return nil, err
	}
	var m Metadata
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m.Versions == nil {
		m.Versions = map[string]*VersionMeta{}
	}
	return &m, nil
}

func (e *Engine) metaOp(p string, m *Metadata) (barrier.Op, error) {
	raw, err := json.Marshal(m)
	return barrier.Op{Path: metaKey(p), Value: raw}, err
}

// Exists reports whether the secret has metadata (used for create vs update).
func (e *Engine) Exists(ctx context.Context, p string) (bool, error) {
	if ValidatePath(p) != nil {
		return false, nil
	}
	m, err := e.loadMeta(ctx, p)
	return m != nil, err
}

func info(m *Metadata, v int) VersionInfo {
	vm := m.Versions[strconv.Itoa(v)]
	vi := VersionInfo{Version: v, CustomMetadata: m.CustomMetadata}
	if vm != nil {
		vi.CreatedTime, vi.DeletionTime, vi.Destroyed = vm.CreatedTime, vm.DeletionTime, vm.Destroyed
	}
	return vi
}

// Read returns version v (0 = latest).
func (e *Engine) Read(ctx context.Context, p string, v int) (*Secret, error) {
	if err := ValidatePath(p); err != nil {
		return nil, err
	}
	m, err := e.loadMeta(ctx, p)
	if err != nil {
		return nil, err
	}
	if m == nil || m.CurrentVersion == 0 {
		return nil, ErrNotFound
	}
	if v == 0 {
		v = m.CurrentVersion
	}
	vm := m.Versions[strconv.Itoa(v)]
	if vm == nil {
		return nil, ErrNotFound
	}
	out := &Secret{Metadata: info(m, v)}
	if vm.Destroyed || vm.DeletionTime != nil {
		// Metadata is returned but data is not.
		return out, nil
	}
	raw, err := e.b.Get(ctx, ns, versionKey(p, v))
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, ErrNotFound
	}
	if err := json.Unmarshal(raw, &out.Data); err != nil {
		return nil, err
	}
	return out, nil
}

// Write stores a new version. cas < 0 means no check; 0 means "must not exist".
func (e *Engine) Write(ctx context.Context, p string, data map[string]any, cas int) (*VersionInfo, error) {
	if err := ValidatePath(p); err != nil {
		return nil, err
	}
	if data == nil {
		data = map[string]any{}
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxSecretBytes {
		return nil, ErrTooLarge
	}
	mu := e.lock(p)
	mu.Lock()
	defer mu.Unlock()

	m, err := e.loadMeta(ctx, p)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if m == nil {
		m = &Metadata{MaxVersions: DefaultMaxVersions, CreatedTime: now, Versions: map[string]*VersionMeta{}, CustomMetadata: map[string]string{}}
	}
	if m.CASRequired && cas < 0 {
		return nil, ErrCASRequired
	}
	if cas >= 0 && cas != m.CurrentVersion {
		return nil, ErrCAS
	}
	v := m.CurrentVersion + 1
	m.CurrentVersion = v
	if m.OldestVersion == 0 {
		m.OldestVersion = v
	}
	m.UpdatedTime = now
	m.Versions[strconv.Itoa(v)] = &VersionMeta{CreatedTime: now}

	ops := []barrier.Op{{Path: versionKey(p, v), Value: raw}}
	ops = append(ops, e.prune(p, m)...)
	mop, err := e.metaOp(p, m)
	if err != nil {
		return nil, err
	}
	if err := e.b.Txn(ctx, ns, append(ops, mop)); err != nil {
		return nil, err
	}
	vi := info(m, v)
	return &vi, nil
}

// Patch merges data into the latest version and writes a new version.
// A JSON null value removes a key.
func (e *Engine) Patch(ctx context.Context, p string, data map[string]any, cas int) (*VersionInfo, error) {
	cur, err := e.Read(ctx, p, 0)
	if err != nil {
		return nil, err
	}
	if cur.Data == nil {
		return nil, fmt.Errorf("%w: latest version is deleted or destroyed", ErrNotFound)
	}
	if cas < 0 {
		cas = cur.Metadata.Version
	}
	for k, v := range data {
		if v == nil {
			delete(cur.Data, k)
		} else {
			cur.Data[k] = v
		}
	}
	return e.Write(ctx, p, cur.Data, cas)
}

// prune removes versions beyond max_versions; must hold the path lock.
func (e *Engine) prune(p string, m *Metadata) []barrier.Op {
	var ops []barrier.Op
	maxV := m.MaxVersions
	if maxV <= 0 {
		maxV = DefaultMaxVersions
	}
	for m.CurrentVersion-m.OldestVersion+1 > maxV {
		ops = append(ops, barrier.Op{Path: versionKey(p, m.OldestVersion), Delete: true})
		delete(m.Versions, strconv.Itoa(m.OldestVersion))
		m.OldestVersion++
	}
	return ops
}

// SoftDelete marks versions deleted (empty = latest). Data is kept and can be undeleted.
func (e *Engine) SoftDelete(ctx context.Context, p string, versions []int) error {
	return e.modify(ctx, p, versions, func(m *Metadata, v int, vm *VersionMeta) []barrier.Op {
		if vm.DeletionTime == nil && !vm.Destroyed {
			now := time.Now().UTC()
			vm.DeletionTime = &now
		}
		return nil
	})
}

// Undelete restores soft-deleted versions.
func (e *Engine) Undelete(ctx context.Context, p string, versions []int) error {
	if len(versions) == 0 {
		return fmt.Errorf("versions is required")
	}
	return e.modify(ctx, p, versions, func(m *Metadata, v int, vm *VersionMeta) []barrier.Op {
		if !vm.Destroyed {
			vm.DeletionTime = nil
		}
		return nil
	})
}

// Destroy permanently removes the data of the given versions.
func (e *Engine) Destroy(ctx context.Context, p string, versions []int) error {
	if len(versions) == 0 {
		return fmt.Errorf("versions is required")
	}
	return e.modify(ctx, p, versions, func(m *Metadata, v int, vm *VersionMeta) []barrier.Op {
		vm.Destroyed = true
		return []barrier.Op{{Path: versionKey(p, v), Delete: true}}
	})
}

func (e *Engine) modify(ctx context.Context, p string, versions []int, fn func(*Metadata, int, *VersionMeta) []barrier.Op) error {
	if err := ValidatePath(p); err != nil {
		return err
	}
	mu := e.lock(p)
	mu.Lock()
	defer mu.Unlock()
	m, err := e.loadMeta(ctx, p)
	if err != nil {
		return err
	}
	if m == nil {
		return ErrNotFound
	}
	if len(versions) == 0 {
		versions = []int{m.CurrentVersion}
	}
	var ops []barrier.Op
	for _, v := range versions {
		vm := m.Versions[strconv.Itoa(v)]
		if vm == nil {
			continue
		}
		ops = append(ops, fn(m, v, vm)...)
	}
	m.UpdatedTime = time.Now().UTC()
	mop, err := e.metaOp(p, m)
	if err != nil {
		return err
	}
	return e.b.Txn(ctx, ns, append(ops, mop))
}

// ReadMetadata returns all metadata for a secret.
func (e *Engine) ReadMetadata(ctx context.Context, p string) (*Metadata, error) {
	if err := ValidatePath(p); err != nil {
		return nil, err
	}
	m, err := e.loadMeta(ctx, p)
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, ErrNotFound
	}
	return m, nil
}

// MetadataUpdate holds optional metadata changes.
type MetadataUpdate struct {
	MaxVersions    *int              `json:"max_versions"`
	CASRequired    *bool             `json:"cas_required"`
	CustomMetadata map[string]string `json:"custom_metadata"`
}

// WriteMetadata updates settings for a secret (creating empty metadata if needed).
func (e *Engine) WriteMetadata(ctx context.Context, p string, u MetadataUpdate) error {
	if err := ValidatePath(p); err != nil {
		return err
	}
	if u.MaxVersions != nil && (*u.MaxVersions < 1 || *u.MaxVersions > 1000) {
		return fmt.Errorf("max_versions must be between 1 and 1000")
	}
	if len(u.CustomMetadata) > 64 {
		return fmt.Errorf("at most 64 custom_metadata keys")
	}
	mu := e.lock(p)
	mu.Lock()
	defer mu.Unlock()
	m, err := e.loadMeta(ctx, p)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if m == nil {
		m = &Metadata{MaxVersions: DefaultMaxVersions, CreatedTime: now, Versions: map[string]*VersionMeta{}, CustomMetadata: map[string]string{}}
	}
	if u.MaxVersions != nil {
		m.MaxVersions = *u.MaxVersions
	}
	if u.CASRequired != nil {
		m.CASRequired = *u.CASRequired
	}
	if u.CustomMetadata != nil {
		m.CustomMetadata = u.CustomMetadata
	}
	m.UpdatedTime = now
	ops := e.prune(p, m)
	mop, err := e.metaOp(p, m)
	if err != nil {
		return err
	}
	return e.b.Txn(ctx, ns, append(ops, mop))
}

// DeleteAll permanently removes every version and the metadata.
func (e *Engine) DeleteAll(ctx context.Context, p string) error {
	if err := ValidatePath(p); err != nil {
		return err
	}
	mu := e.lock(p)
	mu.Lock()
	defer mu.Unlock()
	m, err := e.loadMeta(ctx, p)
	if err != nil {
		return err
	}
	if m == nil {
		return nil
	}
	ops := []barrier.Op{{Path: metaKey(p), Delete: true}}
	for vs := range m.Versions {
		v, _ := strconv.Atoi(vs)
		ops = append(ops, barrier.Op{Path: versionKey(p, v), Delete: true})
	}
	return e.b.Txn(ctx, ns, ops)
}

// List returns secret names and folders (with a trailing /) under prefix.
func (e *Engine) List(ctx context.Context, prefix string) ([]string, error) {
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	if prefix != "" {
		if err := barrier.ValidatePath(prefix); err != nil {
			return nil, err
		}
	}
	keys, err := e.b.List(ctx, ns, "meta/"+prefix)
	if err != nil {
		return nil, err
	}
	sort.Strings(keys)
	return keys, nil
}
