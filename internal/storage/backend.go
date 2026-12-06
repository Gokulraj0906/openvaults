// Package storage defines the physical storage interface. Backends are
// treated as hostile: they only ever see ciphertext (written by the
// barrier) and opaque keys. Engines never use a Backend directly.
package storage

import (
	"context"
	"errors"
	"sort"
	"strings"
)

// Entry is a single stored value. Version is managed by the backend and
// increases by one on every write of the key (used for CAS).
type Entry struct {
	Key     string
	Value   []byte
	Version uint64
}

// OpType is the kind of a transactional operation.
type OpType int

const (
	OpPut OpType = iota
	OpDelete
)

// Op is one step of an atomic transaction.
type Op struct {
	Type  OpType
	Key   string
	Value []byte
}

var (
	// ErrCASMismatch is returned when a compare-and-swap version check fails.
	ErrCASMismatch = errors.New("storage: compare-and-swap version mismatch")
	// ErrClosed is returned after Close.
	ErrClosed = errors.New("storage: backend closed")
)

// Backend is the minimal storage contract. Every implementation must pass
// the conformance suite in storage/conformance.
type Backend interface {
	// Get returns the entry, or (nil, nil) if the key does not exist.
	Get(ctx context.Context, key string) (*Entry, error)
	// Put writes the entry. The Version field of e is ignored.
	Put(ctx context.Context, e *Entry) error
	// Delete removes the key. Deleting a missing key is not an error.
	Delete(ctx context.Context, key string) error
	// List returns the immediate children of prefix, sorted. A child that
	// has further children is returned with a trailing "/".
	List(ctx context.Context, prefix string) ([]string, error)
	// Txn applies all ops atomically.
	Txn(ctx context.Context, ops []Op) error
	// CAS writes val only if the current version equals oldVer
	// (0 means "must not exist"). newVer is informational; the stored
	// version becomes oldVer+1.
	CAS(ctx context.Context, key string, oldVer, newVer uint64, val []byte) error
	// Close releases resources.
	Close() error
}

// ChildrenFromKeys turns a sorted list of full keys under prefix into
// List output (immediate children only, folders with a trailing slash).
func ChildrenFromKeys(prefix string, keys []string) []string {
	seen := make(map[string]struct{})
	out := []string{}
	for _, k := range keys {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		rest := k[len(prefix):]
		if rest == "" {
			continue
		}
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			rest = rest[:i+1]
		}
		if _, ok := seen[rest]; !ok {
			seen[rest] = struct{}{}
			out = append(out, rest)
		}
	}
	sort.Strings(out)
	return out
}
