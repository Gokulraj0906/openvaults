package storage

import (
	"context"
	"sort"
	"strings"
	"sync"
)

// Memory is an in-process backend for development mode and tests.
// Data is lost when the process exits.
type Memory struct {
	mu     sync.RWMutex
	data   map[string]Entry
	closed bool
}

// NewMemory returns an empty in-memory backend.
func NewMemory() *Memory { return &Memory{data: make(map[string]Entry)} }

func clone(b []byte) []byte { return append([]byte(nil), b...) }

func (m *Memory) Get(_ context.Context, key string) (*Entry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return nil, ErrClosed
	}
	e, ok := m.data[key]
	if !ok {
		return nil, nil
	}
	return &Entry{Key: key, Value: clone(e.Value), Version: e.Version}, nil
}

func (m *Memory) Put(_ context.Context, e *Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	m.putLocked(e.Key, e.Value)
	return nil
}

func (m *Memory) putLocked(key string, val []byte) {
	old := m.data[key]
	m.data[key] = Entry{Key: key, Value: clone(val), Version: old.Version + 1}
}

func (m *Memory) Delete(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	delete(m.data, key)
	return nil
}

func (m *Memory) List(_ context.Context, prefix string) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return nil, ErrClosed
	}
	keys := make([]string, 0)
	for k := range m.data {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return ChildrenFromKeys(prefix, keys), nil
}

func (m *Memory) Txn(_ context.Context, ops []Op) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	for _, op := range ops {
		switch op.Type {
		case OpPut:
			m.putLocked(op.Key, op.Value)
		case OpDelete:
			delete(m.data, op.Key)
		}
	}
	return nil
}

func (m *Memory) CAS(_ context.Context, key string, oldVer, _ uint64, val []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return ErrClosed
	}
	cur, ok := m.data[key]
	if (!ok && oldVer != 0) || (ok && cur.Version != oldVer) {
		return ErrCASMismatch
	}
	m.putLocked(key, val)
	return nil
}

func (m *Memory) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	return nil
}
