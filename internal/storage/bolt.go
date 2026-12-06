package storage

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Bolt is the default single-node backend: an embedded, pure-Go,
// transactional B+tree file (bbolt). Every write is fsynced before it is
// acknowledged. It runs identically on Linux, macOS, Windows and the BSDs
// with no external services.
type Bolt struct {
	db *bolt.DB
}

var bucketName = []byte("openvault")

// OpenBolt opens or creates the database file at path.
func OpenBolt(path string) (*Bolt, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("storage: creating data dir: %w", err)
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("storage: opening %s: %w (is another openvault server using it?)", path, err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(bucketName)
		return err
	}); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Bolt{db: db}, nil
}

// Stored value layout: [version uint64 BE][value bytes].
func encodeVal(ver uint64, val []byte) []byte {
	out := make([]byte, 8+len(val))
	binary.BigEndian.PutUint64(out, ver)
	copy(out[8:], val)
	return out
}

func decodeVal(raw []byte) (uint64, []byte) {
	if len(raw) < 8 {
		return 0, nil
	}
	return binary.BigEndian.Uint64(raw[:8]), append([]byte(nil), raw[8:]...)
}

func currentVersion(b *bolt.Bucket, key []byte) (uint64, bool) {
	raw := b.Get(key)
	if raw == nil {
		return 0, false
	}
	v, _ := decodeVal(raw)
	return v, true
}

func (s *Bolt) Get(_ context.Context, key string) (*Entry, error) {
	var out *Entry
	err := s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(bucketName).Get([]byte(key))
		if raw == nil {
			return nil
		}
		v, val := decodeVal(raw)
		out = &Entry{Key: key, Value: val, Version: v}
		return nil
	})
	return out, err
}

func (s *Bolt) Put(_ context.Context, e *Entry) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		v, _ := currentVersion(b, []byte(e.Key))
		return b.Put([]byte(e.Key), encodeVal(v+1, e.Value))
	})
}

func (s *Bolt) Delete(_ context.Context, key string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketName).Delete([]byte(key))
	})
}

func (s *Bolt) List(_ context.Context, prefix string) ([]string, error) {
	var keys []string
	err := s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketName).Cursor()
		p := []byte(prefix)
		for k, _ := c.Seek(p); k != nil && bytes.HasPrefix(k, p); k, _ = c.Next() {
			keys = append(keys, string(k))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ChildrenFromKeys(prefix, keys), nil
}

func (s *Bolt) Txn(_ context.Context, ops []Op) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		for _, op := range ops {
			switch op.Type {
			case OpPut:
				v, _ := currentVersion(b, []byte(op.Key))
				if err := b.Put([]byte(op.Key), encodeVal(v+1, op.Value)); err != nil {
					return err
				}
			case OpDelete:
				if err := b.Delete([]byte(op.Key)); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func (s *Bolt) CAS(_ context.Context, key string, oldVer, _ uint64, val []byte) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		v, ok := currentVersion(b, []byte(key))
		if (!ok && oldVer != 0) || (ok && v != oldVer) {
			return ErrCASMismatch
		}
		return b.Put([]byte(key), encodeVal(v+1, val))
	})
}

func (s *Bolt) Close() error { return s.db.Close() }

// Snapshot streams a consistent, point-in-time snapshot of the database.
// The snapshot contains only ciphertext and is safe to store off-site; it
// is useless without the unseal shares. Restore by stopping the server and
// replacing the database file with the snapshot.
func (s *Bolt) Snapshot(w io.Writer) error {
	return s.db.View(func(tx *bolt.Tx) error {
		_, err := tx.WriteTo(w)
		return err
	})
}
