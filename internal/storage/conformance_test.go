package storage

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
)

// runConformance is the suite every Backend must pass.
func runConformance(t *testing.T, b Backend) {
	ctx := context.Background()

	if e, err := b.Get(ctx, "missing"); err != nil || e != nil {
		t.Fatalf("missing key: %v %v", e, err)
	}
	if err := b.Put(ctx, &Entry{Key: "a/b", Value: []byte("1")}); err != nil {
		t.Fatal(err)
	}
	e, err := b.Get(ctx, "a/b")
	if err != nil || string(e.Value) != "1" || e.Version != 1 {
		t.Fatalf("get after put: %+v %v", e, err)
	}
	_ = b.Put(ctx, &Entry{Key: "a/b", Value: []byte("2")})
	e, _ = b.Get(ctx, "a/b")
	if e.Version != 2 {
		t.Fatalf("version not incremented: %d", e.Version)
	}

	// Returned slices must not alias internal storage.
	e.Value[0] = 'X'
	e2, _ := b.Get(ctx, "a/b")
	if string(e2.Value) != "2" {
		t.Fatal("value aliasing")
	}

	_ = b.Put(ctx, &Entry{Key: "a/c/d", Value: []byte("x")})
	_ = b.Put(ctx, &Entry{Key: "a/c/e", Value: []byte("x")})
	_ = b.Put(ctx, &Entry{Key: "z", Value: []byte("x")})
	got, err := b.List(ctx, "a/")
	if err != nil || !reflect.DeepEqual(got, []string{"b", "c/"}) {
		t.Fatalf("list: %v %v", got, err)
	}
	got, _ = b.List(ctx, "nothing/")
	if len(got) != 0 {
		t.Fatalf("list empty: %v", got)
	}

	// CAS
	if err := b.CAS(ctx, "cas", 0, 1, []byte("v1")); err != nil {
		t.Fatal(err)
	}
	if err := b.CAS(ctx, "cas", 0, 1, []byte("v1")); !errors.Is(err, ErrCASMismatch) {
		t.Fatalf("expected mismatch, got %v", err)
	}
	if err := b.CAS(ctx, "cas", 1, 2, []byte("v2")); err != nil {
		t.Fatal(err)
	}
	if err := b.CAS(ctx, "missing2", 3, 4, []byte("v")); !errors.Is(err, ErrCASMismatch) {
		t.Fatal("CAS on missing key with non-zero version must fail")
	}

	// Txn
	if err := b.Txn(ctx, []Op{
		{Type: OpPut, Key: "t/1", Value: []byte("1")},
		{Type: OpPut, Key: "t/2", Value: []byte("2")},
		{Type: OpDelete, Key: "z"},
	}); err != nil {
		t.Fatal(err)
	}
	if e, _ := b.Get(ctx, "z"); e != nil {
		t.Fatal("txn delete failed")
	}
	if e, _ := b.Get(ctx, "t/2"); e == nil || string(e.Value) != "2" {
		t.Fatal("txn put failed")
	}

	if err := b.Delete(ctx, "a/b"); err != nil {
		t.Fatal(err)
	}
	if err := b.Delete(ctx, "a/b"); err != nil {
		t.Fatal("deleting missing key must not error")
	}

	// Concurrent CAS: exactly one winner.
	var wg sync.WaitGroup
	wins := make(chan struct{}, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if b.CAS(ctx, "race", 0, 1, []byte("x")) == nil {
				wins <- struct{}{}
			}
		}()
	}
	wg.Wait()
	close(wins)
	if n := len(wins); n != 1 {
		t.Fatalf("expected 1 CAS winner, got %d", n)
	}
}

func TestMemoryConformance(t *testing.T) {
	runConformance(t, NewMemory())
}

func TestBoltConformance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	b, err := OpenBolt(path)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	runConformance(t, b)
}
