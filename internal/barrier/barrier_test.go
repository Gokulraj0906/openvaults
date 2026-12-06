package barrier

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/gokulraj0906/openvaults/internal/storage"
	"github.com/gokulraj0906/openvaults/internal/vcrypto"
)

func setup(t *testing.T) (*Barrier, *storage.Memory, []byte) {
	t.Helper()
	be := storage.NewMemory()
	b := New(be)
	key, _ := vcrypto.NewKey()
	ctx := context.Background()
	if err := b.Initialize(ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := b.Initialize(ctx, key); !errors.Is(err, ErrAlreadyInit) {
		t.Fatalf("double init: %v", err)
	}
	if _, err := b.Get(ctx, "kv", "x"); !errors.Is(err, ErrSealed) {
		t.Fatalf("expected sealed, got %v", err)
	}
	if err := b.Unseal(ctx, key); err != nil {
		t.Fatal(err)
	}
	return b, be, key
}

func TestBarrierRoundTripAndCiphertextOnly(t *testing.T) {
	b, be, _ := setup(t)
	ctx := context.Background()
	secret := []byte("super-secret-password-123")
	if err := b.Put(ctx, "kv", "app/db", secret); err != nil {
		t.Fatal(err)
	}
	got, err := b.Get(ctx, "kv", "app/db")
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("roundtrip: %q %v", got, err)
	}
	raw, _ := be.Get(ctx, "d/kv/app/db")
	if raw == nil || bytes.Contains(raw.Value, secret) {
		t.Fatal("plaintext visible in storage")
	}
	list, _ := b.List(ctx, "kv", "app/")
	if len(list) != 1 || list[0] != "db" {
		t.Fatalf("list %v", list)
	}
}

func TestBarrierRowSwapDetected(t *testing.T) {
	b, be, _ := setup(t)
	ctx := context.Background()
	_ = b.Put(ctx, "kv", "a", []byte("A"))
	_ = b.Put(ctx, "kv", "b", []byte("B"))
	ea, _ := be.Get(ctx, "d/kv/a")
	_ = be.Put(ctx, &storage.Entry{Key: "d/kv/b", Value: ea.Value})
	if _, err := b.Get(ctx, "kv", "b"); err == nil {
		t.Fatal("swapped ciphertext accepted")
	}
}

func TestBarrierWrongUnsealKey(t *testing.T) {
	b, _, _ := setup(t)
	b.Seal()
	bad, _ := vcrypto.NewKey()
	if err := b.Unseal(context.Background(), bad); !errors.Is(err, ErrBadUnsealKey) {
		t.Fatalf("expected bad key, got %v", err)
	}
}

func TestBarrierRotationAndRewrap(t *testing.T) {
	b, _, key := setup(t)
	ctx := context.Background()
	_ = b.Put(ctx, "kv", "one", []byte("1"))
	_ = b.Put(ctx, "kv", "dir/two", []byte("2"))

	if v, err := b.RotateKEK(ctx); err != nil || v != 2 {
		t.Fatalf("rotate kek: %d %v", v, err)
	}
	if v, err := b.RotateNamespace(ctx, "kv"); err != nil || v != 2 {
		t.Fatalf("rotate ns: %d %v", v, err)
	}
	_ = b.Put(ctx, "kv", "three", []byte("3"))
	n, err := b.Rewrap(ctx, "kv")
	if err != nil || n != 2 {
		t.Fatalf("rewrap: %d %v", n, err)
	}

	// Everything still readable after a seal/unseal cycle.
	b.Seal()
	if err := b.Unseal(ctx, key); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]string{"one": "1", "dir/two": "2", "three": "3"} {
		got, err := b.Get(ctx, "kv", p)
		if err != nil || string(got) != want {
			t.Fatalf("%s: %q %v", p, got, err)
		}
	}
	info, _ := b.Info(ctx)
	if info.KEKVersion != 2 || info.NamespaceVersions["kv"] != 2 {
		t.Fatalf("info %+v", info)
	}
}

func TestBarrierRekey(t *testing.T) {
	b, _, old := setup(t)
	ctx := context.Background()
	_ = b.Put(ctx, "kv", "x", []byte("x"))
	nk, _ := vcrypto.NewKey()
	if err := b.Rekey(ctx, nk); err != nil {
		t.Fatal(err)
	}
	b.Seal()
	if b.Unseal(ctx, old) == nil {
		t.Fatal("old key still works")
	}
	if err := b.Unseal(ctx, nk); err != nil {
		t.Fatal(err)
	}
	if got, _ := b.Get(ctx, "kv", "x"); string(got) != "x" {
		t.Fatal("data lost after rekey")
	}
}

func TestValidatePath(t *testing.T) {
	for _, bad := range []string{"", "/a", "a//b", "a/../b", "..", "a\x00b", `a\b`} {
		if ValidatePath(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, ok := range []string{"a", "a/b", "a/b/", "app.prod/db-1"} {
		if ValidatePath(ok) != nil {
			t.Errorf("rejected %q", ok)
		}
	}
}
