package vcrypto

import (
	"bytes"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	key, _ := NewKey()
	for _, n := range []int{0, 1, 15, 16, 1000} {
		pt := bytes.Repeat([]byte{0xAB}, n)
		ct, err := Encrypt(key, 7, pt, []byte("ns|path"))
		if err != nil {
			t.Fatal(err)
		}
		h, err := ParseHeader(ct)
		if err != nil || h.KeyID != 7 || h.Alg != AlgAES256GCM {
			t.Fatalf("bad header %+v %v", h, err)
		}
		got, err := Decrypt(key, ct, []byte("ns|path"))
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("roundtrip failed: %v", err)
		}
	}
}

func TestTamperAnyByteFails(t *testing.T) {
	key, _ := NewKey()
	ct, _ := Encrypt(key, 1, []byte("secret value"), []byte("aad"))
	for i := range ct {
		c := append([]byte(nil), ct...)
		c[i] ^= 0x01
		if _, err := Decrypt(key, c, []byte("aad")); err == nil {
			t.Fatalf("tamper at byte %d not detected", i)
		}
	}
}

func TestSwappedAADFails(t *testing.T) {
	key, _ := NewKey()
	ct, _ := Encrypt(key, 1, []byte("v"), []byte("kv|a"))
	if _, err := Decrypt(key, ct, []byte("kv|b")); err == nil {
		t.Fatal("ciphertext accepted under a different AAD")
	}
}

func TestWrongKeyFails(t *testing.T) {
	k1, _ := NewKey()
	k2, _ := NewKey()
	ct, _ := Encrypt(k1, 1, []byte("v"), nil)
	if _, err := Decrypt(k2, ct, nil); err == nil {
		t.Fatal("decrypted with wrong key")
	}
}

func TestGFInverse(t *testing.T) {
	for a := 1; a < 256; a++ {
		if gfMul(byte(a), gfInv(byte(a))) != 1 {
			t.Fatalf("inverse of %d wrong", a)
		}
	}
}

func TestShamirAllSubsets(t *testing.T) {
	secret, _ := RandomBytes(32)
	shares, err := Split(secret, 5, 3)
	if err != nil {
		t.Fatal(err)
	}
	// Every 3-subset and the full set reconstruct.
	for a := 0; a < 5; a++ {
		for b := a + 1; b < 5; b++ {
			for c := b + 1; c < 5; c++ {
				got, err := Combine([][]byte{shares[a], shares[b], shares[c]})
				if err != nil || !bytes.Equal(got, secret) {
					t.Fatalf("subset %d,%d,%d failed", a, b, c)
				}
			}
		}
	}
	got, _ := Combine(shares)
	if !bytes.Equal(got, secret) {
		t.Fatal("full set failed")
	}
	// Two shares (below threshold) must not reveal the secret.
	got, _ = Combine(shares[:2])
	if bytes.Equal(got, secret) {
		t.Fatal("below-threshold shares reconstructed the secret")
	}
}

func TestShamirErrors(t *testing.T) {
	if _, err := Split([]byte("x"), 2, 3); err == nil {
		t.Fatal("expected param error")
	}
	if _, err := Split(nil, 3, 2); err == nil {
		t.Fatal("expected empty secret error")
	}
	s, _ := Split([]byte("hello"), 3, 2)
	if _, err := Combine([][]byte{s[0], s[0]}); err == nil {
		t.Fatal("expected duplicate error")
	}
	if _, err := Combine([][]byte{s[0], s[1][:3]}); err == nil {
		t.Fatal("expected length error")
	}
}

func TestHybridSignVerify(t *testing.T) {
	seed, _ := NewHybridSeed()
	k, err := HybridFromSeed(seed, "test")
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("checkpoint 42")
	sig, err := k.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.PublicKey()
	if err := VerifyHybrid(pub, msg, sig, "test"); err != nil {
		t.Fatal(err)
	}
	if VerifyHybrid(pub, []byte("checkpoint 43"), sig, "test") == nil {
		t.Fatal("wrong message verified")
	}
	if VerifyHybrid(pub, msg, sig, "other") == nil {
		t.Fatal("wrong context verified")
	}
	// Break only the PQ half: must fail.
	bad := append([]byte(nil), sig...)
	bad[len(bad)-1] ^= 1
	if VerifyHybrid(pub, msg, bad, "test") == nil {
		t.Fatal("tampered PQ half verified")
	}
	// Break only the classical half: must fail.
	bad = append([]byte(nil), sig...)
	bad[0] ^= 1
	if VerifyHybrid(pub, msg, bad, "test") == nil {
		t.Fatal("tampered Ed25519 half verified")
	}
}

func FuzzParseHeader(f *testing.F) {
	key := bytes.Repeat([]byte{1}, 32)
	ct, _ := Encrypt(key, 1, []byte("x"), nil)
	f.Add(ct)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseHeader(b)
		_, _ = Decrypt(key, b, nil)
	})
}

func FuzzShamirCombine(f *testing.F) {
	s, _ := Split([]byte("seed"), 3, 2)
	f.Add(s[0], s[1])
	f.Fuzz(func(t *testing.T, a, b []byte) {
		_, _ = Combine([][]byte{a, b})
	})
}
