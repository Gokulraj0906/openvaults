// Package auth implements token and AppRole authentication. Token secrets
// are random 256-bit values that are shown once and stored only as
// SHA-256 hashes, inside the encrypted barrier.
package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gokulraj0906/openvaults/internal/barrier"
	"github.com/gokulraj0906/openvaults/internal/policy"
	"github.com/gokulraj0906/openvaults/internal/vcrypto"
)

const (
	ns          = "auth"
	TokenPrefix = "ovs."
)

var (
	ErrPermissionDenied = errors.New("permission denied")
	ErrTokenNotFound    = errors.New("token not found or expired")
	ErrNotRenewable     = errors.New("token is not renewable")
)

// Token is the stored form of a token. The secret itself is never stored.
type Token struct {
	Hash         string            `json:"hash"`
	Accessor     string            `json:"accessor"`
	Policies     []string          `json:"policies"`
	DisplayName  string            `json:"display_name"`
	Meta         map[string]string `json:"meta,omitempty"`
	CreatedAt    int64             `json:"created_at"`
	ExpiresAt    int64             `json:"expires_at"`     // 0 = never
	MaxExpiresAt int64             `json:"max_expires_at"` // 0 = no cap
	TTL          int64             `json:"ttl"`            // renewal increment, seconds
	Renewable    bool              `json:"renewable"`
	Parent       string            `json:"parent,omitempty"`
	NumUses      int               `json:"num_uses"` // 0 = unlimited
	BoundCIDRs   []string          `json:"bound_cidrs,omitempty"`
	Path         string            `json:"path"` // how it was created, e.g. auth/token/create
}

// IsRoot reports whether the token carries the root policy.
func (t *Token) IsRoot() bool {
	for _, p := range t.Policies {
		if p == policy.RootName {
			return true
		}
	}
	return false
}

// Expired reports whether the token is past its expiry.
func (t *Token) Expired(now time.Time) bool {
	return t.ExpiresAt != 0 && now.Unix() >= t.ExpiresAt
}

// CheckCIDR enforces bound CIDRs (optional IP binding).
func (t *Token) CheckCIDR(remoteIP string) bool {
	return CIDRAllowed(t.BoundCIDRs, remoteIP)
}

// CIDRAllowed reports whether ip is inside one of cidrs (empty = any).
func CIDRAllowed(cidrs []string, ip string) bool {
	if len(cidrs) == 0 {
		return true
	}
	addr := net.ParseIP(ip)
	if addr == nil {
		return false
	}
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err == nil && n.Contains(addr) {
			return true
		}
	}
	return false
}

// ValidateCIDRs checks a list of CIDR strings.
func ValidateCIDRs(cidrs []string) error {
	for _, c := range cidrs {
		if _, _, err := net.ParseCIDR(c); err != nil {
			return fmt.Errorf("invalid CIDR %q", c)
		}
	}
	return nil
}

// HashToken returns the storage hash of a token secret.
func HashToken(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

func randomID(prefix string) (string, error) {
	b, err := vcrypto.RandomBytes(32)
	if err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// ParseTTL accepts Go durations ("90m", "1h30m"), days ("7d") or plain seconds ("3600").
func ParseTTL(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		if n < 0 {
			return 0, fmt.Errorf("negative ttl")
		}
		return time.Duration(n) * time.Second, nil
	}
	if strings.HasSuffix(s, "d") {
		n, err := strconv.ParseFloat(strings.TrimSuffix(s, "d"), 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid ttl %q", s)
		}
		return time.Duration(n * float64(24*time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid ttl %q (use e.g. 30m, 1h, 7d or seconds)", s)
	}
	return d, nil
}

// TokenStore manages tokens inside the barrier.
type TokenStore struct {
	b          *barrier.Barrier
	DefaultTTL time.Duration
	MaxTTL     time.Duration
	mu         sync.Mutex // serialises use-count updates and revocation
}

// NewTokenStore returns a token store.
func NewTokenStore(b *barrier.Barrier, defTTL, maxTTL time.Duration) *TokenStore {
	return &TokenStore{b: b, DefaultTTL: defTTL, MaxTTL: maxTTL}
}

// CreateRequest describes a new token.
type CreateRequest struct {
	Policies    []string
	TTL         time.Duration // 0 = store default
	MaxTTL      time.Duration // 0 = store max
	DisplayName string
	Meta        map[string]string
	Renewable   bool
	NoExpiry    bool // only for root tokens
	NumUses     int
	BoundCIDRs  []string
	Parent      *Token // nil = orphan
	Path        string
}

// Create mints a token and returns its secret (shown once) and record.
func (s *TokenStore) Create(ctx context.Context, req CreateRequest) (string, *Token, error) {
	if err := ValidateCIDRs(req.BoundCIDRs); err != nil {
		return "", nil, err
	}
	if req.NumUses < 0 {
		return "", nil, fmt.Errorf("num_uses must be >= 0")
	}
	secret, err := randomID(TokenPrefix)
	if err != nil {
		return "", nil, err
	}
	acc, err := randomID("")
	if err != nil {
		return "", nil, err
	}
	acc = acc[:24]
	now := time.Now()
	t := &Token{
		Hash:        HashToken(secret),
		Accessor:    acc,
		Policies:    dedupe(req.Policies),
		DisplayName: req.DisplayName,
		Meta:        req.Meta,
		CreatedAt:   now.Unix(),
		Renewable:   req.Renewable,
		NumUses:     req.NumUses,
		BoundCIDRs:  req.BoundCIDRs,
		Path:        req.Path,
	}
	if req.Parent != nil {
		t.Parent = req.Parent.Hash
	}
	if !req.NoExpiry {
		ttl := req.TTL
		if ttl == 0 {
			ttl = s.DefaultTTL
		}
		maxTTL := s.MaxTTL
		if req.MaxTTL > 0 && req.MaxTTL < maxTTL {
			maxTTL = req.MaxTTL
		}
		if ttl > maxTTL {
			ttl = maxTTL
		}
		t.TTL = int64(ttl / time.Second)
		t.ExpiresAt = now.Add(ttl).Unix()
		t.MaxExpiresAt = now.Add(maxTTL).Unix()
		// A child never outlives its parent.
		if p := req.Parent; p != nil && p.ExpiresAt != 0 {
			if t.ExpiresAt > p.ExpiresAt {
				t.ExpiresAt = p.ExpiresAt
			}
			if p.MaxExpiresAt != 0 && t.MaxExpiresAt > p.MaxExpiresAt {
				t.MaxExpiresAt = p.MaxExpiresAt
			}
		}
	}
	raw, err := json.Marshal(t)
	if err != nil {
		return "", nil, err
	}
	ops := []barrier.Op{
		{Path: "token/" + t.Hash, Value: raw},
		{Path: "accessor/" + t.Accessor, Value: []byte(t.Hash)},
	}
	if t.Parent != "" {
		ops = append(ops, barrier.Op{Path: "parent/" + t.Parent + "/" + t.Hash, Value: []byte{1}})
	}
	if err := s.b.Txn(ctx, ns, ops); err != nil {
		return "", nil, err
	}
	return secret, t, nil
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, p := range in {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

func (s *TokenStore) load(ctx context.Context, hash string) (*Token, error) {
	raw, err := s.b.Get(ctx, ns, "token/"+hash)
	if err != nil || raw == nil {
		return nil, err
	}
	var t Token
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *TokenStore) save(ctx context.Context, t *Token) error {
	raw, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return s.b.Put(ctx, ns, "token/"+t.Hash, raw)
}

// Lookup resolves a token secret. Expired tokens are revoked and reported
// as not found.
func (s *TokenStore) Lookup(ctx context.Context, secret string) (*Token, error) {
	if !strings.HasPrefix(secret, TokenPrefix) || len(secret) > 128 {
		return nil, ErrTokenNotFound
	}
	return s.lookupHash(ctx, HashToken(secret))
}

func (s *TokenStore) lookupHash(ctx context.Context, hash string) (*Token, error) {
	t, err := s.load(ctx, hash)
	if err != nil {
		return nil, err
	}
	if t == nil {
		return nil, ErrTokenNotFound
	}
	if t.Expired(time.Now()) {
		s.mu.Lock()
		_ = s.revokeTree(ctx, t.Hash)
		s.mu.Unlock()
		return nil, ErrTokenNotFound
	}
	if t.NumUses < 0 { // uses exhausted
		return nil, ErrTokenNotFound
	}
	return t, nil
}

// LookupAccessor resolves a token by accessor.
func (s *TokenStore) LookupAccessor(ctx context.Context, acc string) (*Token, error) {
	if strings.ContainsAny(acc, "/.") || acc == "" {
		return nil, ErrTokenNotFound
	}
	h, err := s.b.Get(ctx, ns, "accessor/"+acc)
	if err != nil {
		return nil, err
	}
	if h == nil {
		return nil, ErrTokenNotFound
	}
	return s.lookupHash(ctx, string(h))
}

// Use decrements the use count of limited-use tokens, revoking on the
// last use. It returns ErrTokenNotFound if the token is used up.
func (s *TokenStore) Use(ctx context.Context, t *Token) error {
	if t.NumUses == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.load(ctx, t.Hash)
	if err != nil {
		return err
	}
	if cur == nil || cur.NumUses <= 0 {
		return ErrTokenNotFound
	}
	cur.NumUses--
	if cur.NumUses == 0 {
		// Last use: mark exhausted by setting -1 and revoke after the request.
		cur.NumUses = -1
	}
	return s.save(ctx, cur)
}

// RevokeIfExhausted revokes a token whose uses have run out.
func (s *TokenStore) RevokeIfExhausted(ctx context.Context, t *Token) {
	if t.NumUses == 0 {
		return
	}
	cur, err := s.load(ctx, t.Hash)
	if err == nil && cur != nil && cur.NumUses < 0 {
		_ = s.Revoke(ctx, cur)
	}
}

// Renew extends a token's lease by increment (0 = its TTL), capped at its max.
func (s *TokenStore) Renew(ctx context.Context, t *Token, increment time.Duration) (*Token, error) {
	if !t.Renewable || t.ExpiresAt == 0 {
		return nil, ErrNotRenewable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.load(ctx, t.Hash)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, ErrTokenNotFound
	}
	if increment <= 0 {
		increment = time.Duration(cur.TTL) * time.Second
	}
	exp := time.Now().Add(increment).Unix()
	if cur.MaxExpiresAt != 0 && exp > cur.MaxExpiresAt {
		exp = cur.MaxExpiresAt
	}
	if exp > cur.ExpiresAt {
		cur.ExpiresAt = exp
	}
	return cur, s.save(ctx, cur)
}

// Revoke revokes a token and, recursively, every token created from it.
func (s *TokenStore) Revoke(ctx context.Context, t *Token) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revokeTree(ctx, t.Hash)
}

func (s *TokenStore) revokeTree(ctx context.Context, hash string) error {
	children, err := s.b.List(ctx, ns, "parent/"+hash+"/")
	if err != nil {
		return err
	}
	for _, c := range children {
		if err := s.revokeTree(ctx, c); err != nil {
			return err
		}
	}
	t, err := s.load(ctx, hash)
	if err != nil {
		return err
	}
	ops := []barrier.Op{{Path: "token/" + hash, Delete: true}}
	for _, c := range children {
		ops = append(ops, barrier.Op{Path: "parent/" + hash + "/" + c, Delete: true})
	}
	if t != nil {
		ops = append(ops, barrier.Op{Path: "accessor/" + t.Accessor, Delete: true})
		if t.Parent != "" {
			ops = append(ops, barrier.Op{Path: "parent/" + t.Parent + "/" + hash, Delete: true})
		}
	}
	return s.b.Txn(ctx, ns, ops)
}

// Tidy removes expired tokens. It returns how many were revoked.
func (s *TokenStore) Tidy(ctx context.Context) (int, error) {
	hashes, err := s.b.List(ctx, ns, "token/")
	if err != nil {
		return 0, err
	}
	n := 0
	now := time.Now()
	for _, h := range hashes {
		t, err := s.load(ctx, h)
		if err != nil || t == nil {
			continue
		}
		if t.Expired(now) || t.NumUses < 0 {
			if s.Revoke(ctx, t) == nil {
				n++
			}
		}
	}
	return n, nil
}

// Count returns the number of stored tokens.
func (s *TokenStore) Count(ctx context.Context) (int, error) {
	hashes, err := s.b.List(ctx, ns, "token/")
	return len(hashes), err
}
