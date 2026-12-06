package auth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/gokulraj0906/openvaults/internal/barrier"
)

// AppRole is machine authentication: a role_id (like a username, not
// secret) plus a secret_id (short-lived and/or limited-use credential).

var (
	ErrInvalidCredentials = errors.New("invalid role_id or secret_id")
	roleNameRe            = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
)

// Role is an AppRole definition.
type Role struct {
	Name            string   `json:"name"`
	RoleID          string   `json:"role_id"`
	Policies        []string `json:"policies"`
	TokenTTL        int64    `json:"token_ttl"`     // seconds, 0 = default
	TokenMaxTTL     int64    `json:"token_max_ttl"` // seconds, 0 = default max
	TokenNumUses    int      `json:"token_num_uses"`
	SecretIDTTL     int64    `json:"secret_id_ttl"`      // seconds, 0 = never expires
	SecretIDNumUses int      `json:"secret_id_num_uses"` // 0 = unlimited
	BoundCIDRs      []string `json:"bound_cidrs,omitempty"`
	TokenBoundCIDRs []string `json:"token_bound_cidrs,omitempty"`
}

type secretID struct {
	Accessor  string            `json:"accessor"`
	CreatedAt int64             `json:"created_at"`
	ExpiresAt int64             `json:"expires_at"`
	UsesLeft  int               `json:"uses_left"` // -1 = unlimited
	Meta      map[string]string `json:"meta,omitempty"`
}

// AppRoleStore manages roles and secret IDs.
type AppRoleStore struct {
	b      *barrier.Barrier
	tokens *TokenStore
	mu     sync.Mutex
}

// NewAppRoleStore returns an AppRole store.
func NewAppRoleStore(b *barrier.Barrier, t *TokenStore) *AppRoleStore {
	return &AppRoleStore{b: b, tokens: t}
}

// ValidRoleName reports whether n is acceptable.
func ValidRoleName(n string) bool { return roleNameRe.MatchString(n) }

// GetRole loads a role or returns nil.
func (s *AppRoleStore) GetRole(ctx context.Context, name string) (*Role, error) {
	if !ValidRoleName(name) {
		return nil, fmt.Errorf("invalid role name")
	}
	raw, err := s.b.Get(ctx, ns, "approle/role/"+name)
	if err != nil || raw == nil {
		return nil, err
	}
	var r Role
	return &r, json.Unmarshal(raw, &r)
}

// PutRole creates or updates a role. role_id is generated on create.
func (s *AppRoleStore) PutRole(ctx context.Context, r *Role) (*Role, error) {
	if !ValidRoleName(r.Name) {
		return nil, fmt.Errorf("invalid role name")
	}
	if err := ValidateCIDRs(append(append([]string{}, r.BoundCIDRs...), r.TokenBoundCIDRs...)); err != nil {
		return nil, err
	}
	if r.TokenTTL < 0 || r.TokenMaxTTL < 0 || r.SecretIDTTL < 0 || r.SecretIDNumUses < 0 || r.TokenNumUses < 0 {
		return nil, fmt.Errorf("ttl and use counts must be >= 0")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, err := s.GetRole(ctx, r.Name)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		r.RoleID = existing.RoleID
	} else {
		id, err := randomID("")
		if err != nil {
			return nil, err
		}
		r.RoleID = id[:36]
	}
	r.Policies = dedupe(r.Policies)
	raw, _ := json.Marshal(r)
	err = s.b.Txn(ctx, ns, []barrier.Op{
		{Path: "approle/role/" + r.Name, Value: raw},
		{Path: "approle/roleid/" + r.RoleID, Value: []byte(r.Name)},
	})
	return r, err
}

// DeleteRole removes a role and all its secret IDs.
func (s *AppRoleStore) DeleteRole(ctx context.Context, name string) error {
	r, err := s.GetRole(ctx, name)
	if err != nil || r == nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ids, err := s.b.List(ctx, ns, "approle/secretid/"+name+"/")
	if err != nil {
		return err
	}
	ops := []barrier.Op{
		{Path: "approle/role/" + name, Delete: true},
		{Path: "approle/roleid/" + r.RoleID, Delete: true},
	}
	for _, h := range ids {
		ops = append(ops, barrier.Op{Path: "approle/secretid/" + name + "/" + h, Delete: true})
	}
	return s.b.Txn(ctx, ns, ops)
}

// ListRoles returns role names.
func (s *AppRoleStore) ListRoles(ctx context.Context) ([]string, error) {
	out, err := s.b.List(ctx, ns, "approle/role/")
	sort.Strings(out)
	return out, err
}

// GenerateSecretID creates a new secret_id for a role (shown once).
func (s *AppRoleStore) GenerateSecretID(ctx context.Context, name string, meta map[string]string) (string, string, int64, error) {
	r, err := s.GetRole(ctx, name)
	if err != nil {
		return "", "", 0, err
	}
	if r == nil {
		return "", "", 0, fmt.Errorf("role %q not found", name)
	}
	sid, err := randomID("")
	if err != nil {
		return "", "", 0, err
	}
	acc, err := randomID("")
	if err != nil {
		return "", "", 0, err
	}
	rec := secretID{Accessor: acc[:24], CreatedAt: time.Now().Unix(), UsesLeft: -1, Meta: meta}
	if r.SecretIDNumUses > 0 {
		rec.UsesLeft = r.SecretIDNumUses
	}
	if r.SecretIDTTL > 0 {
		rec.ExpiresAt = time.Now().Add(time.Duration(r.SecretIDTTL) * time.Second).Unix()
	}
	raw, _ := json.Marshal(rec)
	if err := s.b.Put(ctx, ns, "approle/secretid/"+name+"/"+HashToken(sid), raw); err != nil {
		return "", "", 0, err
	}
	return sid, rec.Accessor, rec.ExpiresAt, nil
}

// Login exchanges role_id + secret_id for a token.
func (s *AppRoleStore) Login(ctx context.Context, roleID, sid, remoteIP string) (string, *Token, error) {
	if roleID == "" || sid == "" || len(roleID) > 128 || len(sid) > 128 {
		return "", nil, ErrInvalidCredentials
	}
	nameRaw, err := s.b.Get(ctx, ns, "approle/roleid/"+HashlessID(roleID))
	if err != nil {
		return "", nil, err
	}
	if nameRaw == nil {
		return "", nil, ErrInvalidCredentials
	}
	r, err := s.GetRole(ctx, string(nameRaw))
	if err != nil || r == nil || subtle.ConstantTimeCompare([]byte(r.RoleID), []byte(roleID)) != 1 {
		return "", nil, ErrInvalidCredentials
	}
	if !CIDRAllowed(r.BoundCIDRs, remoteIP) {
		return "", nil, ErrInvalidCredentials
	}

	s.mu.Lock()
	key := "approle/secretid/" + r.Name + "/" + HashToken(sid)
	raw, err := s.b.Get(ctx, ns, key)
	if err != nil || raw == nil {
		s.mu.Unlock()
		if err != nil {
			return "", nil, err
		}
		return "", nil, ErrInvalidCredentials
	}
	var rec secretID
	if err := json.Unmarshal(raw, &rec); err != nil {
		s.mu.Unlock()
		return "", nil, err
	}
	if rec.ExpiresAt != 0 && time.Now().Unix() >= rec.ExpiresAt {
		_ = s.b.Delete(ctx, ns, key)
		s.mu.Unlock()
		return "", nil, ErrInvalidCredentials
	}
	if rec.UsesLeft > 0 {
		rec.UsesLeft--
		if rec.UsesLeft == 0 {
			err = s.b.Delete(ctx, ns, key)
		} else {
			raw, _ = json.Marshal(rec)
			err = s.b.Put(ctx, ns, key, raw)
		}
		if err != nil {
			s.mu.Unlock()
			return "", nil, err
		}
	}
	s.mu.Unlock()

	return s.tokens.Create(ctx, CreateRequest{
		Policies:    append([]string{"default"}, r.Policies...),
		TTL:         time.Duration(r.TokenTTL) * time.Second,
		MaxTTL:      time.Duration(r.TokenMaxTTL) * time.Second,
		DisplayName: "approle-" + r.Name,
		Meta:        map[string]string{"role_name": r.Name},
		Renewable:   true,
		NumUses:     r.TokenNumUses,
		BoundCIDRs:  r.TokenBoundCIDRs,
		Path:        "auth/approle/login",
	})
}

// HashlessID guards role IDs used as storage path segments.
func HashlessID(id string) string {
	for _, c := range id {
		if !(c == '-' || c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return "invalid"
		}
	}
	return id
}

// Tidy removes expired secret IDs.
func (s *AppRoleStore) Tidy(ctx context.Context) (int, error) {
	roles, err := s.ListRoles(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	now := time.Now().Unix()
	for _, role := range roles {
		ids, err := s.b.List(ctx, ns, "approle/secretid/"+role+"/")
		if err != nil {
			continue
		}
		for _, h := range ids {
			key := "approle/secretid/" + role + "/" + h
			raw, err := s.b.Get(ctx, ns, key)
			if err != nil || raw == nil {
				continue
			}
			var rec secretID
			if json.Unmarshal(raw, &rec) == nil && rec.ExpiresAt != 0 && now >= rec.ExpiresAt {
				if s.b.Delete(ctx, ns, key) == nil {
					n++
				}
			}
		}
	}
	return n, nil
}
