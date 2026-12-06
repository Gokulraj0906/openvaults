package core

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/gokulraj0906/openvaults/internal/auth"
	"github.com/gokulraj0906/openvaults/internal/barrier"
	"github.com/gokulraj0906/openvaults/internal/policy"
)

// PolicyStore keeps policies inside the barrier.
type PolicyStore struct {
	b *barrier.Barrier
}

// Get returns a policy (built-in default if not overridden), or nil.
func (s *PolicyStore) Get(ctx context.Context, name string) (*policy.Policy, error) {
	if !policy.ValidName(name) {
		return nil, fmt.Errorf("invalid policy name")
	}
	if name == policy.RootName {
		return nil, nil
	}
	raw, err := s.b.Get(ctx, sysNS, "policy/"+name)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		if name == policy.DefaultName {
			p := policy.DefaultPolicy
			return &p, nil
		}
		return nil, nil
	}
	var p policy.Policy
	return &p, json.Unmarshal(raw, &p)
}

// Put stores a validated policy.
func (s *PolicyStore) Put(ctx context.Context, p *policy.Policy) error {
	if err := p.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return s.b.Put(ctx, sysNS, "policy/"+p.Name, raw)
}

// Delete removes a policy. root and default cannot be deleted.
func (s *PolicyStore) Delete(ctx context.Context, name string) error {
	if name == policy.RootName || name == policy.DefaultName {
		return fmt.Errorf("cannot delete built-in policy %q", name)
	}
	if !policy.ValidName(name) {
		return fmt.Errorf("invalid policy name")
	}
	return s.b.Delete(ctx, sysNS, "policy/"+name)
}

// List returns policy names including built-ins.
func (s *PolicyStore) List(ctx context.Context) ([]string, error) {
	names, err := s.b.List(ctx, sysNS, "policy/")
	if err != nil {
		return nil, err
	}
	set := map[string]bool{policy.RootName: true, policy.DefaultName: true}
	for _, n := range names {
		set[n] = true
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}

// ACL compiles the policies of a token. Unknown policies are ignored
// (deny by default).
func (s *PolicyStore) ACL(ctx context.Context, t *auth.Token) (*policy.ACL, error) {
	if t.IsRoot() {
		return policy.NewACL(nil, true), nil
	}
	var ps []*policy.Policy
	for _, name := range t.Policies {
		p, err := s.Get(ctx, name)
		if err != nil {
			return nil, err
		}
		if p != nil {
			ps = append(ps, p)
		}
	}
	return policy.NewACL(ps, false), nil
}
