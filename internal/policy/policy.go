// Package policy implements path-based, deny-by-default access control.
//
// A policy is a list of rules. Each rule has a path pattern and a set of
// capabilities. Patterns support:
//
//	exact       "kv/data/app/db"
//	prefix      "kv/data/app/*"     (a trailing * matches anything)
//	segment     "kv/data/+/db"      (+ matches exactly one path segment)
//
// A request is allowed if at least one matching rule grants the needed
// capability and no matching rule has "deny". No match means deny.
package policy

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Capabilities.
const (
	Read   = "read"
	Create = "create"
	Update = "update"
	Delete = "delete"
	List   = "list"
	Sudo   = "sudo"
	Deny   = "deny"
)

var validCaps = map[string]bool{Read: true, Create: true, Update: true, Delete: true, List: true, Sudo: true, Deny: true}

// Built-in policy names.
const (
	RootName    = "root"
	DefaultName = "default"
)

var nameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

// Rule grants capabilities on a path pattern.
type Rule struct {
	Path         string   `json:"path"`
	Capabilities []string `json:"capabilities"`
}

// Policy is a named set of rules.
type Policy struct {
	Name  string `json:"name"`
	Rules []Rule `json:"rules"`
}

// DefaultPolicy is attached to every token: it lets a token manage itself.
var DefaultPolicy = Policy{
	Name: DefaultName,
	Rules: []Rule{
		{Path: "auth/token/lookup-self", Capabilities: []string{Read}},
		{Path: "auth/token/renew-self", Capabilities: []string{Update}},
		{Path: "auth/token/revoke-self", Capabilities: []string{Update}},
		{Path: "sys/capabilities-self", Capabilities: []string{Update}},
	},
}

// ValidName reports whether n is an acceptable policy name.
func ValidName(n string) bool { return nameRe.MatchString(n) }

// Validate checks a policy for errors.
func (p *Policy) Validate() error {
	if !ValidName(p.Name) {
		return fmt.Errorf("invalid policy name %q", p.Name)
	}
	if p.Name == RootName {
		return fmt.Errorf("the root policy is built in and cannot be changed")
	}
	if len(p.Rules) == 0 {
		return fmt.Errorf("policy %q has no rules", p.Name)
	}
	for i, r := range p.Rules {
		if r.Path == "" || strings.HasPrefix(r.Path, "/") {
			return fmt.Errorf("rule %d: path must be non-empty and relative (no leading /)", i)
		}
		if idx := strings.Index(r.Path, "*"); idx >= 0 && idx != len(r.Path)-1 {
			return fmt.Errorf("rule %d: * is only allowed at the end of a path", i)
		}
		if len(r.Capabilities) == 0 {
			return fmt.Errorf("rule %d: no capabilities", i)
		}
		for _, c := range r.Capabilities {
			if !validCaps[c] {
				return fmt.Errorf("rule %d: unknown capability %q", i, c)
			}
		}
	}
	return nil
}

// Parse decodes and validates a JSON policy.
func Parse(name string, raw []byte) (*Policy, error) {
	var p Policy
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("invalid policy JSON: %w", err)
	}
	if name != "" {
		p.Name = name
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// match reports whether pattern matches path.
func match(pattern, path string) bool {
	prefix := strings.HasSuffix(pattern, "*")
	if prefix {
		pattern = strings.TrimSuffix(pattern, "*")
	}
	if !strings.Contains(pattern, "+") {
		if prefix {
			return strings.HasPrefix(path, pattern)
		}
		return pattern == path
	}
	// Segment-wise match with + wildcards.
	ps := strings.Split(pattern, "/")
	xs := strings.Split(path, "/")
	if prefix {
		// The last pattern segment is a prefix of the corresponding path segment
		// and anything may follow.
		if len(xs) < len(ps) {
			return false
		}
		for i, seg := range ps {
			last := i == len(ps)-1
			switch {
			case seg == "+":
				if xs[i] == "" {
					return false
				}
			case last:
				if !strings.HasPrefix(xs[i], seg) {
					return false
				}
			case seg != xs[i]:
				return false
			}
		}
		return true
	}
	if len(xs) != len(ps) {
		return false
	}
	for i, seg := range ps {
		if seg == "+" {
			if xs[i] == "" {
				return false
			}
			continue
		}
		if seg != xs[i] {
			return false
		}
	}
	return true
}

// ACL is the compiled set of policies attached to a token.
type ACL struct {
	root  bool
	rules []Rule
}

// NewACL compiles policies. Including the root policy grants everything.
func NewACL(policies []*Policy, isRoot bool) *ACL {
	a := &ACL{root: isRoot}
	for _, p := range policies {
		if p == nil {
			continue
		}
		a.rules = append(a.rules, p.Rules...)
	}
	return a
}

// Capabilities returns the effective capabilities on path.
func (a *ACL) Capabilities(path string) []string {
	if a.root {
		return []string{RootName}
	}
	set := map[string]bool{}
	for _, r := range a.rules {
		if !match(r.Path, path) {
			continue
		}
		for _, c := range r.Capabilities {
			if c == Deny {
				return []string{Deny}
			}
			set[c] = true
		}
	}
	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return []string{Deny}
	}
	return out
}

// Allowed reports whether cap is granted on path. If sudo is true the
// sudo capability is required in addition.
func (a *ACL) Allowed(path, capability string, sudo bool) bool {
	if a.root {
		return true
	}
	caps := a.Capabilities(path)
	has := func(c string) bool {
		for _, x := range caps {
			if x == c {
				return true
			}
		}
		return false
	}
	if has(Deny) {
		return false
	}
	if sudo && !has(Sudo) {
		return false
	}
	return has(capability)
}
