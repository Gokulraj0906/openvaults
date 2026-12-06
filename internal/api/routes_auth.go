package api

import (
	"time"

	"github.com/gokulraj0906/openvaults/internal/auth"
	"github.com/gokulraj0906/openvaults/internal/policy"
)

func (s *Server) routesAuth() {
	tok := func(pattern, path, capability string, sudo bool, h handlerFunc) {
		s.handle(route{pattern: pattern, auth: true, unsealed: true, perm: static(path, capability, sudo), h: h})
	}
	tok("POST /v1/auth/token/create", "auth/token/create", policy.Update, false, s.tokenCreate)
	tok("GET /v1/auth/token/lookup-self", "auth/token/lookup-self", policy.Read, false, func(rc *reqCtx) (any, error) {
		return tokenView(rc.token), nil
	})
	tok("POST /v1/auth/token/lookup", "auth/token/lookup", policy.Update, false, func(rc *reqCtx) (any, error) {
		t, err := s.tokenArg(rc)
		if err != nil {
			return nil, err
		}
		return tokenView(t), nil
	})
	tok("POST /v1/auth/token/lookup-accessor", "auth/token/lookup-accessor", policy.Update, false, func(rc *reqCtx) (any, error) {
		t, err := s.accessorArg(rc)
		if err != nil {
			return nil, err
		}
		return tokenView(t), nil
	})
	tok("POST /v1/auth/token/renew-self", "auth/token/renew-self", policy.Update, false, func(rc *reqCtx) (any, error) {
		var req struct {
			Increment duration `json:"increment"`
		}
		if err := decode(rc, &req); err != nil {
			return nil, err
		}
		t, err := s.core.Tokens.Renew(rc.ctx, rc.token, time.Duration(req.Increment))
		if err != nil {
			return nil, err
		}
		return tokenView(t), nil
	})
	tok("POST /v1/auth/token/renew", "auth/token/renew", policy.Update, false, func(rc *reqCtx) (any, error) {
		var req struct {
			Token     string   `json:"token"`
			Increment duration `json:"increment"`
		}
		if err := decode(rc, &req); err != nil {
			return nil, err
		}
		t, err := s.core.Tokens.Lookup(rc.ctx, req.Token)
		if err != nil {
			return nil, notFound("token not found")
		}
		t, err = s.core.Tokens.Renew(rc.ctx, t, time.Duration(req.Increment))
		if err != nil {
			return nil, err
		}
		return tokenView(t), nil
	})
	tok("POST /v1/auth/token/revoke-self", "auth/token/revoke-self", policy.Update, false, func(rc *reqCtx) (any, error) {
		return nil, s.core.Tokens.Revoke(rc.ctx, rc.token)
	})
	tok("POST /v1/auth/token/revoke", "auth/token/revoke", policy.Update, false, func(rc *reqCtx) (any, error) {
		t, err := s.tokenArg(rc)
		if err != nil {
			return nil, err
		}
		return nil, s.core.Tokens.Revoke(rc.ctx, t)
	})
	tok("POST /v1/auth/token/revoke-accessor", "auth/token/revoke-accessor", policy.Update, false, func(rc *reqCtx) (any, error) {
		t, err := s.accessorArg(rc)
		if err != nil {
			return nil, err
		}
		return nil, s.core.Tokens.Revoke(rc.ctx, t)
	})

	// AppRole
	s.handle(route{pattern: "POST /v1/auth/approle/login", unsealed: true, login: true, h: s.approleLogin})
	tok("GET /v1/auth/approle/role", "auth/approle/role", policy.List, false, s.listRoles)
	tok("LIST /v1/auth/approle/role", "auth/approle/role", policy.List, false, s.listRoles)
	role := func(pattern, suffix, capability string, h handlerFunc) {
		s.handle(route{pattern: pattern, auth: true, unsealed: true, h: h,
			perm: func(rc *reqCtx) (string, string, bool, error) {
				return "auth/approle/role/" + rc.r.PathValue("name") + suffix, capability, false, nil
			}})
	}
	role("GET /v1/auth/approle/role/{name}", "", policy.Read, s.readRole)
	role("POST /v1/auth/approle/role/{name}", "", policy.Update, s.writeRole)
	role("PUT /v1/auth/approle/role/{name}", "", policy.Update, s.writeRole)
	role("DELETE /v1/auth/approle/role/{name}", "", policy.Delete, func(rc *reqCtx) (any, error) {
		return nil, invalid(s.core.AppRole.DeleteRole(rc.ctx, rc.r.PathValue("name")))
	})
	role("GET /v1/auth/approle/role/{name}/role-id", "/role-id", policy.Read, func(rc *reqCtx) (any, error) {
		r, err := s.core.AppRole.GetRole(rc.ctx, rc.r.PathValue("name"))
		if err != nil {
			return nil, invalid(err)
		}
		if r == nil {
			return nil, notFound("role not found")
		}
		return map[string]any{"role_id": r.RoleID}, nil
	})
	role("POST /v1/auth/approle/role/{name}/secret-id", "/secret-id", policy.Update, func(rc *reqCtx) (any, error) {
		var req struct {
			Metadata map[string]string `json:"metadata"`
		}
		if err := decode(rc, &req); err != nil {
			return nil, err
		}
		sid, acc, exp, err := s.core.AppRole.GenerateSecretID(rc.ctx, rc.r.PathValue("name"), req.Metadata)
		if err != nil {
			return nil, invalid(err)
		}
		out := map[string]any{"secret_id": sid, "secret_id_accessor": acc}
		if exp != 0 {
			out["expires_at"] = time.Unix(exp, 0).UTC()
		}
		return out, nil
	})
}

// tokenView is the public description of a token (never its secret).
func tokenView(t *auth.Token) map[string]any {
	v := map[string]any{
		"accessor": t.Accessor, "policies": t.Policies, "display_name": t.DisplayName,
		"meta": t.Meta, "renewable": t.Renewable, "created_at": time.Unix(t.CreatedAt, 0).UTC(),
		"num_uses": max(t.NumUses, 0), "path": t.Path, "orphan": t.Parent == "",
	}
	if t.ExpiresAt != 0 {
		v["expires_at"] = time.Unix(t.ExpiresAt, 0).UTC()
		v["ttl"] = max(int64(time.Until(time.Unix(t.ExpiresAt, 0)).Seconds()), 0)
	} else {
		v["expires_at"] = nil
		v["ttl"] = 0
	}
	if len(t.BoundCIDRs) > 0 {
		v["bound_cidrs"] = t.BoundCIDRs
	}
	return v
}

func authResponse(secret string, t *auth.Token) map[string]any {
	v := tokenView(t)
	v["client_token"] = secret
	return v
}

func (s *Server) tokenArg(rc *reqCtx) (*auth.Token, error) {
	var req struct {
		Token string `json:"token"`
	}
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	t, err := s.core.Tokens.Lookup(rc.ctx, req.Token)
	if err != nil {
		return nil, notFound("token not found")
	}
	return t, nil
}

func (s *Server) accessorArg(rc *reqCtx) (*auth.Token, error) {
	var req struct {
		Accessor string `json:"accessor"`
	}
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	t, err := s.core.Tokens.LookupAccessor(rc.ctx, req.Accessor)
	if err != nil {
		return nil, notFound("token not found")
	}
	return t, nil
}

func (s *Server) tokenCreate(rc *reqCtx) (any, error) {
	renewable := true
	var req struct {
		Policies        []string          `json:"policies"`
		TTL             duration          `json:"ttl"`
		ExplicitMaxTTL  duration          `json:"explicit_max_ttl"`
		DisplayName     string            `json:"display_name"`
		Meta            map[string]string `json:"meta"`
		Renewable       *bool             `json:"renewable"`
		NumUses         int               `json:"num_uses"`
		NoParent        bool              `json:"no_parent"`
		NoDefaultPolicy bool              `json:"no_default_policy"`
		BoundCIDRs      []string          `json:"bound_cidrs"`
	}
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	if req.Renewable != nil {
		renewable = *req.Renewable
	}
	parent := rc.token
	isRoot := parent.IsRoot()
	pols := req.Policies
	if len(pols) == 0 {
		pols = append([]string(nil), parent.Policies...)
	}
	for _, p := range pols {
		if !policy.ValidName(p) {
			return nil, badRequest("invalid policy name %q", p)
		}
		if isRoot || p == policy.DefaultName {
			continue
		}
		found := false
		for _, pp := range parent.Policies {
			if pp == p {
				found = true
			}
		}
		if !found {
			return nil, &apiError{status: 403, msg: "a child token may only have a subset of its parent's policies (missing: " + p + ")"}
		}
	}
	hasDefault := false
	for _, p := range pols {
		if p == policy.DefaultName {
			hasDefault = true
		}
	}
	if !req.NoDefaultPolicy && !hasDefault {
		pols = append([]string{policy.DefaultName}, pols...)
	}
	if req.NoParent && !isRoot && !rc.acl.Allowed("auth/token/create", policy.Update, true) {
		return nil, &apiError{status: 403, msg: "creating an orphan token requires sudo"}
	}
	cr := auth.CreateRequest{
		Policies: pols, TTL: time.Duration(req.TTL), MaxTTL: time.Duration(req.ExplicitMaxTTL),
		DisplayName: "token", Meta: req.Meta, Renewable: renewable, NumUses: req.NumUses,
		BoundCIDRs: req.BoundCIDRs, Path: "auth/token/create",
	}
	if req.DisplayName != "" {
		cr.DisplayName = "token-" + req.DisplayName
	}
	if !req.NoParent {
		cr.Parent = parent
	}
	// A root token creating a token with the root policy and no ttl gets a non-expiring root token.
	for _, p := range pols {
		if p == policy.RootName && isRoot && req.TTL == 0 {
			cr.NoExpiry = true
		}
	}
	secret, t, err := s.core.Tokens.Create(rc.ctx, cr)
	if err != nil {
		return nil, invalid(err)
	}
	return authResponse(secret, t), nil
}

func (s *Server) approleLogin(rc *reqCtx) (any, error) {
	var req struct {
		RoleID   string `json:"role_id"`
		SecretID string `json:"secret_id"`
	}
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	secret, t, err := s.core.AppRole.Login(rc.ctx, req.RoleID, req.SecretID, rc.ip)
	if err != nil {
		s.limiter.fail(rc.ip)
		s.metrics.authFailure()
		return nil, err
	}
	s.limiter.success(rc.ip)
	return authResponse(secret, t), nil
}

func (s *Server) listRoles(rc *reqCtx) (any, error) {
	names, err := s.core.AppRole.ListRoles(rc.ctx)
	if err != nil {
		return nil, err
	}
	return map[string]any{"keys": names}, nil
}

func roleView(r *auth.Role) map[string]any {
	return map[string]any{
		"name": r.Name, "policies": r.Policies, "token_ttl": r.TokenTTL, "token_max_ttl": r.TokenMaxTTL,
		"token_num_uses": r.TokenNumUses, "secret_id_ttl": r.SecretIDTTL, "secret_id_num_uses": r.SecretIDNumUses,
		"bound_cidrs": r.BoundCIDRs, "token_bound_cidrs": r.TokenBoundCIDRs,
	}
}

func (s *Server) readRole(rc *reqCtx) (any, error) {
	r, err := s.core.AppRole.GetRole(rc.ctx, rc.r.PathValue("name"))
	if err != nil {
		return nil, invalid(err)
	}
	if r == nil {
		return nil, notFound("role not found")
	}
	return roleView(r), nil
}

func (s *Server) writeRole(rc *reqCtx) (any, error) {
	var req struct {
		Policies        []string  `json:"policies"`
		TokenTTL        *duration `json:"token_ttl"`
		TokenMaxTTL     *duration `json:"token_max_ttl"`
		TokenNumUses    *int      `json:"token_num_uses"`
		SecretIDTTL     *duration `json:"secret_id_ttl"`
		SecretIDNumUses *int      `json:"secret_id_num_uses"`
		BoundCIDRs      []string  `json:"bound_cidrs"`
		TokenBoundCIDRs []string  `json:"token_bound_cidrs"`
	}
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	name := rc.r.PathValue("name")
	r, err := s.core.AppRole.GetRole(rc.ctx, name)
	if err != nil {
		return nil, invalid(err)
	}
	if r == nil {
		r = &auth.Role{Name: name}
	}
	for _, p := range req.Policies {
		if !policy.ValidName(p) || p == policy.RootName {
			return nil, badRequest("invalid policy %q for a role", p)
		}
	}
	if req.Policies != nil {
		r.Policies = req.Policies
	}
	secs := func(d *duration) int64 { return int64(time.Duration(*d) / time.Second) }
	if req.TokenTTL != nil {
		r.TokenTTL = secs(req.TokenTTL)
	}
	if req.TokenMaxTTL != nil {
		r.TokenMaxTTL = secs(req.TokenMaxTTL)
	}
	if req.TokenNumUses != nil {
		r.TokenNumUses = *req.TokenNumUses
	}
	if req.SecretIDTTL != nil {
		r.SecretIDTTL = secs(req.SecretIDTTL)
	}
	if req.SecretIDNumUses != nil {
		r.SecretIDNumUses = *req.SecretIDNumUses
	}
	if req.BoundCIDRs != nil {
		r.BoundCIDRs = req.BoundCIDRs
	}
	if req.TokenBoundCIDRs != nil {
		r.TokenBoundCIDRs = req.TokenBoundCIDRs
	}
	if _, err := s.core.AppRole.PutRole(rc.ctx, r); err != nil {
		return nil, invalid(err)
	}
	return nil, nil
}
