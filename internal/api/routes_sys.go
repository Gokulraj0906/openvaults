package api

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/gokulraj0906/openvaults/internal/audit"
	"github.com/gokulraj0906/openvaults/internal/core"
	"github.com/gokulraj0906/openvaults/internal/policy"
)

func (s *Server) routesSys() {
	// --- unauthenticated -------------------------------------------------------
	s.handle(route{pattern: "GET /v1/sys/health", noAudit: true, h: s.health})
	s.handle(route{pattern: "GET /v1/sys/seal-status", noAudit: true, h: func(rc *reqCtx) (any, error) {
		return s.core.Status(rc.ctx)
	}})
	s.handle(route{pattern: "POST /v1/sys/init", login: true, h: s.sysInit})
	s.handle(route{pattern: "POST /v1/sys/unseal", login: true, h: s.sysUnseal})
	s.handle(route{pattern: "GET /v1/sys/audit/public-key", noAudit: true, h: s.auditPublicKey})

	// Break-glass: a quorum of unseal-key holders can mint a new root token.
	s.handle(route{pattern: "GET /v1/sys/generate-root", unsealed: true, h: func(rc *reqCtx) (any, error) {
		return s.core.GenerateRootStatus(rc.ctx)
	}})
	s.handle(route{pattern: "POST /v1/sys/generate-root/update", unsealed: true, login: true, h: s.genRootUpdate})
	s.handle(route{pattern: "DELETE /v1/sys/generate-root", unsealed: true, h: func(rc *reqCtx) (any, error) {
		s.core.GenerateRootCancel()
		return nil, nil
	}})

	// Rekey: start needs a sudo token; key holders then submit shares.
	s.handle(route{pattern: "POST /v1/sys/rekey/init", auth: true, unsealed: true, perm: static("sys/rekey", policy.Update, true), h: s.rekeyInit})
	s.handle(route{pattern: "GET /v1/sys/rekey", unsealed: true, h: func(rc *reqCtx) (any, error) { return s.core.RekeyStatus(rc.ctx) }})
	s.handle(route{pattern: "POST /v1/sys/rekey/update", unsealed: true, login: true, h: s.rekeyUpdate})
	s.handle(route{pattern: "DELETE /v1/sys/rekey", auth: true, unsealed: true, perm: static("sys/rekey", policy.Update, true), h: func(rc *reqCtx) (any, error) {
		s.core.RekeyCancel()
		return nil, nil
	}})

	// --- authenticated ----------------------------------------------------------
	s.handle(route{pattern: "POST /v1/sys/seal", auth: true, unsealed: true, perm: static("sys/seal", policy.Update, true), h: func(rc *reqCtx) (any, error) {
		s.core.Seal()
		return nil, nil
	}})
	s.handle(route{pattern: "POST /v1/sys/capabilities-self", auth: true, unsealed: true, perm: static("sys/capabilities-self", policy.Update, false), h: s.capabilitiesSelf})

	s.handle(route{pattern: "GET /v1/sys/policies", auth: true, unsealed: true, perm: static("sys/policies", policy.List, false), h: s.listPolicies})
	s.handle(route{pattern: "LIST /v1/sys/policies", auth: true, unsealed: true, perm: static("sys/policies", policy.List, false), h: s.listPolicies})
	s.handle(route{pattern: "GET /v1/sys/policies/{name}", auth: true, unsealed: true, perm: pathPerm("sys/policies/", "name", policy.Read, false), h: s.readPolicy})
	s.handle(route{pattern: "PUT /v1/sys/policies/{name}", auth: true, unsealed: true, perm: pathPerm("sys/policies/", "name", policy.Update, true), h: s.writePolicy})
	s.handle(route{pattern: "POST /v1/sys/policies/{name}", auth: true, unsealed: true, perm: pathPerm("sys/policies/", "name", policy.Update, true), h: s.writePolicy})
	s.handle(route{pattern: "DELETE /v1/sys/policies/{name}", auth: true, unsealed: true, perm: pathPerm("sys/policies/", "name", policy.Delete, true), h: func(rc *reqCtx) (any, error) {
		return nil, invalid(s.core.Policies.Delete(rc.ctx, rc.r.PathValue("name")))
	}})

	s.handle(route{pattern: "GET /v1/sys/key-status", auth: true, unsealed: true, perm: static("sys/key-status", policy.Read, false), h: func(rc *reqCtx) (any, error) {
		return s.core.Barrier.Info(rc.ctx)
	}})
	s.handle(route{pattern: "POST /v1/sys/rotate/kek", auth: true, unsealed: true, perm: static("sys/rotate/kek", policy.Update, true), h: func(rc *reqCtx) (any, error) {
		v, err := s.core.RotateKEK(rc.ctx)
		if err != nil {
			return nil, err
		}
		return map[string]any{"kek_version": v}, nil
	}})
	s.handle(route{pattern: "POST /v1/sys/rotate/namespace/{ns}", auth: true, unsealed: true, perm: pathPerm("sys/rotate/namespace/", "ns", policy.Update, true), h: func(rc *reqCtx) (any, error) {
		v, err := s.core.RotateNamespace(rc.ctx, rc.r.PathValue("ns"))
		if err != nil {
			return nil, invalid(err)
		}
		return map[string]any{"namespace": rc.r.PathValue("ns"), "version": v, "rewrap": "started in background"}, nil
	}})

	s.handle(route{pattern: "POST /v1/sys/audit/checkpoint", auth: true, unsealed: true, perm: static("sys/audit/checkpoint", policy.Update, true), h: func(rc *reqCtx) (any, error) {
		return nil, s.core.Audit.Checkpoint()
	}})
	s.handle(route{pattern: "POST /v1/sys/audit-hash", auth: true, unsealed: true, perm: static("sys/audit-hash", policy.Update, true), h: s.auditHash})
	s.handle(route{pattern: "POST /v1/sys/random", auth: true, unsealed: true, perm: static("sys/random", policy.Update, false), h: s.random})

	metricsRoute := route{pattern: "GET /v1/sys/metrics", noAudit: true, h: s.metricsHandler}
	if !s.cfg.UnauthenticatedMetrics {
		metricsRoute.auth, metricsRoute.unsealed, metricsRoute.perm = true, true, static("sys/metrics", policy.Read, false)
	}
	s.handle(metricsRoute)

	s.handle(route{pattern: "GET /v1/sys/backup", auth: true, unsealed: true, perm: static("sys/backup", policy.Read, true), h: s.backup})
}

func (s *Server) health(rc *reqCtx) (any, error) {
	st, err := s.core.Status(rc.ctx)
	if err != nil {
		return nil, err
	}
	switch {
	case !st.Initialized:
		rc.status = http.StatusNotImplemented
	case st.Sealed:
		rc.status = http.StatusServiceUnavailable
	}
	// ?ok=true always returns 200 (for liveness probes that only care that the process is up).
	if rc.r.URL.Query().Get("ok") == "true" {
		rc.status = http.StatusOK
	}
	return map[string]any{
		"initialized": st.Initialized, "sealed": st.Sealed, "version": st.Version,
		"storage_type": st.StorageType, "audit_enabled": s.core.Audit.Enabled(),
	}, nil
}

func (s *Server) sysInit(rc *reqCtx) (any, error) {
	var req struct {
		SecretShares    int `json:"secret_shares"`
		SecretThreshold int `json:"secret_threshold"`
	}
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	if req.SecretShares == 0 {
		req.SecretShares, req.SecretThreshold = 5, 3
	}
	res, err := s.core.Init(rc.ctx, req.SecretShares, req.SecretThreshold)
	if err != nil {
		return nil, invalid(err)
	}
	return res, nil
}

func (s *Server) sysUnseal(rc *reqCtx) (any, error) {
	var req struct {
		Key   string `json:"key"`
		Reset bool   `json:"reset"`
	}
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	if req.Key == "" && !req.Reset {
		return nil, badRequest("key is required")
	}
	st, err := s.core.Unseal(rc.ctx, req.Key, req.Reset)
	if err != nil {
		s.limiter.fail(rc.ip)
		return nil, err
	}
	return st, nil
}

func (s *Server) genRootUpdate(rc *reqCtx) (any, error) {
	var req struct {
		Key   string `json:"key"`
		Nonce string `json:"nonce"`
	}
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	st, err := s.core.GenerateRootUpdate(rc.ctx, req.Key, req.Nonce)
	if err != nil {
		s.limiter.fail(rc.ip)
		return nil, invalid(err)
	}
	return st, nil
}

func (s *Server) rekeyInit(rc *reqCtx) (any, error) {
	var req struct {
		SecretShares    int `json:"secret_shares"`
		SecretThreshold int `json:"secret_threshold"`
	}
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	st, err := s.core.RekeyInit(rc.ctx, req.SecretShares, req.SecretThreshold)
	return st, invalid(err)
}

func (s *Server) rekeyUpdate(rc *reqCtx) (any, error) {
	var req struct {
		Key   string `json:"key"`
		Nonce string `json:"nonce"`
	}
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	st, err := s.core.RekeyUpdate(rc.ctx, req.Key, req.Nonce)
	if err != nil {
		s.limiter.fail(rc.ip)
		return nil, invalid(err)
	}
	return st, nil
}

func (s *Server) auditPublicKey(rc *reqCtx) (any, error) {
	pub := s.core.Audit.PublicKey()
	if len(pub) == 0 {
		return nil, badRequest("the audit signing key is available after the first unseal")
	}
	return map[string]any{
		"algorithm":  "hybrid-ed25519-ml-dsa-65",
		"context":    audit.SignContext,
		"key_id":     audit.KeyID(pub),
		"public_key": base64.StdEncoding.EncodeToString(pub),
	}, nil
}

func (s *Server) capabilitiesSelf(rc *reqCtx) (any, error) {
	var req struct {
		Paths []string `json:"paths"`
		Path  string   `json:"path"`
	}
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	if req.Path != "" {
		req.Paths = append(req.Paths, req.Path)
	}
	out := map[string][]string{}
	for _, p := range req.Paths {
		p = strings.TrimPrefix(strings.TrimPrefix(p, "/"), "v1/")
		out[p] = rc.acl.Capabilities(p)
	}
	return map[string]any{"capabilities": out}, nil
}

func (s *Server) listPolicies(rc *reqCtx) (any, error) {
	names, err := s.core.Policies.List(rc.ctx)
	if err != nil {
		return nil, err
	}
	return map[string]any{"keys": names}, nil
}

func (s *Server) readPolicy(rc *reqCtx) (any, error) {
	name := rc.r.PathValue("name")
	if name == policy.RootName {
		return map[string]any{"name": "root", "rules": []any{}, "builtin": true, "description": "grants every capability on every path"}, nil
	}
	p, err := s.core.Policies.Get(rc.ctx, name)
	if err != nil {
		return nil, invalid(err)
	}
	if p == nil {
		return nil, notFound("policy not found")
	}
	return p, nil
}

func (s *Server) writePolicy(rc *reqCtx) (any, error) {
	body, err := io.ReadAll(rc.r.Body)
	if err != nil {
		return nil, err
	}
	// Accept either the policy object or {"policy": <object or JSON string>}.
	var wrapper struct {
		Policy json.RawMessage `json:"policy"`
	}
	if json.Unmarshal(body, &wrapper) == nil && len(wrapper.Policy) > 0 {
		var asString string
		if json.Unmarshal(wrapper.Policy, &asString) == nil {
			body = []byte(asString)
		} else {
			body = wrapper.Policy
		}
	}
	p, err := policy.Parse(rc.r.PathValue("name"), body)
	if err != nil {
		return nil, badRequest("%v", err)
	}
	if err := s.core.Policies.Put(rc.ctx, p); err != nil {
		return nil, invalid(err)
	}
	return nil, nil
}

func (s *Server) auditHash(rc *reqCtx) (any, error) {
	var req struct {
		Input string `json:"input"`
	}
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	return map[string]any{"hash": s.core.Audit.HMAC(req.Input)}, nil
}

func (s *Server) random(rc *reqCtx) (any, error) {
	var req struct {
		Bytes  int    `json:"bytes"`
		Format string `json:"format"`
	}
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	if req.Bytes == 0 {
		req.Bytes = 32
	}
	if req.Bytes < 1 || req.Bytes > 4096 {
		return nil, badRequest("bytes must be between 1 and 4096")
	}
	b := make([]byte, req.Bytes)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	var out string
	switch req.Format {
	case "", "base64":
		out = base64.StdEncoding.EncodeToString(b)
	case "hex":
		out = hex.EncodeToString(b)
	default:
		return nil, badRequest("format must be base64 or hex")
	}
	return map[string]any{"random_bytes": out}, nil
}

func (s *Server) metricsHandler(rc *reqCtx) (any, error) {
	tokens := -1
	if !s.core.Sealed() {
		if n, err := s.core.Tokens.Count(rc.ctx); err == nil {
			tokens = n
		}
	}
	rc.raw = &raw{contentType: "text/plain; version=0.0.4", body: s.metrics.render(s.core.Sealed(), tokens, core.Version)}
	return nil, nil
}

func (s *Server) backup(rc *reqCtx) (any, error) {
	if s.cfg.Backup == nil {
		return nil, badRequest("the configured storage backend does not support online backup")
	}
	rc.raw = &raw{contentType: "application/octet-stream", stream: s.cfg.Backup}
	return nil, nil
}
