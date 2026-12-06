// Package api is OpenVault's HTTP/JSON interface. It is the only way in:
// the CLI, the web UI and every SDK use it, so any language that can make
// an HTTPS request can use OpenVault.
//
// Every request passes the same pipeline:
//
//	request id → rate limit → seal check → body limit → authenticate →
//	audit(request, fail closed) → authorise (deny by default) → handler →
//	audit(response, fail closed) → JSON envelope
package api

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/gokulraj0906/openvaults/internal/audit"
	"github.com/gokulraj0906/openvaults/internal/auth"
	"github.com/gokulraj0906/openvaults/internal/barrier"
	"github.com/gokulraj0906/openvaults/internal/core"
	"github.com/gokulraj0906/openvaults/internal/engines/kv"
	"github.com/gokulraj0906/openvaults/internal/engines/transit"
	"github.com/gokulraj0906/openvaults/internal/policy"
	"github.com/gokulraj0906/openvaults/internal/vcrypto"
)

// Config configures the HTTP layer.
type Config struct {
	MaxRequestBytes        int64
	RateLimitPerSecond     float64
	RateLimitBurst         int
	TrustedProxies         []string
	UnauthenticatedMetrics bool
	EnableUI               bool
	CORSAllowedOrigins     []string
	Backup                 func(w io.Writer) error // nil if the backend cannot back up online
}

// Server is the HTTP handler.
type Server struct {
	core    *core.Core
	cfg     Config
	mux     *http.ServeMux
	limiter *rateLimiter
	metrics *metrics
	log     *slog.Logger
	proxies []*net.IPNet
}

// New builds the handler.
func New(c *core.Core, cfg Config, log *slog.Logger) *Server {
	if cfg.MaxRequestBytes <= 0 {
		cfg.MaxRequestBytes = 1 << 20
	}
	if cfg.RateLimitPerSecond <= 0 {
		cfg.RateLimitPerSecond = 50
	}
	if cfg.RateLimitBurst <= 0 {
		cfg.RateLimitBurst = 100
	}
	s := &Server{
		core: c, cfg: cfg, mux: http.NewServeMux(), log: log,
		limiter: newRateLimiter(cfg.RateLimitPerSecond, cfg.RateLimitBurst),
		metrics: newMetrics(),
	}
	for _, p := range cfg.TrustedProxies {
		if _, n, err := net.ParseCIDR(p); err == nil {
			s.proxies = append(s.proxies, n)
		}
	}
	s.routesSys()
	s.routesAuth()
	s.routesKV()
	s.routesTransit()
	if cfg.EnableUI {
		s.routesUI()
	}
	return s
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	if s.cors(w, r) {
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) cors(w http.ResponseWriter, r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" || len(s.cfg.CORSAllowedOrigins) == 0 {
		return false
	}
	allowed := false
	for _, o := range s.cfg.CORSAllowedOrigins {
		if o == "*" || o == origin {
			allowed = true
		}
	}
	if !allowed {
		return false
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", origin)
	h.Set("Vary", "Origin")
	h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-OpenVault-Token, X-Request-Id")
	h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, LIST, OPTIONS")
	h.Set("Access-Control-Expose-Headers", "X-Request-Id")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	return false
}

// --- request context ---------------------------------------------------------------

type reqCtx struct {
	r      *http.Request
	ctx    context.Context
	id     string
	ip     string
	token  *auth.Token
	acl    *policy.ACL
	status int  // success status override
	raw    *raw // non-JSON response
}

type raw struct {
	contentType string
	body        []byte
	stream      func(w io.Writer) error
}

type permFunc func(rc *reqCtx) (path, capability string, sudo bool, err error)
type handlerFunc func(rc *reqCtx) (any, error)

type route struct {
	pattern  string // "METHOD /v1/..."
	auth     bool
	unsealed bool
	noAudit  bool
	login    bool // apply login back-off
	perm     permFunc
	h        handlerFunc
}

// static returns a permFunc with a fixed path and capability.
func static(path, capability string, sudo bool) permFunc {
	return func(*reqCtx) (string, string, bool, error) { return path, capability, sudo, nil }
}

// pathPerm builds the policy path from a prefix plus a wildcard.
func pathPerm(prefix, wildcard, capability string, sudo bool) permFunc {
	return func(rc *reqCtx) (string, string, bool, error) {
		return prefix + rc.r.PathValue(wildcard), capability, sudo, nil
	}
}

func (s *Server) handle(rt route) {
	s.mux.HandleFunc(rt.pattern, func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rc := &reqCtx{r: r, ctx: r.Context(), id: newRequestID(), ip: s.clientIP(r)}
		w.Header().Set("X-Request-Id", rc.id)
		w.Header().Set("Cache-Control", "no-store")
		status := s.serve(rt, rc, w)
		s.metrics.observe(rt.pattern, status, time.Since(start))
		s.log.Debug("request", "id", rc.id, "route", rt.pattern, "status", status, "ms", time.Since(start).Milliseconds(), "ip", rc.ip)
	})
}

func (s *Server) serve(rt route, rc *reqCtx, w http.ResponseWriter) int {
	rc.r.Body = http.MaxBytesReader(w, rc.r.Body, s.cfg.MaxRequestBytes)
	// Early refusals answer before the handler reads the body. Drain a small
	// body first: closing a socket with unread data makes some stacks
	// (notably Windows) send RST, and the client then sees "connection
	// reset" instead of the 429/503 we wrote.
	refuse := func(status int, msg string) int {
		_, _ = io.Copy(io.Discard, io.LimitReader(rc.r.Body, 64<<10))
		return writeError(w, rc, status, msg)
	}
	if !s.limiter.allow(rc.ip) {
		return refuse(http.StatusTooManyRequests, "rate limit exceeded; slow down")
	}
	// Back-off applies to credential-guessing endpoints only (logins, unseal,
	// rekey, generate-root). A caller with a valid token is never locked out
	// because someone else behind the same IP failed to log in; random token
	// guessing is hopeless (256-bit) and still costs rate-limit budget.
	if rt.login && s.limiter.lockedOut(rc.ip) {
		return refuse(http.StatusTooManyRequests, "too many failed authentication attempts; try again later")
	}
	if rt.unsealed && s.core.Sealed() {
		return refuse(http.StatusServiceUnavailable, "vault is sealed")
	}

	// Authenticate.
	var authErr error
	if rt.auth {
		secret := tokenFromRequest(rc.r)
		if secret == "" {
			authErr = errMissingToken
		} else if t, err := s.core.Tokens.Lookup(rc.ctx, secret); err != nil {
			if errors.Is(err, barrier.ErrSealed) {
				return writeError(w, rc, http.StatusServiceUnavailable, "vault is sealed")
			}
			authErr = errPermission
			s.limiter.fail(rc.ip)
			s.metrics.authFailure()
		} else if !t.CheckCIDR(rc.ip) {
			authErr = errPermission
			s.metrics.authFailure()
		} else {
			rc.token = t
			s.limiter.success(rc.ip)
		}
	}

	// Audit the request before doing anything (fail closed).
	var aAuth *audit.Auth
	if rc.token != nil {
		aAuth = &audit.Auth{
			TokenHMAC: s.core.Audit.HMAC(rc.token.Hash), Accessor: rc.token.Accessor,
			DisplayName: rc.token.DisplayName, Policies: rc.token.Policies,
		}
	}
	aReq := &audit.Request{Method: rc.r.Method, Path: rc.r.URL.Path, Operation: rt.pattern, RemoteAddr: rc.ip}
	doAudit := !rt.noAudit
	if doAudit {
		if err := s.core.Audit.Log(&audit.Entry{Type: "request", RequestID: rc.id, Auth: aAuth, Request: aReq}); err != nil {
			s.log.Error("audit request failed; rejecting request", "id", rc.id, "err", err)
			s.metrics.auditFailure()
			return writeError(w, rc, http.StatusServiceUnavailable, "audit log unavailable; request rejected")
		}
	}

	finish := func(status int, body []byte, errMsg string, rawResp *raw) int {
		if doAudit {
			if err := s.core.Audit.Log(&audit.Entry{Type: "response", RequestID: rc.id, Auth: aAuth, Request: aReq,
				Response: &audit.Response{Status: status, Error: errMsg}}); err != nil {
				s.log.Error("audit response failed; withholding response", "id", rc.id, "err", err)
				s.metrics.auditFailure()
				return writeError(w, rc, http.StatusInternalServerError, "audit log unavailable; response withheld")
			}
		}
		if rawResp != nil {
			w.Header().Set("Content-Type", rawResp.contentType)
			w.WriteHeader(status)
			if rawResp.stream != nil {
				if err := rawResp.stream(w); err != nil {
					s.log.Error("streaming response failed", "id", rc.id, "err", err)
				}
			} else {
				_, _ = w.Write(rawResp.body) // client went away; nothing to do
			}
			return status
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status != http.StatusNoContent {
			_, _ = w.Write(body) // client went away; nothing to do
		}
		return status
	}

	if authErr != nil {
		status, msg := statusFor(authErr)
		return finish(status, errorBody(rc, msg), msg, nil)
	}

	// Authorise.
	if rt.auth {
		acl, err := s.core.Policies.ACL(rc.ctx, rc.token)
		if err != nil {
			status, msg := statusFor(err)
			return finish(status, errorBody(rc, msg), msg, nil)
		}
		rc.acl = acl
		if rt.perm != nil {
			p, capability, sudo, err := rt.perm(rc)
			if err != nil {
				status, msg := statusFor(err)
				return finish(status, errorBody(rc, msg), msg, nil)
			}
			if !acl.Allowed(p, capability, sudo) {
				s.metrics.policyDenial()
				msg := fmt.Sprintf("permission denied: %s on %q", capability, p)
				if sudo {
					msg += " (requires sudo)"
				}
				return finish(http.StatusForbidden, errorBody(rc, msg), msg, nil)
			}
		}
		if err := s.core.Tokens.Use(rc.ctx, rc.token); err != nil {
			return finish(http.StatusForbidden, errorBody(rc, "permission denied"), "token uses exhausted", nil)
		}
		defer s.core.Tokens.RevokeIfExhausted(context.WithoutCancel(rc.ctx), rc.token)
	}

	data, err := rt.h(rc)
	if err != nil {
		status, msg := statusFor(err)
		if status >= 500 {
			s.log.Error("request failed", "id", rc.id, "route", rt.pattern, "err", err)
		}
		return finish(status, errorBody(rc, msg), msg, nil)
	}
	if rc.raw != nil {
		status := rc.status
		if status == 0 {
			status = http.StatusOK
		}
		return finish(status, nil, "", rc.raw)
	}
	status := rc.status
	if status == 0 {
		status = http.StatusOK
		if data == nil {
			status = http.StatusNoContent
		}
	}
	body, err := json.Marshal(envelope{RequestID: rc.id, Data: data})
	if err != nil {
		return finish(http.StatusInternalServerError, errorBody(rc, "internal error"), err.Error(), nil)
	}
	return finish(status, body, "", nil)
}

type envelope struct {
	RequestID string   `json:"request_id"`
	Data      any      `json:"data,omitempty"`
	Errors    []string `json:"errors,omitempty"`
}

func errorBody(rc *reqCtx, msg string) []byte {
	b, _ := json.Marshal(envelope{RequestID: rc.id, Errors: []string{msg}})
	return b
}

func writeError(w http.ResponseWriter, rc *reqCtx, status int, msg string) int {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(errorBody(rc, msg))
	return status
}

// --- errors -------------------------------------------------------------------------

type apiError struct {
	status int
	msg    string
}

func (e *apiError) Error() string { return e.msg }

func badRequest(format string, a ...any) error {
	return &apiError{status: http.StatusBadRequest, msg: fmt.Sprintf(format, a...)}
}

func notFound(msg string) error { return &apiError{status: http.StatusNotFound, msg: msg} }

// invalid marks any non-sentinel error from a validation-heavy call as a 400.
func invalid(err error) error {
	if err == nil {
		return nil
	}
	if s, _ := statusFor(err); s != http.StatusInternalServerError {
		return err
	}
	return &apiError{status: http.StatusBadRequest, msg: err.Error()}
}

var (
	errMissingToken = &apiError{status: http.StatusUnauthorized, msg: "missing client token (send 'Authorization: Bearer <token>' or 'X-OpenVault-Token')"}
	errPermission   = &apiError{status: http.StatusForbidden, msg: "permission denied"}
)

func statusFor(err error) (int, string) {
	var ae *apiError
	var mbe *http.MaxBytesError
	switch {
	case errors.As(err, &ae):
		return ae.status, ae.msg
	case errors.As(err, &mbe):
		return http.StatusRequestEntityTooLarge, "request body too large"
	case errors.Is(err, barrier.ErrSealed):
		return http.StatusServiceUnavailable, "vault is sealed"
	case errors.Is(err, barrier.ErrNotInitialized):
		return http.StatusBadRequest, "vault is not initialized"
	case errors.Is(err, barrier.ErrAlreadyInit):
		return http.StatusBadRequest, "vault is already initialized"
	case errors.Is(err, barrier.ErrBadUnsealKey), errors.Is(err, core.ErrBadShare):
		return http.StatusBadRequest, err.Error()
	case errors.Is(err, barrier.ErrBadPath):
		return http.StatusBadRequest, err.Error()
	case errors.Is(err, kv.ErrNotFound), errors.Is(err, transit.ErrKeyNotFound):
		return http.StatusNotFound, err.Error()
	case errors.Is(err, kv.ErrCAS), errors.Is(err, kv.ErrCASRequired), errors.Is(err, kv.ErrTooLarge):
		return http.StatusBadRequest, err.Error()
	case errors.Is(err, transit.ErrKeyExists):
		return http.StatusConflict, err.Error()
	case errors.Is(err, transit.ErrUnsupported), errors.Is(err, transit.ErrBadCiphertext),
		errors.Is(err, transit.ErrVersionTooOld), errors.Is(err, transit.ErrDeleteDisabled):
		return http.StatusBadRequest, err.Error()
	case errors.Is(err, auth.ErrTokenNotFound), errors.Is(err, auth.ErrInvalidCredentials), errors.Is(err, auth.ErrPermissionDenied):
		return http.StatusForbidden, "permission denied"
	case errors.Is(err, auth.ErrNotRenewable):
		return http.StatusBadRequest, err.Error()
	case errors.Is(err, core.ErrNoOperation), errors.Is(err, core.ErrOperationActive):
		return http.StatusBadRequest, err.Error()
	}
	return http.StatusInternalServerError, "internal server error"
}

// --- helpers ------------------------------------------------------------------------

func newRequestID() string {
	b, err := vcrypto.RandomBytes(16)
	if err != nil {
		return fmt.Sprintf("req-%d", time.Now().UnixNano())
	}
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func tokenFromRequest(r *http.Request) string {
	if t := r.Header.Get("X-OpenVault-Token"); t != "" {
		return strings.TrimSpace(t)
	}
	if a := r.Header.Get("Authorization"); len(a) > 7 && strings.EqualFold(a[:7], "Bearer ") {
		return strings.TrimSpace(a[7:])
	}
	return ""
}

func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil || len(s.proxies) == 0 {
		return host
	}
	trusted := false
	for _, n := range s.proxies {
		if n.Contains(ip) {
			trusted = true
		}
	}
	if !trusted {
		return host
	}
	// Use the right-most address in X-Forwarded-For that is not a trusted proxy.
	xff := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(xff) - 1; i >= 0; i-- {
		cand := net.ParseIP(strings.TrimSpace(xff[i]))
		if cand == nil {
			continue
		}
		isProxy := false
		for _, n := range s.proxies {
			if n.Contains(cand) {
				isProxy = true
			}
		}
		if !isProxy {
			return cand.String()
		}
	}
	return host
}

// decode reads a JSON body into v. An empty body leaves v unchanged.
func decode(rc *reqCtx, v any) error {
	body, err := io.ReadAll(rc.r.Body)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return badRequest("invalid JSON body: %v", err)
	}
	return nil
}

// duration accepts a JSON number (seconds) or string ("1h", "7d", "3600").
type duration time.Duration

func (d *duration) UnmarshalJSON(b []byte) error {
	var n float64
	if err := json.Unmarshal(b, &n); err == nil {
		if n < 0 {
			return fmt.Errorf("negative duration")
		}
		*d = duration(time.Duration(n * float64(time.Second)))
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a number of seconds or a string like \"1h\"")
	}
	v, err := auth.ParseTTL(s)
	if err != nil {
		return err
	}
	*d = duration(v)
	return nil
}
