// Package client is the official Go SDK for OpenVault.
//
//	c, err := client.FromEnv() // OPENVAULT_ADDR, OPENVAULT_TOKEN, OPENVAULT_CACERT, ...
//	secret, err := c.KVGet(ctx, "myapp/db")
//	password := secret["password"].(string)
//
// The SDK is a thin, dependency-free wrapper over the HTTP API, so it
// behaves exactly like the Python and Node SDKs and like plain curl.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Config configures a Client.
type Config struct {
	Address            string        // default http://127.0.0.1:8200
	Token              string        // client token
	CACert             string        // PEM file to trust (self-signed / private CA)
	ClientCert         string        // PEM client certificate for mTLS
	ClientKey          string        // PEM client key for mTLS
	InsecureSkipVerify bool          // never use in production
	Timeout            time.Duration // default 30s
	MaxRetries         int           // retries on 429/502/503/504 and network errors (default 2)
	// CacheTTL enables client-side caching of KV reads. Cached values are
	// also served (stale) for up to StaleIfError when the server is
	// unreachable or sealed, so a vault outage does not stop your app.
	CacheTTL     time.Duration
	StaleIfError time.Duration
}

// Client talks to an OpenVault server.
type Client struct {
	addr       string
	http       *http.Client
	maxRetries int

	mu    sync.RWMutex
	token string

	cacheTTL     time.Duration
	staleIfError time.Duration
	cacheMu      sync.Mutex
	cache        map[string]cacheEntry
}

type cacheEntry struct {
	data    map[string]any
	fetched time.Time
}

// APIError is returned for non-2xx responses.
type APIError struct {
	StatusCode int
	Errors     []string
	RequestID  string
}

func (e *APIError) Error() string {
	msg := strings.Join(e.Errors, "; ")
	if msg == "" {
		msg = http.StatusText(e.StatusCode)
	}
	return fmt.Sprintf("openvault: %s (status %d, request %s)", msg, e.StatusCode, e.RequestID)
}

// IsNotFound reports whether err is a 404.
func IsNotFound(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.StatusCode == http.StatusNotFound
}

// IsSealed reports whether err means the vault is sealed.
func IsSealed(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.StatusCode == http.StatusServiceUnavailable
}

// IsPermissionDenied reports whether err is a 401/403.
func IsPermissionDenied(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && (ae.StatusCode == http.StatusForbidden || ae.StatusCode == http.StatusUnauthorized)
}

// New creates a client.
func New(cfg Config) (*Client, error) {
	if cfg.Address == "" {
		cfg.Address = "http://127.0.0.1:8200"
	}
	if _, err := url.Parse(cfg.Address); err != nil {
		return nil, fmt.Errorf("openvault: bad address: %w", err)
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.MaxRetries == 0 {
		cfg.MaxRetries = 2
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.InsecureSkipVerify} // #nosec G402 -- explicit opt-in (OPENVAULT_SKIP_VERIFY), off by default
	if cfg.CACert != "" {
		pem, err := os.ReadFile(cfg.CACert)
		if err != nil {
			return nil, fmt.Errorf("openvault: reading CA cert: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("openvault: no certificates found in %s", cfg.CACert)
		}
		tlsCfg.RootCAs = pool
	}
	if cfg.ClientCert != "" || cfg.ClientKey != "" {
		cert, err := tls.LoadX509KeyPair(cfg.ClientCert, cfg.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("openvault: loading client certificate: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg
	if cfg.StaleIfError == 0 && cfg.CacheTTL > 0 {
		cfg.StaleIfError = 24 * time.Hour
	}
	return &Client{
		addr:         strings.TrimRight(cfg.Address, "/"),
		http:         &http.Client{Timeout: cfg.Timeout, Transport: tr},
		maxRetries:   cfg.MaxRetries,
		token:        cfg.Token,
		cacheTTL:     cfg.CacheTTL,
		staleIfError: cfg.StaleIfError,
		cache:        map[string]cacheEntry{},
	}, nil
}

// TokenFilePath is where `openvault login` stores the token.
func TokenFilePath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".openvault-token"
	}
	return filepath.Join(home, ".openvault-token")
}

// FromEnv builds a client from OPENVAULT_* environment variables. If
// OPENVAULT_TOKEN is unset, the token saved by `openvault login` is used.
func FromEnv() (*Client, error) {
	cfg := Config{
		Address:    os.Getenv("OPENVAULT_ADDR"),
		Token:      os.Getenv("OPENVAULT_TOKEN"),
		CACert:     os.Getenv("OPENVAULT_CACERT"),
		ClientCert: os.Getenv("OPENVAULT_CLIENT_CERT"),
		ClientKey:  os.Getenv("OPENVAULT_CLIENT_KEY"),
	}
	if v, _ := strconv.ParseBool(os.Getenv("OPENVAULT_SKIP_VERIFY")); v {
		cfg.InsecureSkipVerify = true
	}
	if cfg.Token == "" {
		if b, err := os.ReadFile(TokenFilePath()); err == nil {
			cfg.Token = strings.TrimSpace(string(b))
		}
	}
	return New(cfg)
}

// HTTPClient returns the underlying HTTP client (TLS settings applied).
func (c *Client) HTTPClient() *http.Client { return c.http }

// Address returns the server address.
func (c *Client) Address() string { return c.addr }

// Token returns the current token.
func (c *Client) Token() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.token
}

// SetToken replaces the token.
func (c *Client) SetToken(t string) {
	c.mu.Lock()
	c.token = t
	c.mu.Unlock()
}

type envelope struct {
	RequestID string          `json:"request_id"`
	Data      json.RawMessage `json:"data"`
	Errors    []string        `json:"errors"`
}

// Do performs a raw API call. path is relative to /v1/ (e.g. "kv/data/app").
// If out is non-nil, the response "data" field is decoded into it.
func (c *Client) Do(ctx context.Context, method, path string, body, out any) error {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return err
		}
	}
	u := c.addr + "/v1/" + strings.TrimPrefix(path, "/")
	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt*attempt) * 250 * time.Millisecond):
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "openvault-go-sdk")
		if t := c.Token(); t != "" {
			req.Header.Set("Authorization", "Bearer "+t)
		}
		// Only idempotent reads are retried after a network error; a write
		// might have been applied before the connection dropped.
		idempotent := method == "GET" || method == "LIST" || method == "HEAD"
		resp, err := c.http.Do(req)
		if err != nil {
			lastErr = err
			if idempotent {
				continue
			}
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		_ = resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		var env envelope
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &env)
		}
		if resp.StatusCode >= 300 {
			apiErr := &APIError{StatusCode: resp.StatusCode, Errors: env.Errors, RequestID: env.RequestID}
			// 429 is rejected before any work is done, so it is always safe to retry.
			if resp.StatusCode == http.StatusTooManyRequests ||
				(idempotent && (resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusGatewayTimeout)) {
				lastErr = apiErr
				continue
			}
			return apiErr
		}
		if out != nil && len(env.Data) > 0 {
			return json.Unmarshal(env.Data, out)
		}
		return nil
	}
	return lastErr
}

// --- system -----------------------------------------------------------------------

// SealStatus is the vault's seal state.
type SealStatus struct {
	Initialized bool   `json:"initialized"`
	Sealed      bool   `json:"sealed"`
	Threshold   int    `json:"threshold"`
	Shares      int    `json:"shares"`
	Progress    int    `json:"progress"`
	Version     string `json:"version"`
	StorageType string `json:"storage_type"`
}

// SealStatus returns the seal status.
func (c *Client) SealStatus(ctx context.Context) (*SealStatus, error) {
	var s SealStatus
	return &s, c.Do(ctx, "GET", "sys/seal-status", nil, &s)
}

// InitResponse holds the one-time init output.
type InitResponse struct {
	Keys      []string `json:"keys_base64"`
	RootToken string   `json:"root_token"`
	Shares    int      `json:"shares"`
	Threshold int      `json:"threshold"`
}

// Init initialises a new vault.
func (c *Client) Init(ctx context.Context, shares, threshold int) (*InitResponse, error) {
	var r InitResponse
	return &r, c.Do(ctx, "POST", "sys/init", map[string]int{"secret_shares": shares, "secret_threshold": threshold}, &r)
}

// Unseal submits one unseal share.
func (c *Client) Unseal(ctx context.Context, share string) (*SealStatus, error) {
	var s SealStatus
	return &s, c.Do(ctx, "POST", "sys/unseal", map[string]string{"key": share}, &s)
}

// Seal seals the vault.
func (c *Client) Seal(ctx context.Context) error { return c.Do(ctx, "POST", "sys/seal", nil, nil) }

// --- auth -------------------------------------------------------------------------------

// AuthInfo describes a token returned by a login or create call.
type AuthInfo struct {
	ClientToken string            `json:"client_token"`
	Accessor    string            `json:"accessor"`
	Policies    []string          `json:"policies"`
	Renewable   bool              `json:"renewable"`
	TTL         int64             `json:"ttl"`
	ExpiresAt   *time.Time        `json:"expires_at"`
	DisplayName string            `json:"display_name"`
	Meta        map[string]string `json:"meta"`
}

// AppRoleLogin logs in with role_id/secret_id and switches the client to the new token.
func (c *Client) AppRoleLogin(ctx context.Context, roleID, secretID string) (*AuthInfo, error) {
	var a AuthInfo
	if err := c.Do(ctx, "POST", "auth/approle/login", map[string]string{"role_id": roleID, "secret_id": secretID}, &a); err != nil {
		return nil, err
	}
	c.SetToken(a.ClientToken)
	return &a, nil
}

// LookupSelf describes the current token.
func (c *Client) LookupSelf(ctx context.Context) (*AuthInfo, error) {
	var a AuthInfo
	return &a, c.Do(ctx, "GET", "auth/token/lookup-self", nil, &a)
}

// RenewSelf renews the current token.
func (c *Client) RenewSelf(ctx context.Context, increment time.Duration) (*AuthInfo, error) {
	var a AuthInfo
	body := map[string]any{}
	if increment > 0 {
		body["increment"] = int64(increment / time.Second)
	}
	return &a, c.Do(ctx, "POST", "auth/token/renew-self", body, &a)
}

// KeepTokenAlive renews the token at half its TTL until ctx is done.
func (c *Client) KeepTokenAlive(ctx context.Context) {
	go func() {
		wait := time.Minute
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			a, err := c.RenewSelf(ctx, 0)
			if err != nil || a.TTL <= 0 {
				wait = time.Minute
				continue
			}
			wait = max(time.Duration(a.TTL)*time.Second/2, 10*time.Second)
		}
	}()
}

// --- KV ------------------------------------------------------------------------------------

type kvRead struct {
	Data     map[string]any `json:"data"`
	Metadata struct {
		Version int `json:"version"`
	} `json:"metadata"`
}

// KVGet reads the latest version of a secret.
func (c *Client) KVGet(ctx context.Context, path string) (map[string]any, error) {
	key := path
	if c.cacheTTL > 0 {
		c.cacheMu.Lock()
		e, ok := c.cache[key]
		c.cacheMu.Unlock()
		if ok && time.Since(e.fetched) < c.cacheTTL {
			return copyMap(e.data), nil
		}
	}
	data, _, err := c.KVGetVersion(ctx, path, 0)
	if err != nil {
		if c.cacheTTL > 0 && !IsNotFound(err) && !IsPermissionDenied(err) {
			c.cacheMu.Lock()
			e, ok := c.cache[key]
			c.cacheMu.Unlock()
			if ok && time.Since(e.fetched) < c.staleIfError {
				return copyMap(e.data), nil
			}
		}
		return nil, err
	}
	if c.cacheTTL > 0 {
		c.cacheMu.Lock()
		c.cache[key] = cacheEntry{data: copyMap(data), fetched: time.Now()}
		c.cacheMu.Unlock()
	}
	return data, nil
}

func copyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// KVGetVersion reads a specific version (0 = latest) and returns the version read.
func (c *Client) KVGetVersion(ctx context.Context, path string, version int) (map[string]any, int, error) {
	p := "kv/data/" + escapePath(path)
	if version > 0 {
		p += "?version=" + strconv.Itoa(version)
	}
	var r kvRead
	if err := c.Do(ctx, "GET", p, nil, &r); err != nil {
		return nil, 0, err
	}
	return r.Data, r.Metadata.Version, nil
}

// KVGetString reads a single string field.
func (c *Client) KVGetString(ctx context.Context, path, field string) (string, error) {
	d, err := c.KVGet(ctx, path)
	if err != nil {
		return "", err
	}
	v, ok := d[field]
	if !ok {
		return "", fmt.Errorf("openvault: field %q not found in %s", field, path)
	}
	if s, ok := v.(string); ok {
		return s, nil
	}
	b, _ := json.Marshal(v)
	return string(b), nil
}

// KVPut writes a new version and returns its number. cas < 0 disables check-and-set.
func (c *Client) KVPut(ctx context.Context, path string, data map[string]any, cas int) (int, error) {
	body := map[string]any{"data": data}
	if cas >= 0 {
		body["options"] = map[string]int{"cas": cas}
	}
	var r struct {
		Version int `json:"version"`
	}
	err := c.Do(ctx, "PUT", "kv/data/"+escapePath(path), body, &r)
	c.invalidate(path)
	return r.Version, err
}

// KVPatch merges fields into the latest version (nil value removes a field).
func (c *Client) KVPatch(ctx context.Context, path string, data map[string]any) (int, error) {
	var r struct {
		Version int `json:"version"`
	}
	err := c.Do(ctx, "PATCH", "kv/data/"+escapePath(path), map[string]any{"data": data}, &r)
	c.invalidate(path)
	return r.Version, err
}

// KVDelete soft-deletes the latest version.
func (c *Client) KVDelete(ctx context.Context, path string) error {
	c.invalidate(path)
	return c.Do(ctx, "DELETE", "kv/data/"+escapePath(path), nil, nil)
}

// KVList lists secrets and folders (folders end in "/") under prefix.
func (c *Client) KVList(ctx context.Context, prefix string) ([]string, error) {
	var r struct {
		Keys []string `json:"keys"`
	}
	err := c.Do(ctx, "LIST", "kv/metadata/"+escapePath(prefix), nil, &r)
	if IsNotFound(err) {
		return []string{}, nil
	}
	return r.Keys, err
}

func (c *Client) invalidate(path string) {
	c.cacheMu.Lock()
	delete(c.cache, path)
	c.cacheMu.Unlock()
}

func escapePath(p string) string {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	for i, s := range parts {
		parts[i] = url.PathEscape(s)
	}
	out := strings.Join(parts, "/")
	if strings.HasSuffix(p, "/") && out != "" {
		out += "/"
	}
	return out
}

// --- transit ------------------------------------------------------------------------------

// TransitCreateKey creates a named key. keyType "" means aes256-gcm.
func (c *Client) TransitCreateKey(ctx context.Context, name, keyType string) error {
	return c.Do(ctx, "POST", "transit/keys/"+url.PathEscape(name), map[string]string{"type": keyType}, nil)
}

// Encrypt encrypts plaintext with a transit key. aad is optional context
// that must be supplied again to decrypt.
func (c *Client) Encrypt(ctx context.Context, key string, plaintext, aad []byte) (string, error) {
	body := map[string]string{"plaintext": base64.StdEncoding.EncodeToString(plaintext)}
	if len(aad) > 0 {
		body["context"] = base64.StdEncoding.EncodeToString(aad)
	}
	var r struct {
		Ciphertext string `json:"ciphertext"`
	}
	return r.Ciphertext, c.Do(ctx, "POST", "transit/encrypt/"+url.PathEscape(key), body, &r)
}

// Decrypt reverses Encrypt.
func (c *Client) Decrypt(ctx context.Context, key, ciphertext string, aad []byte) ([]byte, error) {
	body := map[string]string{"ciphertext": ciphertext}
	if len(aad) > 0 {
		body["context"] = base64.StdEncoding.EncodeToString(aad)
	}
	var r struct {
		Plaintext string `json:"plaintext"`
	}
	if err := c.Do(ctx, "POST", "transit/decrypt/"+url.PathEscape(key), body, &r); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(r.Plaintext)
}

// DataKey returns a fresh data key in plaintext and wrapped form
// (envelope encryption: encrypt locally with plaintext, store wrapped).
func (c *Client) DataKey(ctx context.Context, key string) (plaintext []byte, wrapped string, err error) {
	var r struct {
		Plaintext  string `json:"plaintext"`
		Ciphertext string `json:"ciphertext"`
	}
	if err := c.Do(ctx, "POST", "transit/datakey/"+url.PathEscape(key), map[string]any{}, &r); err != nil {
		return nil, "", err
	}
	pt, err := base64.StdEncoding.DecodeString(r.Plaintext)
	return pt, r.Ciphertext, err
}

// Sign signs data with a signing key.
func (c *Client) Sign(ctx context.Context, key string, data []byte) (string, error) {
	var r struct {
		Signature string `json:"signature"`
	}
	return r.Signature, c.Do(ctx, "POST", "transit/sign/"+url.PathEscape(key), map[string]string{"input": base64.StdEncoding.EncodeToString(data)}, &r)
}

// Verify checks a signature.
func (c *Client) Verify(ctx context.Context, key string, data []byte, signature string) (bool, error) {
	var r struct {
		Valid bool `json:"valid"`
	}
	err := c.Do(ctx, "POST", "transit/verify/"+url.PathEscape(key), map[string]string{"input": base64.StdEncoding.EncodeToString(data), "signature": signature}, &r)
	return r.Valid, err
}
