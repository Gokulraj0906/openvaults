// Package config loads the server configuration from a JSON file, then
// applies OPENVAULT_* environment variable overrides.
package config

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gokulraj0906/openvaults/internal/auth"
)

// TLS configures HTTPS and optional mutual TLS.
type TLS struct {
	CertFile          string `json:"cert_file"`
	KeyFile           string `json:"key_file"`
	ClientCAFile      string `json:"client_ca_file"`
	RequireClientCert bool   `json:"require_client_cert"`
}

// Storage selects the backend.
type Storage struct {
	Type string `json:"type"` // "file" (default) or "memory"
	Path string `json:"path"`
}

// Audit configures audit sinks. At least one is strongly recommended.
type Audit struct {
	File              string `json:"file"`
	Stdout            bool   `json:"stdout"`
	WebhookURL        string `json:"webhook_url"`
	WebhookAuthHeader string `json:"webhook_auth_header"`
	CheckpointEvery   int    `json:"checkpoint_every"`
}

// RateLimit configures per-IP limits.
type RateLimit struct {
	PerSecond float64 `json:"per_second"`
	Burst     int     `json:"burst"`
}

// Config is the full server configuration.
type Config struct {
	ListenAddress          string    `json:"listen_address"`
	TLS                    TLS       `json:"tls"`
	TLSDisable             bool      `json:"tls_disable"`
	Storage                Storage   `json:"storage"`
	Audit                  Audit     `json:"audit"`
	UI                     *bool     `json:"ui"`
	LogLevel               string    `json:"log_level"`
	LogFormat              string    `json:"log_format"`
	DefaultTokenTTL        string    `json:"default_token_ttl"`
	MaxTokenTTL            string    `json:"max_token_ttl"`
	DisableMlock           bool      `json:"disable_mlock"`
	MaxRequestBytes        int64     `json:"max_request_bytes"`
	RateLimit              RateLimit `json:"rate_limit"`
	TrustedProxies         []string  `json:"trusted_proxies"`
	UnauthenticatedMetrics bool      `json:"unauthenticated_metrics"`
	CORSAllowedOrigins     []string  `json:"cors_allowed_origins"`

	// Parsed values.
	DefaultTTL time.Duration `json:"-"`
	MaxTTL     time.Duration `json:"-"`
}

// Default returns a configuration with secure defaults.
func Default() *Config {
	t := true
	return &Config{
		ListenAddress:   "127.0.0.1:8200",
		Storage:         Storage{Type: "file", Path: filepath.Join("data", "openvault.db")},
		Audit:           Audit{File: filepath.Join("data", "audit.log"), CheckpointEvery: 100},
		UI:              &t,
		LogLevel:        "info",
		LogFormat:       "text",
		DefaultTokenTTL: "1h",
		MaxTokenTTL:     "768h",
		MaxRequestBytes: 1 << 20,
		RateLimit:       RateLimit{PerSecond: 50, Burst: 100},
	}
}

// Load reads path (if non-empty), applies env overrides and validates.
func Load(path string) (*Config, error) {
	c := Default()
	if path != "" {
		raw, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			return nil, fmt.Errorf("reading config: %w", err)
		}
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(c); err != nil {
			return nil, fmt.Errorf("parsing config %s: %w", path, err)
		}
		// Relative paths in the config file are relative to the file itself.
		base := filepath.Dir(path)
		for _, p := range []*string{&c.Storage.Path, &c.Audit.File, &c.TLS.CertFile, &c.TLS.KeyFile, &c.TLS.ClientCAFile} {
			if *p != "" && !filepath.IsAbs(*p) {
				*p = filepath.Join(base, *p)
			}
		}
	}
	c.applyEnv()
	return c, c.Validate()
}

func (c *Config) applyEnv() {
	str := func(name string, dst *string) {
		if v, ok := os.LookupEnv(name); ok {
			*dst = v
		}
	}
	boolean := func(name string, dst *bool) {
		if v, ok := os.LookupEnv(name); ok {
			b, err := strconv.ParseBool(v)
			if err == nil {
				*dst = b
			}
		}
	}
	str("OPENVAULT_LISTEN_ADDRESS", &c.ListenAddress)
	str("OPENVAULT_TLS_CERT_FILE", &c.TLS.CertFile)
	str("OPENVAULT_TLS_KEY_FILE", &c.TLS.KeyFile)
	str("OPENVAULT_TLS_CLIENT_CA_FILE", &c.TLS.ClientCAFile)
	boolean("OPENVAULT_TLS_DISABLE", &c.TLSDisable)
	str("OPENVAULT_STORAGE_TYPE", &c.Storage.Type)
	str("OPENVAULT_STORAGE_PATH", &c.Storage.Path)
	str("OPENVAULT_AUDIT_FILE", &c.Audit.File)
	boolean("OPENVAULT_AUDIT_STDOUT", &c.Audit.Stdout)
	str("OPENVAULT_AUDIT_WEBHOOK_URL", &c.Audit.WebhookURL)
	str("OPENVAULT_AUDIT_WEBHOOK_AUTH_HEADER", &c.Audit.WebhookAuthHeader)
	str("OPENVAULT_LOG_LEVEL", &c.LogLevel)
	str("OPENVAULT_LOG_FORMAT", &c.LogFormat)
	str("OPENVAULT_DEFAULT_TOKEN_TTL", &c.DefaultTokenTTL)
	str("OPENVAULT_MAX_TOKEN_TTL", &c.MaxTokenTTL)
	boolean("OPENVAULT_DISABLE_MLOCK", &c.DisableMlock)
	boolean("OPENVAULT_UNAUTHENTICATED_METRICS", &c.UnauthenticatedMetrics)
	if v, ok := os.LookupEnv("OPENVAULT_UI"); ok {
		if b, err := strconv.ParseBool(v); err == nil {
			c.UI = &b
		}
	}
	if v, ok := os.LookupEnv("OPENVAULT_TRUSTED_PROXIES"); ok && v != "" {
		c.TrustedProxies = strings.Split(v, ",")
	}
	if v, ok := os.LookupEnv("OPENVAULT_CORS_ALLOWED_ORIGINS"); ok && v != "" {
		c.CORSAllowedOrigins = strings.Split(v, ",")
	}
}

// UIEnabled reports whether the web UI is served.
func (c *Config) UIEnabled() bool { return c.UI == nil || *c.UI }

// IsLoopback reports whether the listener only accepts local connections.
func (c *Config) IsLoopback() bool {
	host, _, err := net.SplitHostPort(c.ListenAddress)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// TLSEnabled reports whether HTTPS is configured.
func (c *Config) TLSEnabled() bool { return c.TLS.CertFile != "" && c.TLS.KeyFile != "" }

// Validate checks the configuration and fills parsed fields.
func (c *Config) Validate() error {
	var err error
	if c.DefaultTTL, err = auth.ParseTTL(c.DefaultTokenTTL); err != nil {
		return fmt.Errorf("default_token_ttl: %w", err)
	}
	if c.MaxTTL, err = auth.ParseTTL(c.MaxTokenTTL); err != nil {
		return fmt.Errorf("max_token_ttl: %w", err)
	}
	if c.DefaultTTL <= 0 || c.MaxTTL <= 0 || c.DefaultTTL > c.MaxTTL {
		return fmt.Errorf("need 0 < default_token_ttl <= max_token_ttl")
	}
	if _, _, err := net.SplitHostPort(c.ListenAddress); err != nil {
		return fmt.Errorf("listen_address %q: %w", c.ListenAddress, err)
	}
	switch c.Storage.Type {
	case "file", "":
		c.Storage.Type = "file"
		if c.Storage.Path == "" {
			return fmt.Errorf("storage.path is required for file storage")
		}
	case "memory":
	default:
		return fmt.Errorf("storage.type must be \"file\" or \"memory\"")
	}
	if (c.TLS.CertFile == "") != (c.TLS.KeyFile == "") {
		return fmt.Errorf("tls.cert_file and tls.key_file must be set together")
	}
	if c.TLS.RequireClientCert && c.TLS.ClientCAFile == "" {
		return fmt.Errorf("tls.require_client_cert needs tls.client_ca_file")
	}
	if !c.TLSEnabled() && !c.IsLoopback() && !c.TLSDisable {
		return fmt.Errorf("refusing to serve plaintext HTTP on non-loopback address %s: configure tls.cert_file/tls.key_file, "+
			"or set \"tls_disable\": true if TLS is terminated by a proxy in front of OpenVault", c.ListenAddress)
	}
	for _, p := range c.TrustedProxies {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(p)); err != nil {
			return fmt.Errorf("trusted_proxies: %q is not a CIDR", p)
		}
	}
	switch c.LogFormat {
	case "", "text", "json":
	default:
		return fmt.Errorf("log_format must be text or json")
	}
	return nil
}

// Example returns a commented example configuration file.
func Example() string {
	return `{
  "listen_address": "0.0.0.0:8200",
  "tls": {
    "cert_file": "tls/server.crt",
    "key_file": "tls/server.key",
    "client_ca_file": "",
    "require_client_cert": false
  },
  "storage": { "type": "file", "path": "data/openvault.db" },
  "audit": {
    "file": "data/audit.log",
    "stdout": false,
    "webhook_url": "",
    "webhook_auth_header": "",
    "checkpoint_every": 100
  },
  "ui": true,
  "log_level": "info",
  "log_format": "text",
  "default_token_ttl": "1h",
  "max_token_ttl": "768h",
  "disable_mlock": false,
  "max_request_bytes": 1048576,
  "rate_limit": { "per_second": 50, "burst": 100 },
  "trusted_proxies": [],
  "unauthenticated_metrics": false,
  "cors_allowed_origins": []
}
`
}
