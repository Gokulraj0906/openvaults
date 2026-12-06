package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gokulraj0906/openvaults/internal/api"
	"github.com/gokulraj0906/openvaults/internal/audit"
	"github.com/gokulraj0906/openvaults/internal/config"
	"github.com/gokulraj0906/openvaults/internal/core"
	"github.com/gokulraj0906/openvaults/internal/memlock"
	"github.com/gokulraj0906/openvaults/internal/storage"
)

// serviceStop lets a platform service manager (the Windows SCM) ask the
// server to shut down gracefully, like SIGTERM does elsewhere.
var serviceStop = make(chan os.Signal, 1)

func cmdServer(args []string) error {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	cfgPath := fs.String("config", os.Getenv("OPENVAULT_CONFIG"), "path to JSON config file (OPENVAULT_CONFIG)")
	dev := fs.Bool("dev", false, "development mode: in-memory storage, auto-initialised and unsealed. NEVER use in production")
	devListen := fs.String("dev-listen-address", "127.0.0.1:8200", "listen address in -dev mode")
	example := fs.Bool("example-config", false, "print an example configuration file and exit")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "Usage: openvault server [-config FILE] [-dev]\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *example {
		fmt.Print(config.Example())
		return nil
	}

	var cfg *config.Config
	var err error
	if *dev {
		cfg = config.Default()
		cfg.ListenAddress = *devListen
		cfg.Storage = config.Storage{Type: "memory"}
		cfg.Audit = config.Audit{}
		cfg.DisableMlock = true
		cfg.TLSDisable = true
		if err := cfg.Validate(); err != nil {
			return err
		}
	} else if cfg, err = config.Load(*cfgPath); err != nil {
		return err
	}

	log := newLogger(cfg)
	slog.SetDefault(log)

	if !cfg.DisableMlock {
		if !memlock.Supported {
			log.Warn("memory locking is not available on " + runtime.GOOS + "; protect the host with full-disk encryption and disable crash dumps")
		} else if err := memlock.Harden(); err != nil {
			log.Warn("could not lock memory; keys could be swapped to disk. Grant CAP_IPC_LOCK / LimitMEMLOCK=infinity, or set disable_mlock if swap is encrypted or off", "err", err)
		}
	}

	// Storage
	var be storage.Backend
	var backup func(io.Writer) error
	switch cfg.Storage.Type {
	case "memory":
		be = storage.NewMemory()
	default:
		b, err := storage.OpenBolt(cfg.Storage.Path)
		if err != nil {
			return err
		}
		be = b
		backup = b.Snapshot
	}
	defer be.Close()

	// Audit
	var sinks []audit.Sink
	var resume *audit.Line
	if cfg.Audit.File != "" {
		fsink, last, err := audit.OpenFileSink(cfg.Audit.File)
		if err != nil {
			return fmt.Errorf("opening audit file: %w", err)
		}
		sinks, resume = append(sinks, fsink), last
	}
	if cfg.Audit.Stdout {
		sinks = append(sinks, audit.NewWriterSink("stdout", os.Stdout))
	}
	if cfg.Audit.WebhookURL != "" {
		sinks = append(sinks, audit.NewWebhookSink(cfg.Audit.WebhookURL, cfg.Audit.WebhookAuthHeader))
	}
	broker, err := audit.NewBroker(sinks, resume)
	if err != nil {
		return err
	}
	if cfg.Audit.CheckpointEvery > 0 {
		broker.CheckpointEvery = cfg.Audit.CheckpointEvery
	}
	defer broker.Close()
	if !broker.Enabled() && !*dev {
		log.Warn("no audit sink configured: requests are NOT being audited. Set audit.file and/or audit.webhook_url")
	}

	c := core.New(be, broker, core.Options{
		DefaultTokenTTL: cfg.DefaultTTL, MaxTokenTTL: cfg.MaxTTL, StorageType: cfg.Storage.Type, Logger: log,
	})

	handler := api.New(c, api.Config{
		MaxRequestBytes: cfg.MaxRequestBytes, RateLimitPerSecond: cfg.RateLimit.PerSecond, RateLimitBurst: cfg.RateLimit.Burst,
		TrustedProxies: cfg.TrustedProxies, UnauthenticatedMetrics: cfg.UnauthenticatedMetrics,
		EnableUI: cfg.UIEnabled(), CORSAllowedOrigins: cfg.CORSAllowedOrigins, Backup: backup,
	}, log)

	srv := &http.Server{
		Addr:              cfg.ListenAddress,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      10 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	var certs *certReloader
	if cfg.TLSEnabled() {
		tc, err := tlsConfig(cfg)
		if err != nil {
			return err
		}
		if certs, err = newCertReloader(cfg.TLS.CertFile, cfg.TLS.KeyFile); err != nil {
			return err
		}
		tc.GetCertificate = certs.get
		srv.TLSConfig = tc
	}

	ln, err := net.Listen("tcp", cfg.ListenAddress)
	if err != nil {
		return fmt.Errorf("listening on %s: %w", cfg.ListenAddress, err)
	}
	errCh := make(chan error, 1)
	go func() {
		if cfg.TLSEnabled() {
			errCh <- srv.ServeTLS(ln, "", "") // certificate comes from certs.get
		} else {
			errCh <- srv.Serve(ln)
		}
	}()
	scheme := "http"
	if cfg.TLSEnabled() {
		scheme = "https"
	}
	log.Info("OpenVault server started", "version", core.Version, "address", scheme+"://"+ln.Addr().String(),
		"storage", cfg.Storage.Type, "tls", cfg.TLSEnabled(), "audit_sinks", len(sinks), "ui", cfg.UIEnabled(), "os", runtime.GOOS+"/"+runtime.GOARCH)

	if *dev {
		if err := devBootstrap(c, scheme+"://"+ln.Addr().String()); err != nil {
			return err
		}
	} else if st, err := c.Status(context.Background()); err == nil {
		switch {
		case !st.Initialized:
			log.Info("vault is not initialised: run 'openvault operator init'")
		case st.Sealed:
			log.Info("vault is sealed: run 'openvault operator unseal' with key shares")
		}
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	// SIGHUP reloads the TLS certificate (e.g. after renewal) without
	// restarting, so the vault stays unsealed. 'systemctl reload' sends it.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
wait:
	for {
		select {
		case err := <-errCh:
			if !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			break wait
		case <-hup:
			if certs == nil {
				log.Info("SIGHUP received; TLS is disabled, nothing to reload")
			} else if err := certs.reload(); err != nil {
				log.Error("TLS certificate reload failed; keeping the previous certificate", "err", err)
			} else {
				log.Info("TLS certificate reloaded", "cert_file", cfg.TLS.CertFile)
			}
		case sig := <-stop:
			log.Info("shutting down", "signal", sig.String())
			break wait
		case <-serviceStop:
			log.Info("shutting down", "signal", "service stop")
			break wait
		}
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
	c.Seal()
	return nil
}

func newLogger(cfg *config.Config) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(cfg.LogLevel) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: lvl}
	if cfg.LogFormat == "json" {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts))
}

// certReloader serves the current certificate and swaps it atomically on reload.
type certReloader struct {
	certFile, keyFile string
	cur               atomic.Pointer[tls.Certificate]
}

func newCertReloader(certFile, keyFile string) (*certReloader, error) {
	r := &certReloader{certFile: certFile, keyFile: keyFile}
	if err := r.reload(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *certReloader) reload() error {
	c, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return fmt.Errorf("loading TLS certificate: %w", err)
	}
	r.cur.Store(&c)
	return nil
}

func (r *certReloader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) { return r.cur.Load(), nil }

func tlsConfig(cfg *config.Config) (*tls.Config, error) {
	tc := &tls.Config{
		// TLS 1.3 only. Go negotiates the hybrid post-quantum key exchange
		// X25519MLKEM768 by default with clients that support it.
		MinVersion: tls.VersionTLS13,
	}
	if cfg.TLS.ClientCAFile != "" {
		pem, err := os.ReadFile(filepath.Clean(cfg.TLS.ClientCAFile)) // #nosec G703 -- path from the operator's config file
		if err != nil {
			return nil, fmt.Errorf("reading tls.client_ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates in %s", cfg.TLS.ClientCAFile)
		}
		tc.ClientCAs = pool
		tc.ClientAuth = tls.VerifyClientCertIfGiven
		if cfg.TLS.RequireClientCert {
			tc.ClientAuth = tls.RequireAndVerifyClientCert
		}
	}
	return tc, nil
}

func devBootstrap(c *core.Core, addr string) error {
	ctx := context.Background()
	res, err := c.Init(ctx, 1, 1)
	if err != nil {
		return err
	}
	if _, err := c.Unseal(ctx, res.Keys[0], false); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, `
==> OpenVault is running in DEVELOPMENT mode. Data is in memory and is lost on exit.
    Never use dev mode in production.

    Address:     %[1]s
    Web UI:      %[1]s/ui/
    Unseal key:  %[2]s
    Root token:  %[3]s

    Use it from a shell:
      bash/zsh:    export OPENVAULT_ADDR='%[1]s' OPENVAULT_TOKEN='%[3]s'
      PowerShell:  $env:OPENVAULT_ADDR='%[1]s'; $env:OPENVAULT_TOKEN='%[3]s'
      cmd.exe:     set OPENVAULT_ADDR=%[1]s& set OPENVAULT_TOKEN=%[3]s

`, addr, res.Keys[0], res.RootToken)
	return nil
}
