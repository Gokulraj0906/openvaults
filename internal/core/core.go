// Package core ties the barrier, seal, auth, policies, engines and audit
// together and owns the vault's lifecycle (init, unseal, seal, rekey,
// generate-root, rotation).
package core

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/gokulraj0906/openvaults/internal/audit"
	"github.com/gokulraj0906/openvaults/internal/auth"
	"github.com/gokulraj0906/openvaults/internal/barrier"
	"github.com/gokulraj0906/openvaults/internal/engines/kv"
	"github.com/gokulraj0906/openvaults/internal/engines/transit"
	"github.com/gokulraj0906/openvaults/internal/policy"
	"github.com/gokulraj0906/openvaults/internal/storage"
	"github.com/gokulraj0906/openvaults/internal/vcrypto"
)

// Version is set at build time with -ldflags "-X .../core.Version=x.y.z".
var Version = "0.1.0-dev"

const (
	keySealConfig = "core/seal-config"
	sysNS         = "sys"
)

var (
	ErrBadShare        = errors.New("invalid unseal share")
	ErrNoOperation     = errors.New("no operation in progress")
	ErrOperationActive = errors.New("an operation is already in progress; cancel it first")
)

// Options configures a Core.
type Options struct {
	DefaultTokenTTL time.Duration
	MaxTokenTTL     time.Duration
	ProgressTimeout time.Duration
	StorageType     string
	Logger          *slog.Logger
}

// SealConfig is stored in clear (it contains no secrets).
type SealConfig struct {
	Shares    int   `json:"shares"`
	Threshold int   `json:"threshold"`
	CreatedAt int64 `json:"created_at"`
}

// Core is the vault.
type Core struct {
	opts     Options
	be       storage.Backend
	Barrier  *barrier.Barrier
	Tokens   *auth.TokenStore
	AppRole  *auth.AppRoleStore
	KV       *kv.Engine
	Transit  *transit.Engine
	Audit    *audit.Broker
	Policies *PolicyStore
	Log      *slog.Logger

	mu       sync.Mutex
	unseal   *shareCollector
	genRoot  *shareCollector
	rekey    *rekeyOp
	stopBg   context.CancelFunc
	bgDone   chan struct{}
	unsealAt time.Time
}

// shareCollector gathers Shamir shares in memory only.
type shareCollector struct {
	nonce   string
	shares  [][]byte
	started time.Time
}

type rekeyOp struct {
	shareCollector
	newShares    int
	newThreshold int
}

func (s *shareCollector) wipe() {
	if s == nil {
		return
	}
	for _, sh := range s.shares {
		vcrypto.Zero(sh)
	}
	s.shares = nil
}

// New creates a sealed core.
func New(be storage.Backend, ab *audit.Broker, opts Options) *Core {
	if opts.DefaultTokenTTL == 0 {
		opts.DefaultTokenTTL = time.Hour
	}
	if opts.MaxTokenTTL == 0 {
		opts.MaxTokenTTL = 768 * time.Hour
	}
	if opts.ProgressTimeout == 0 {
		opts.ProgressTimeout = 10 * time.Minute
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	b := barrier.New(be)
	tokens := auth.NewTokenStore(b, opts.DefaultTokenTTL, opts.MaxTokenTTL)
	return &Core{
		opts:     opts,
		be:       be,
		Barrier:  b,
		Tokens:   tokens,
		AppRole:  auth.NewAppRoleStore(b, tokens),
		KV:       kv.New(b),
		Transit:  transit.New(b),
		Audit:    ab,
		Policies: &PolicyStore{b: b},
		Log:      opts.Logger,
	}
}

// --- status ----------------------------------------------------------------

// SealStatus is returned by status, unseal and health endpoints.
type SealStatus struct {
	Initialized bool   `json:"initialized"`
	Sealed      bool   `json:"sealed"`
	Threshold   int    `json:"threshold"`
	Shares      int    `json:"shares"`
	Progress    int    `json:"progress"`
	Nonce       string `json:"nonce,omitempty"`
	Version     string `json:"version"`
	StorageType string `json:"storage_type"`
}

func (c *Core) sealConfig(ctx context.Context) (*SealConfig, error) {
	e, err := c.be.Get(ctx, keySealConfig)
	if err != nil || e == nil {
		return nil, err
	}
	var sc SealConfig
	return &sc, json.Unmarshal(e.Value, &sc)
}

// Status returns the seal status.
func (c *Core) Status(ctx context.Context) (*SealStatus, error) {
	sc, err := c.sealConfig(ctx)
	if err != nil {
		return nil, err
	}
	st := &SealStatus{Sealed: c.Barrier.Sealed(), Version: Version, StorageType: c.opts.StorageType}
	if sc == nil {
		return st, nil
	}
	st.Initialized, st.Threshold, st.Shares = true, sc.Threshold, sc.Shares
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.unseal != nil && time.Since(c.unseal.started) > c.opts.ProgressTimeout {
		c.unseal.wipe()
		c.unseal = nil
	}
	if c.unseal != nil {
		st.Progress, st.Nonce = len(c.unseal.shares), c.unseal.nonce
	}
	return st, nil
}

// Sealed reports whether the vault is sealed.
func (c *Core) Sealed() bool { return c.Barrier.Sealed() }

// --- init -------------------------------------------------------------------

// InitResult holds the one-time secrets produced by Init.
type InitResult struct {
	Keys      []string `json:"keys_base64"`
	RootToken string   `json:"root_token"`
	Shares    int      `json:"shares"`
	Threshold int      `json:"threshold"`
}

// Init creates the key hierarchy, splits the unseal key, creates a root
// token and leaves the vault sealed. The shares are returned exactly once.
func (c *Core) Init(ctx context.Context, shares, threshold int) (*InitResult, error) {
	if shares < 1 || shares > 255 || threshold < 1 || threshold > shares || (threshold == 1 && shares != 1) {
		return nil, fmt.Errorf("invalid shares/threshold: need 1 <= threshold <= shares <= 255 (threshold 1 only with 1 share)")
	}
	if ok, err := c.Barrier.Initialized(ctx); err != nil {
		return nil, err
	} else if ok {
		return nil, barrier.ErrAlreadyInit
	}
	key, err := vcrypto.NewKey()
	if err != nil {
		return nil, err
	}
	defer vcrypto.Zero(key)
	var parts [][]byte
	if shares == 1 {
		parts = [][]byte{append([]byte(nil), key...)}
	} else if parts, err = vcrypto.Split(key, shares, threshold); err != nil {
		return nil, err
	}
	if err := c.Barrier.Initialize(ctx, key); err != nil {
		return nil, err
	}
	scRaw, _ := json.Marshal(SealConfig{Shares: shares, Threshold: threshold, CreatedAt: time.Now().Unix()})
	if err := c.be.Put(ctx, &storage.Entry{Key: keySealConfig, Value: scRaw}); err != nil {
		return nil, err
	}
	if err := c.Barrier.Unseal(ctx, key); err != nil {
		return nil, err
	}
	root, _, err := c.Tokens.Create(ctx, auth.CreateRequest{
		Policies: []string{policy.RootName}, NoExpiry: true, DisplayName: "root", Path: "sys/init",
	})
	if err != nil {
		c.Barrier.Seal()
		return nil, err
	}
	// Create audit keys now so the first unseal is fast.
	if _, err := c.auditKeys(ctx); err != nil {
		c.Barrier.Seal()
		return nil, err
	}
	c.Barrier.Seal()
	res := &InitResult{RootToken: root, Shares: shares, Threshold: threshold}
	for _, p := range parts {
		res.Keys = append(res.Keys, base64.StdEncoding.EncodeToString(p))
		vcrypto.Zero(p)
	}
	c.Log.Info("vault initialized", "shares", shares, "threshold", threshold)
	return res, nil
}

// --- unseal / seal -------------------------------------------------------------

func decodeShare(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		if b2, err2 := base64.RawURLEncoding.DecodeString(s); err2 == nil {
			return b2, nil
		}
		return nil, ErrBadShare
	}
	return b, nil
}

// collect adds a share to a collector and, once the threshold is reached,
// returns the reconstructed key (caller must zero it).
func collect(col *shareCollector, share []byte, sc *SealConfig) ([]byte, error) {
	want := vcrypto.KeySize
	if sc.Shares > 1 {
		want++
	}
	if len(share) != want {
		return nil, ErrBadShare
	}
	for _, s := range col.shares {
		if string(s) == string(share) {
			return nil, nil // duplicate: ignore
		}
	}
	col.shares = append(col.shares, append([]byte(nil), share...))
	if len(col.shares) < sc.Threshold {
		return nil, nil
	}
	if sc.Shares == 1 {
		return append([]byte(nil), col.shares[0]...), nil
	}
	return vcrypto.Combine(col.shares)
}

func newCollector() (*shareCollector, error) {
	n, err := vcrypto.RandomBytes(16)
	if err != nil {
		return nil, err
	}
	return &shareCollector{nonce: fmt.Sprintf("%x", n), started: time.Now()}, nil
}

// Unseal submits one share. When enough shares have been submitted the
// vault unseals.
func (c *Core) Unseal(ctx context.Context, shareB64 string, reset bool) (*SealStatus, error) {
	sc, err := c.sealConfig(ctx)
	if err != nil {
		return nil, err
	}
	if sc == nil {
		return nil, barrier.ErrNotInitialized
	}
	c.mu.Lock()
	if reset {
		c.unseal.wipe()
		c.unseal = nil
		c.mu.Unlock()
		return c.Status(ctx)
	}
	if !c.Barrier.Sealed() {
		c.mu.Unlock()
		return c.Status(ctx)
	}
	share, err := decodeShare(shareB64)
	if err != nil {
		c.mu.Unlock()
		return nil, err
	}
	defer vcrypto.Zero(share)
	if c.unseal != nil && time.Since(c.unseal.started) > c.opts.ProgressTimeout {
		c.unseal.wipe()
		c.unseal = nil
	}
	if c.unseal == nil {
		if c.unseal, err = newCollector(); err != nil {
			c.mu.Unlock()
			return nil, err
		}
	}
	key, err := collect(c.unseal, share, sc)
	if err != nil {
		c.mu.Unlock()
		return nil, err
	}
	if key == nil {
		c.mu.Unlock()
		return c.Status(ctx)
	}
	c.unseal.wipe()
	c.unseal = nil
	err = c.Barrier.Unseal(ctx, key)
	vcrypto.Zero(key)
	c.mu.Unlock()
	if err != nil {
		c.Log.Warn("unseal attempt failed: shares did not reconstruct a valid key")
		return nil, err
	}
	if err := c.postUnseal(ctx); err != nil {
		c.Seal()
		return nil, err
	}
	c.Log.Info("vault unsealed")
	return c.Status(ctx)
}

type auditKeys struct {
	HMAC     []byte `json:"hmac"`
	SignSeed []byte `json:"sign_seed"`
}

func (c *Core) auditKeys(ctx context.Context) (*auditKeys, error) {
	raw, err := c.Barrier.Get(ctx, sysNS, "audit/keys")
	if err != nil {
		return nil, err
	}
	var k auditKeys
	if raw != nil {
		defer vcrypto.Zero(raw)
		return &k, json.Unmarshal(raw, &k)
	}
	if k.HMAC, err = vcrypto.NewKey(); err != nil {
		return nil, err
	}
	if k.SignSeed, err = vcrypto.NewHybridSeed(); err != nil {
		return nil, err
	}
	raw, _ = json.Marshal(k)
	defer vcrypto.Zero(raw)
	return &k, c.Barrier.Put(ctx, sysNS, "audit/keys", raw)
}

func (c *Core) postUnseal(ctx context.Context) error {
	k, err := c.auditKeys(ctx)
	if err != nil {
		return err
	}
	if err := c.Audit.SetKeys(k.HMAC, k.SignSeed); err != nil {
		return err
	}
	vcrypto.Zero(k.HMAC)
	vcrypto.Zero(k.SignSeed)
	bgCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	c.mu.Lock()
	c.stopBg, c.bgDone, c.unsealAt = cancel, done, time.Now()
	c.mu.Unlock()
	go c.background(bgCtx, done)
	return nil
}

func (c *Core) background(ctx context.Context, done chan struct{}) {
	defer close(done)
	cp := time.NewTicker(time.Minute)
	tidy := time.NewTicker(10 * time.Minute)
	defer cp.Stop()
	defer tidy.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-cp.C:
			if err := c.Audit.Checkpoint(); err != nil {
				c.Log.Error("audit checkpoint failed", "err", err)
			}
		case <-tidy.C:
			if n, err := c.Tokens.Tidy(ctx); err == nil && n > 0 {
				c.Log.Info("tidied expired tokens", "count", n)
			}
			if n, err := c.AppRole.Tidy(ctx); err == nil && n > 0 {
				c.Log.Info("tidied expired approle secret ids", "count", n)
			}
		}
	}
}

// Seal zeroes all key material. Reads and writes fail until unsealed again.
func (c *Core) Seal() {
	c.mu.Lock()
	stop, done := c.stopBg, c.bgDone
	c.stopBg, c.bgDone = nil, nil
	c.genRoot.wipe()
	c.genRoot = nil
	if c.rekey != nil {
		c.rekey.wipe()
		c.rekey = nil
	}
	c.mu.Unlock()
	if stop != nil {
		stop()
		<-done
	}
	c.Audit.ClearKeys()
	c.Transit.Reset()
	c.Barrier.Seal()
	c.Log.Warn("vault sealed")
}

// --- generate root (break-glass) ------------------------------------------------

// OpStatus reports a share-collecting operation.
type OpStatus struct {
	Started   bool   `json:"started"`
	Nonce     string `json:"nonce,omitempty"`
	Progress  int    `json:"progress"`
	Required  int    `json:"required"`
	Complete  bool   `json:"complete"`
	RootToken string `json:"root_token,omitempty"`
	// Rekey results
	Keys         []string `json:"keys_base64,omitempty"`
	NewShares    int      `json:"new_shares,omitempty"`
	NewThreshold int      `json:"new_threshold,omitempty"`
}

// GenerateRootStatus returns the progress of a generate-root operation.
func (c *Core) GenerateRootStatus(ctx context.Context) (*OpStatus, error) {
	sc, err := c.sealConfig(ctx)
	if err != nil || sc == nil {
		return nil, barrier.ErrNotInitialized
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st := &OpStatus{Required: sc.Threshold}
	if g := c.genRoot; g != nil {
		st.Started, st.Nonce, st.Progress = true, g.nonce, len(g.shares)
	}
	return st, nil
}

// GenerateRootCancel aborts a generate-root operation.
func (c *Core) GenerateRootCancel() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.genRoot.wipe()
	c.genRoot = nil
}

// GenerateRootUpdate submits an unseal share towards a new root token.
// It requires the vault to be unsealed and a quorum of key holders.
func (c *Core) GenerateRootUpdate(ctx context.Context, shareB64, nonce string) (*OpStatus, error) {
	if c.Sealed() {
		return nil, barrier.ErrSealed
	}
	sc, err := c.sealConfig(ctx)
	if err != nil || sc == nil {
		return nil, barrier.ErrNotInitialized
	}
	share, err := decodeShare(shareB64)
	if err != nil {
		return nil, err
	}
	defer vcrypto.Zero(share)
	c.mu.Lock()
	if c.genRoot != nil && time.Since(c.genRoot.started) > c.opts.ProgressTimeout {
		c.genRoot.wipe()
		c.genRoot = nil
	}
	if c.genRoot == nil {
		if c.genRoot, err = newCollector(); err != nil {
			c.mu.Unlock()
			return nil, err
		}
	} else if nonce != c.genRoot.nonce {
		c.mu.Unlock()
		return nil, fmt.Errorf("nonce does not match the operation in progress")
	}
	key, err := collect(c.genRoot, share, sc)
	if err != nil {
		c.mu.Unlock()
		return nil, err
	}
	st := &OpStatus{Started: true, Nonce: c.genRoot.nonce, Progress: len(c.genRoot.shares), Required: sc.Threshold}
	if key == nil {
		c.mu.Unlock()
		return st, nil
	}
	c.genRoot.wipe()
	c.genRoot = nil
	c.mu.Unlock()
	defer vcrypto.Zero(key)
	if err := c.Barrier.VerifyUnsealKey(ctx, key); err != nil {
		return nil, err
	}
	root, _, err := c.Tokens.Create(ctx, auth.CreateRequest{
		Policies: []string{policy.RootName}, NoExpiry: true, DisplayName: "root-generated", Path: "sys/generate-root",
	})
	if err != nil {
		return nil, err
	}
	c.Log.Warn("new root token generated by key-holder quorum")
	st.Complete, st.RootToken = true, root
	return st, nil
}

// --- rekey (change unseal shares) ----------------------------------------------------

// RekeyInit starts a rekey that will produce newShares/newThreshold.
func (c *Core) RekeyInit(ctx context.Context, newShares, newThreshold int) (*OpStatus, error) {
	if c.Sealed() {
		return nil, barrier.ErrSealed
	}
	if newShares < 1 || newShares > 255 || newThreshold < 1 || newThreshold > newShares || (newThreshold == 1 && newShares != 1) {
		return nil, fmt.Errorf("invalid shares/threshold")
	}
	sc, err := c.sealConfig(ctx)
	if err != nil || sc == nil {
		return nil, barrier.ErrNotInitialized
	}
	col, err := newCollector()
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rekey != nil && time.Since(c.rekey.started) < c.opts.ProgressTimeout {
		return nil, ErrOperationActive
	}
	c.rekey = &rekeyOp{shareCollector: *col, newShares: newShares, newThreshold: newThreshold}
	return &OpStatus{Started: true, Nonce: col.nonce, Required: sc.Threshold, NewShares: newShares, NewThreshold: newThreshold}, nil
}

// RekeyCancel aborts a rekey.
func (c *Core) RekeyCancel() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rekey != nil {
		c.rekey.wipe()
		c.rekey = nil
	}
}

// RekeyStatus returns the rekey progress.
func (c *Core) RekeyStatus(ctx context.Context) (*OpStatus, error) {
	sc, err := c.sealConfig(ctx)
	if err != nil || sc == nil {
		return nil, barrier.ErrNotInitialized
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st := &OpStatus{Required: sc.Threshold}
	if r := c.rekey; r != nil {
		st.Started, st.Nonce, st.Progress, st.NewShares, st.NewThreshold = true, r.nonce, len(r.shares), r.newShares, r.newThreshold
	}
	return st, nil
}

// RekeyUpdate submits an existing share. When the quorum is reached, a new
// unseal key is generated, the keyring is re-encrypted, and the new shares
// are returned once. Old shares stop working.
func (c *Core) RekeyUpdate(ctx context.Context, shareB64, nonce string) (*OpStatus, error) {
	if c.Sealed() {
		return nil, barrier.ErrSealed
	}
	sc, err := c.sealConfig(ctx)
	if err != nil || sc == nil {
		return nil, barrier.ErrNotInitialized
	}
	share, err := decodeShare(shareB64)
	if err != nil {
		return nil, err
	}
	defer vcrypto.Zero(share)
	c.mu.Lock()
	r := c.rekey
	if r == nil {
		c.mu.Unlock()
		return nil, ErrNoOperation
	}
	if nonce != r.nonce {
		c.mu.Unlock()
		return nil, fmt.Errorf("nonce does not match the rekey in progress")
	}
	key, err := collect(&r.shareCollector, share, sc)
	if err != nil {
		c.mu.Unlock()
		return nil, err
	}
	st := &OpStatus{Started: true, Nonce: r.nonce, Progress: len(r.shares), Required: sc.Threshold, NewShares: r.newShares, NewThreshold: r.newThreshold}
	if key == nil {
		c.mu.Unlock()
		return st, nil
	}
	r.wipe()
	c.rekey = nil
	c.mu.Unlock()
	defer vcrypto.Zero(key)
	if err := c.Barrier.VerifyUnsealKey(ctx, key); err != nil {
		return nil, err
	}
	newKey, err := vcrypto.NewKey()
	if err != nil {
		return nil, err
	}
	defer vcrypto.Zero(newKey)
	var parts [][]byte
	if r.newShares == 1 {
		parts = [][]byte{append([]byte(nil), newKey...)}
	} else if parts, err = vcrypto.Split(newKey, r.newShares, r.newThreshold); err != nil {
		return nil, err
	}
	if err := c.Barrier.Rekey(ctx, newKey); err != nil {
		return nil, err
	}
	scRaw, _ := json.Marshal(SealConfig{Shares: r.newShares, Threshold: r.newThreshold, CreatedAt: time.Now().Unix()})
	if err := c.be.Put(ctx, &storage.Entry{Key: keySealConfig, Value: scRaw}); err != nil {
		return nil, err
	}
	for _, p := range parts {
		st.Keys = append(st.Keys, base64.StdEncoding.EncodeToString(p))
		vcrypto.Zero(p)
	}
	st.Complete = true
	c.Log.Warn("unseal key rotated (rekey); old shares no longer work", "shares", r.newShares, "threshold", r.newThreshold)
	return st, nil
}

// --- rotation -------------------------------------------------------------------

// RotateKEK rotates the key-encryption key.
func (c *Core) RotateKEK(ctx context.Context) (uint32, error) { return c.Barrier.RotateKEK(ctx) }

// RotateNamespace rotates a namespace key and re-wraps existing entries in
// the background.
func (c *Core) RotateNamespace(ctx context.Context, ns string) (uint32, error) {
	v, err := c.Barrier.RotateNamespace(ctx, ns)
	if err != nil {
		return 0, err
	}
	// The rewrap must outlive the request that started it, so drop the
	// request's cancellation but keep its values.
	bg := context.WithoutCancel(ctx)
	go func() {
		n, err := c.Barrier.Rewrap(bg, ns)
		if err != nil {
			c.Log.Error("background rewrap failed", "namespace", ns, "err", err)
			return
		}
		c.Log.Info("background rewrap complete", "namespace", ns, "entries", n)
	}()
	return v, nil
}
