// Package audit writes a tamper-evident audit trail.
//
// Every record is one JSON line:
//
//	{"seq":N,"prev":"<hex>","hash":"<hex>","entry":{...}}
//
// hash = SHA-256("ovaudit1" || prev || seq(8 bytes BE) || entry bytes),
// so editing, removing or reordering any line breaks the chain. Every
// CheckpointEvery records (and on demand) a checkpoint entry is added that
// carries a hybrid Ed25519 + ML-DSA-65 signature over the chain head.
//
// Secret values are never logged; tokens are HMAC-SHA256'd with a key
// that lives inside the barrier.
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gokulraj0906/openvaults/internal/vcrypto"
)

const (
	hashDomain       = "ovaudit1"
	checkpointDomain = "ovaudit-checkpoint-v1"
	SignContext      = "openvault-audit-v1"
)

// Entry is the body of an audit record.
type Entry struct {
	Type       string      `json:"type"` // request | response | checkpoint | genesis
	Time       string      `json:"time"`
	RequestID  string      `json:"request_id,omitempty"`
	Auth       *Auth       `json:"auth,omitempty"`
	Request    *Request    `json:"request,omitempty"`
	Response   *Response   `json:"response,omitempty"`
	Checkpoint *Checkpoint `json:"checkpoint,omitempty"`
	Note       string      `json:"note,omitempty"`
}

// Auth describes the caller. The token is HMAC'd, never logged in clear.
type Auth struct {
	TokenHMAC   string   `json:"token_hmac,omitempty"`
	Accessor    string   `json:"accessor,omitempty"`
	DisplayName string   `json:"display_name,omitempty"`
	Policies    []string `json:"policies,omitempty"`
}

// Request describes the operation (never the body).
type Request struct {
	Method     string `json:"method"`
	Path       string `json:"path"`
	Operation  string `json:"operation,omitempty"`
	RemoteAddr string `json:"remote_addr"`
}

// Response describes the outcome.
type Response struct {
	Status int    `json:"status"`
	Error  string `json:"error,omitempty"`
}

// Checkpoint is a signed statement about the chain head.
type Checkpoint struct {
	UpToSeq   uint64 `json:"up_to_seq"`
	UpToHash  string `json:"up_to_hash"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

// Line is one serialised record.
type Line struct {
	Seq   uint64          `json:"seq"`
	Prev  string          `json:"prev"`
	Hash  string          `json:"hash"`
	Entry json.RawMessage `json:"entry"`
}

// Sink receives serialised lines.
type Sink interface {
	Name() string
	Write(line []byte) error
	Close() error
}

// ChainHash computes a record hash.
func ChainHash(prev []byte, seq uint64, entry []byte) []byte {
	h := sha256.New()
	h.Write([]byte(hashDomain))
	h.Write(prev)
	var s [8]byte
	binary.BigEndian.PutUint64(s[:], seq)
	h.Write(s[:])
	h.Write(entry)
	return h.Sum(nil)
}

// CheckpointMessage is what a checkpoint signs.
func CheckpointMessage(seq uint64, hash string) []byte {
	return []byte(fmt.Sprintf("%s\x00%d\x00%s", checkpointDomain, seq, hash))
}

// KeyID is a short fingerprint of a public key.
func KeyID(pub []byte) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:8])
}

// Broker fans records out to sinks and maintains the chain.
type Broker struct {
	mu              sync.Mutex
	sinks           []Sink
	seq             uint64
	prev            []byte
	hmacKey         []byte
	signer          *vcrypto.HybridKey
	pub             []byte
	sinceCheckpoint int
	CheckpointEvery int
	failures        uint64
}

// NewBroker creates a broker. If resume is non-nil, the chain continues
// from it (seq and hash of the last record written by a previous run).
func NewBroker(sinks []Sink, resume *Line) (*Broker, error) {
	b := &Broker{sinks: sinks, prev: make([]byte, 32), CheckpointEvery: 100}
	if resume != nil {
		p, err := hex.DecodeString(resume.Hash)
		if err != nil || len(p) != 32 {
			return nil, errors.New("audit: cannot resume chain: bad hash in last record")
		}
		b.prev, b.seq = p, resume.Seq
	}
	if len(sinks) > 0 {
		note := "audit chain started"
		if resume != nil {
			note = "audit chain resumed after restart"
		}
		if err := b.Log(&Entry{Type: "genesis", Note: note}); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// Enabled reports whether any sink is configured.
func (b *Broker) Enabled() bool { return len(b.sinks) > 0 }

// Failures returns the number of records no sink accepted.
func (b *Broker) Failures() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.failures
}

// SetKeys installs the HMAC and signing keys after unseal.
func (b *Broker) SetKeys(hmacKey, signSeed []byte) error {
	k, err := vcrypto.HybridFromSeed(signSeed, SignContext)
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.hmacKey = append([]byte(nil), hmacKey...)
	b.signer = k
	b.pub = k.PublicKey()
	return nil
}

// ClearKeys drops keys on seal (after writing a final checkpoint).
func (b *Broker) ClearKeys() {
	_ = b.Checkpoint()
	b.mu.Lock()
	defer b.mu.Unlock()
	vcrypto.Zero(b.hmacKey)
	b.hmacKey, b.signer = nil, nil
}

// PublicKey returns the checkpoint verification key (nil while sealed
// before first unseal).
func (b *Broker) PublicKey() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.pub...)
}

// HMAC hashes a sensitive value for logging. While sealed it returns "".
func (b *Broker) HMAC(v string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.hmacKey == nil || v == "" {
		return ""
	}
	return "hmac-sha256:" + hex.EncodeToString(vcrypto.HMACSHA256(b.hmacKey, []byte(v)))
}

// Log appends an entry. It returns an error only if every sink failed
// (fail closed: the caller must then reject the request).
func (b *Broker) Log(e *Entry) error {
	if len(b.sinks) == 0 {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.writeLocked(e); err != nil {
		return err
	}
	if e.Type != "checkpoint" && b.signer != nil {
		b.sinceCheckpoint++
		if b.CheckpointEvery > 0 && b.sinceCheckpoint >= b.CheckpointEvery {
			_ = b.checkpointLocked()
		}
	}
	return nil
}

func (b *Broker) writeLocked(e *Entry) error {
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	body, err := json.Marshal(e)
	if err != nil {
		return err
	}
	seq := b.seq + 1
	hash := ChainHash(b.prev, seq, body)
	line, err := json.Marshal(Line{Seq: seq, Prev: hex.EncodeToString(b.prev), Hash: hex.EncodeToString(hash), Entry: body})
	if err != nil {
		return err
	}
	line = append(line, '\n')
	ok := 0
	var errs []string
	for _, s := range b.sinks {
		if err := s.Write(line); err != nil {
			errs = append(errs, s.Name()+": "+err.Error())
			continue
		}
		ok++
	}
	if ok == 0 {
		b.failures++
		return fmt.Errorf("audit: no sink accepted the record: %s", strings.Join(errs, "; "))
	}
	b.seq, b.prev = seq, hash
	return nil
}

// Checkpoint writes a signed checkpoint now (no-op while sealed).
func (b *Broker) Checkpoint() error {
	if len(b.sinks) == 0 {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.checkpointLocked()
}

func (b *Broker) checkpointLocked() error {
	if b.signer == nil || b.sinceCheckpoint == 0 {
		return nil
	}
	head := hex.EncodeToString(b.prev)
	sig, err := b.signer.Sign(CheckpointMessage(b.seq, head))
	if err != nil {
		return err
	}
	cp := &Checkpoint{UpToSeq: b.seq, UpToHash: head, KeyID: KeyID(b.pub), Signature: base64.StdEncoding.EncodeToString(sig)}
	if err := b.writeLocked(&Entry{Type: "checkpoint", Checkpoint: cp}); err != nil {
		return err
	}
	b.sinceCheckpoint = 0
	return nil
}

// Close flushes and closes sinks.
func (b *Broker) Close() error {
	_ = b.Checkpoint()
	var first error
	for _, s := range b.sinks {
		if err := s.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// --- sinks ---------------------------------------------------------------

// FileSink appends lines to a file and fsyncs each one.
type FileSink struct {
	mu   sync.Mutex
	f    *os.File
	path string
}

// OpenFileSink opens path for appending and returns the last record (for resume).
func OpenFileSink(path string) (*FileSink, *Line, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, nil, err
	}
	last, err := lastLine(path)
	if err != nil {
		return nil, nil, err
	}
	f, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, err
	}
	return &FileSink{f: f, path: path}, last, nil
}

func lastLine(path string) (*Line, error) {
	f, err := os.Open(filepath.Clean(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	const tail = 1 << 20
	off := int64(0)
	if st.Size() > tail {
		off = st.Size() - tail
	}
	buf := make([]byte, st.Size()-off)
	if _, err := f.ReadAt(buf, off); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	lines := bytes.Split(bytes.TrimRight(buf, "\n"), []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		var l Line
		if json.Unmarshal(lines[i], &l) == nil && l.Hash != "" {
			return &l, nil
		}
	}
	return nil, nil
}

func (s *FileSink) Name() string { return "file:" + s.path }

func (s *FileSink) Write(line []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.f.Write(line); err != nil {
		return err
	}
	return s.f.Sync()
}

func (s *FileSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f.Close()
}

// WriterSink writes to an io.Writer (stdout).
type WriterSink struct {
	mu   sync.Mutex
	w    io.Writer
	name string
}

// NewWriterSink wraps w.
func NewWriterSink(name string, w io.Writer) *WriterSink { return &WriterSink{w: w, name: name} }

func (s *WriterSink) Name() string { return s.name }
func (s *WriterSink) Write(line []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.w.Write(line)
	return err
}
func (s *WriterSink) Close() error { return nil }

// WebhookSink POSTs each line to an off-box collector (a separate host or
// object store gateway), so a compromised vault host cannot rewrite history.
type WebhookSink struct {
	url    string
	header string
	client *http.Client
}

// NewWebhookSink creates a webhook sink. authHeader is sent as Authorization if set.
func NewWebhookSink(url, authHeader string) *WebhookSink {
	return &WebhookSink{url: url, header: authHeader, client: &http.Client{Timeout: 5 * time.Second}}
}

func (s *WebhookSink) Name() string { return "webhook:" + s.url }

func (s *WebhookSink) Write(line []byte) error {
	req, err := http.NewRequest(http.MethodPost, s.url, bytes.NewReader(line))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	if s.header != "" {
		req.Header.Set("Authorization", s.header)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

func (s *WebhookSink) Close() error { return nil }

// --- verification -----------------------------------------------------------

// Report is the result of verifying an audit log.
type Report struct {
	Records          uint64   `json:"records"`
	Checkpoints      int      `json:"checkpoints"`
	VerifiedCheckpts int      `json:"verified_checkpoints"`
	Restarts         []uint64 `json:"chain_restarts,omitempty"`
	LastSeq          uint64   `json:"last_seq"`
	LastHash         string   `json:"last_hash"`
	Unsigned         uint64   `json:"records_after_last_checkpoint"`
}

// Verify checks chain integrity of an audit log read from r. If pub is
// non-nil, every checkpoint signature is verified against it.
func Verify(r io.Reader, pub []byte) (*Report, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	rep := &Report{}
	var prev []byte
	var lastSeq uint64
	lineNo := 0
	for sc.Scan() {
		lineNo++
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		var l Line
		if err := json.Unmarshal(raw, &l); err != nil {
			return rep, fmt.Errorf("line %d: not a valid record: %v", lineNo, err)
		}
		var e Entry
		if err := json.Unmarshal(l.Entry, &e); err != nil {
			return rep, fmt.Errorf("line %d: bad entry: %v", lineNo, err)
		}
		p, err := hex.DecodeString(l.Prev)
		if err != nil || len(p) != 32 {
			return rep, fmt.Errorf("line %d: bad prev hash", lineNo)
		}
		if prev != nil {
			if !bytes.Equal(p, prev) || l.Seq != lastSeq+1 {
				return rep, fmt.Errorf("line %d (seq %d): chain broken: record does not follow seq %d", lineNo, l.Seq, lastSeq)
			}
		} else if e.Type != "genesis" {
			return rep, fmt.Errorf("line %d: log does not start with a genesis record", lineNo)
		}
		if e.Type == "genesis" && prev == nil && !bytes.Equal(p, make([]byte, 32)) {
			rep.Restarts = append(rep.Restarts, l.Seq)
		}
		want := ChainHash(p, l.Seq, l.Entry)
		if hex.EncodeToString(want) != l.Hash {
			return rep, fmt.Errorf("line %d (seq %d): hash mismatch: record was modified", lineNo, l.Seq)
		}
		if e.Type == "checkpoint" && e.Checkpoint != nil {
			rep.Checkpoints++
			cp := e.Checkpoint
			if cp.UpToSeq != lastSeq || cp.UpToHash != hex.EncodeToString(prev) {
				return rep, fmt.Errorf("line %d: checkpoint does not match chain head", lineNo)
			}
			if pub != nil {
				sig, err := base64.StdEncoding.DecodeString(cp.Signature)
				if err != nil || vcrypto.VerifyHybrid(pub, CheckpointMessage(cp.UpToSeq, cp.UpToHash), sig, SignContext) != nil {
					return rep, fmt.Errorf("line %d: checkpoint signature INVALID", lineNo)
				}
				rep.VerifiedCheckpts++
			}
			rep.Unsigned = 0
		} else {
			rep.Unsigned++
		}
		prev, lastSeq = want, l.Seq
		rep.Records++
	}
	if err := sc.Err(); err != nil {
		return rep, err
	}
	rep.LastSeq, rep.LastHash = lastSeq, hex.EncodeToString(prev)
	return rep, nil
}
