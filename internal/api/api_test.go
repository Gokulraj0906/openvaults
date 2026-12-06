package api_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gokulraj0906/openvaults/internal/api"
	"github.com/gokulraj0906/openvaults/internal/audit"
	"github.com/gokulraj0906/openvaults/internal/core"
	"github.com/gokulraj0906/openvaults/internal/storage"
	"github.com/gokulraj0906/openvaults/pkg/client"
)

type env struct {
	t        *testing.T
	srv      *httptest.Server
	root     *client.Client
	anon     *client.Client
	keys     []string
	auditLog string
	ctx      context.Context
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	be, err := storage.OpenBolt(filepath.Join(dir, "vault.db"))
	if err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "audit.log")
	sink, last, err := audit.OpenFileSink(logPath)
	if err != nil {
		t.Fatal(err)
	}
	broker, err := audit.NewBroker([]audit.Sink{sink}, last)
	if err != nil {
		t.Fatal(err)
	}
	broker.CheckpointEvery = 10
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	c := core.New(be, broker, core.Options{StorageType: "file", Logger: log})
	h := api.New(c, api.Config{EnableUI: true, Backup: be.Snapshot, RateLimitPerSecond: 10000, RateLimitBurst: 10000}, log)
	srv := httptest.NewServer(h)
	t.Cleanup(func() { srv.Close(); broker.Close(); be.Close() })
	anon, _ := client.New(client.Config{Address: srv.URL})
	return &env{t: t, srv: srv, anon: anon, auditLog: logPath, ctx: context.Background()}
}

func (e *env) must(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) status(code int, err error) {
	e.t.Helper()
	ae, ok := err.(*client.APIError)
	if !ok || ae.StatusCode != code {
		e.t.Fatalf("expected HTTP %d, got %v", code, err)
	}
}

func (e *env) clientWith(token string) *client.Client {
	c, _ := client.New(client.Config{Address: e.srv.URL, Token: token})
	return c
}

func (e *env) initAndUnseal() {
	e.t.Helper()
	resp, err := http.Get(e.srv.URL + "/v1/sys/health")
	e.must(err)
	resp.Body.Close()
	if resp.StatusCode != 501 {
		e.t.Fatalf("health before init: %d", resp.StatusCode)
	}
	res, err := e.anon.Init(e.ctx, 5, 3)
	e.must(err)
	if len(res.Keys) != 5 || !strings.HasPrefix(res.RootToken, "ovs.") {
		e.t.Fatalf("bad init result %+v", res)
	}
	_, err = e.anon.Init(e.ctx, 5, 3)
	e.status(400, err)
	e.keys = res.Keys
	e.root = e.clientWith(res.RootToken)

	// Sealed: data endpoints refuse.
	_, err = e.root.KVGet(e.ctx, "x")
	e.status(503, err)
	e.unseal(e.keys[1], e.keys[3], e.keys[4])
}

func (e *env) unseal(shares ...string) {
	e.t.Helper()
	for i, s := range shares {
		st, err := e.anon.Unseal(e.ctx, s)
		e.must(err)
		if last := i == len(shares)-1; st.Sealed == last {
			e.t.Fatalf("after share %d sealed=%v", i+1, st.Sealed)
		}
	}
}

func TestEndToEnd(t *testing.T) {
	e := newEnv(t)
	ctx := e.ctx
	e.initAndUnseal()

	// ---- KV ----------------------------------------------------------
	v, err := e.root.KVPut(ctx, "app/db", map[string]any{"username": "svc", "password": "s3cr3t-value-123"}, 0)
	e.must(err)
	if v != 1 {
		t.Fatalf("version %d", v)
	}
	_, err = e.root.KVPut(ctx, "app/db", map[string]any{"x": "y"}, 0) // cas=0 but exists
	e.status(400, err)
	v, err = e.root.KVPatch(ctx, "app/db", map[string]any{"password": "rotated", "port": 5432})
	e.must(err)
	if v != 2 {
		t.Fatalf("patch version %d", v)
	}
	d, err := e.root.KVGet(ctx, "app/db")
	e.must(err)
	if d["password"] != "rotated" || d["username"] != "svc" || d["port"].(float64) != 5432 {
		t.Fatalf("bad data %v", d)
	}
	old, ver, err := e.root.KVGetVersion(ctx, "app/db", 1)
	e.must(err)
	if ver != 1 || old["password"] != "s3cr3t-value-123" {
		t.Fatalf("v1 %v", old)
	}
	e.must(e.root.KVDelete(ctx, "app/db"))
	_, err = e.root.KVGet(ctx, "app/db")
	e.status(404, err)
	e.must(e.root.Do(ctx, "POST", "kv/undelete/app/db", map[string]any{"versions": []int{2}}, nil))
	_, err = e.root.KVGet(ctx, "app/db")
	e.must(err)
	e.must(e.root.Do(ctx, "POST", "kv/destroy/app/db", map[string]any{"versions": []int{1}}, nil))
	_, _, err = e.root.KVGetVersion(ctx, "app/db", 1)
	e.status(404, err)
	_, err = e.root.KVPut(ctx, "app/cache", map[string]any{"url": "redis://"}, -1)
	e.must(err)
	_, err = e.root.KVPut(ctx, "other/secret", map[string]any{"k": "v"}, -1)
	e.must(err)
	keys, err := e.root.KVList(ctx, "app/")
	e.must(err)
	if strings.Join(keys, ",") != "cache,db" {
		t.Fatalf("list %v", keys)
	}
	_, err = e.root.KVPut(ctx, "../escape", map[string]any{"k": "v"}, -1)
	if err == nil {
		t.Fatal("path traversal accepted")
	}

	// ---- policies and child tokens -------------------------------------
	e.must(e.root.Do(ctx, "PUT", "sys/policies/app-read", map[string]any{"rules": []map[string]any{
		{"path": "kv/data/app/*", "capabilities": []string{"read"}},
		{"path": "kv/metadata/app/*", "capabilities": []string{"list"}},
		{"path": "transit/encrypt/orders", "capabilities": []string{"update"}},
	}}, nil))
	var tok client.AuthInfo
	e.must(e.root.Do(ctx, "POST", "auth/token/create", map[string]any{"policies": []string{"app-read"}, "ttl": "10m"}, &tok))
	app := e.clientWith(tok.ClientToken)
	_, err = app.KVGet(ctx, "app/db")
	e.must(err)
	_, err = app.KVGet(ctx, "other/secret")
	e.status(403, err)
	_, err = app.KVPut(ctx, "app/db", map[string]any{"a": "b"}, -1)
	e.status(403, err)
	err = app.Do(ctx, "POST", "sys/seal", nil, nil)
	e.status(403, err)
	// Child cannot escalate to policies it does not hold.
	err = app.Do(ctx, "POST", "auth/token/create", map[string]any{"policies": []string{"root"}}, nil)
	e.status(403, err)
	// No token at all.
	_, err = e.anon.KVGet(ctx, "app/db")
	e.status(401, err)
	_, err = e.clientWith("ovs.not-a-real-token").KVGet(ctx, "app/db")
	e.status(403, err)

	// Revoking a parent revokes its children.
	var parent, child client.AuthInfo
	e.must(e.root.Do(ctx, "PUT", "sys/policies/token-maker", map[string]any{"rules": []map[string]any{
		{"path": "auth/token/create", "capabilities": []string{"update"}},
	}}, nil))
	e.must(e.root.Do(ctx, "POST", "auth/token/create", map[string]any{"policies": []string{"app-read", "token-maker"}}, &parent))
	pc := e.clientWith(parent.ClientToken)
	e.must(pc.Do(ctx, "POST", "auth/token/create", map[string]any{}, &child))
	e.must(e.root.Do(ctx, "POST", "auth/token/revoke", map[string]string{"token": parent.ClientToken}, nil))
	_, err = e.clientWith(child.ClientToken).LookupSelf(ctx)
	e.status(403, err)

	// Limited-use token.
	var once client.AuthInfo
	e.must(e.root.Do(ctx, "POST", "auth/token/create", map[string]any{"policies": []string{"app-read"}, "num_uses": 1}, &once))
	oc := e.clientWith(once.ClientToken)
	_, err = oc.KVGet(ctx, "app/db")
	e.must(err)
	_, err = oc.KVGet(ctx, "app/db")
	e.status(403, err)

	// ---- AppRole ------------------------------------------------------
	e.must(e.root.Do(ctx, "POST", "auth/approle/role/web", map[string]any{"policies": []string{"app-read"}, "secret_id_num_uses": 1, "token_ttl": "5m"}, nil))
	var rid struct {
		RoleID string `json:"role_id"`
	}
	e.must(e.root.Do(ctx, "GET", "auth/approle/role/web/role-id", nil, &rid))
	var sid struct {
		SecretID string `json:"secret_id"`
	}
	e.must(e.root.Do(ctx, "POST", "auth/approle/role/web/secret-id", map[string]any{}, &sid))
	machine := e.clientWith("")
	a, err := machine.AppRoleLogin(ctx, rid.RoleID, sid.SecretID)
	e.must(err)
	if a.TTL <= 0 || a.TTL > 300 {
		t.Fatalf("approle token ttl %d", a.TTL)
	}
	_, err = machine.KVGet(ctx, "app/cache")
	e.must(err)
	_, err = e.clientWith("").AppRoleLogin(ctx, rid.RoleID, sid.SecretID) // single-use secret_id
	e.status(403, err)

	// ---- transit ------------------------------------------------------------
	e.must(e.root.TransitCreateKey(ctx, "orders", ""))
	ct, err := app.Encrypt(ctx, "orders", []byte("card-4111"), []byte("order-7"))
	e.must(err)
	if !strings.HasPrefix(ct, "ov:v1:") {
		t.Fatalf("ciphertext %s", ct)
	}
	_, err = app.Decrypt(ctx, "orders", ct, []byte("order-7")) // app may encrypt but not decrypt
	e.status(403, err)
	pt, err := e.root.Decrypt(ctx, "orders", ct, []byte("order-7"))
	e.must(err)
	if string(pt) != "card-4111" {
		t.Fatalf("decrypt %q", pt)
	}
	_, err = e.root.Decrypt(ctx, "orders", ct, []byte("order-8"))
	e.status(400, err)
	e.must(e.root.Do(ctx, "POST", "transit/keys/orders/rotate", nil, nil))
	var rw struct {
		Ciphertext string `json:"ciphertext"`
	}
	e.must(e.root.Do(ctx, "POST", "transit/rewrap/orders", map[string]string{"ciphertext": ct, "context": base64.StdEncoding.EncodeToString([]byte("order-7"))}, &rw))
	if !strings.HasPrefix(rw.Ciphertext, "ov:v2:") {
		t.Fatalf("rewrap %s", rw.Ciphertext)
	}
	e.must(e.root.Do(ctx, "POST", "transit/keys/orders/config", map[string]any{"min_decryption_version": 2}, nil))
	_, err = e.root.Decrypt(ctx, "orders", ct, []byte("order-7"))
	e.status(400, err)
	pt, err = e.root.Decrypt(ctx, "orders", rw.Ciphertext, []byte("order-7"))
	e.must(err)
	if string(pt) != "card-4111" {
		t.Fatal("rewrapped decrypt failed")
	}
	dk, wrapped, err := e.root.DataKey(ctx, "orders")
	e.must(err)
	unwrapped, err := e.root.Decrypt(ctx, "orders", wrapped, nil)
	e.must(err)
	if len(dk) != 32 || !bytes.Equal(dk, unwrapped) {
		t.Fatal("datakey mismatch")
	}
	var batch struct {
		Results []struct {
			Ciphertext string `json:"ciphertext"`
			Error      string `json:"error"`
		} `json:"batch_results"`
	}
	e.must(e.root.Do(ctx, "POST", "transit/encrypt/orders", map[string]any{"batch_input": []map[string]string{
		{"plaintext": base64.StdEncoding.EncodeToString([]byte("a"))}, {"plaintext": "!!not-base64"},
	}}, &batch))
	if len(batch.Results) != 2 || batch.Results[0].Ciphertext == "" || batch.Results[1].Error == "" {
		t.Fatalf("batch %+v", batch)
	}
	var mac struct {
		HMAC string `json:"hmac"`
	}
	in := base64.StdEncoding.EncodeToString([]byte("msg"))
	e.must(e.root.Do(ctx, "POST", "transit/hmac/orders", map[string]string{"input": in}, &mac))
	var valid struct {
		Valid bool `json:"valid"`
	}
	e.must(e.root.Do(ctx, "POST", "transit/verify/orders", map[string]string{"input": in, "hmac": mac.HMAC}, &valid))
	if !valid.Valid {
		t.Fatal("hmac did not verify")
	}
	for _, typ := range []string{"ed25519", "ecdsa-p256", "ml-dsa-65", "hybrid-ed25519-ml-dsa-65"} {
		e.must(e.root.TransitCreateKey(ctx, "sig-"+typ, typ))
		sig, err := e.root.Sign(ctx, "sig-"+typ, []byte("release-1.0.tar.gz"))
		e.must(err)
		ok, err := e.root.Verify(ctx, "sig-"+typ, []byte("release-1.0.tar.gz"), sig)
		e.must(err)
		bad, err := e.root.Verify(ctx, "sig-"+typ, []byte("release-1.1.tar.gz"), sig)
		e.must(err)
		if !ok || bad {
			t.Fatalf("%s: ok=%v bad=%v", typ, ok, bad)
		}
		_, err = e.root.Encrypt(ctx, "sig-"+typ, []byte("x"), nil)
		e.status(400, err)
	}
	err = e.root.Do(ctx, "DELETE", "transit/keys/orders", nil, nil)
	e.status(400, err) // deletion not allowed by default

	// ---- rotation of the key hierarchy --------------------------------------------
	e.must(e.root.Do(ctx, "POST", "sys/rotate/kek", nil, nil))
	e.must(e.root.Do(ctx, "POST", "sys/rotate/namespace/kv", nil, nil))
	_, err = e.root.KVGet(ctx, "app/db")
	e.must(err)

	// ---- backup ------------------------------------------------------------
	req, _ := http.NewRequest("GET", e.srv.URL+"/v1/sys/backup", nil)
	req.Header.Set("Authorization", "Bearer "+e.root.Token())
	resp, err := http.DefaultClient.Do(req)
	e.must(err)
	snap, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || len(snap) == 0 || bytes.Contains(snap, []byte("rotated")) {
		t.Fatalf("backup status=%d len=%d (or plaintext leaked)", resp.StatusCode, len(snap))
	}

	// ---- seal / unseal cycle keeps data ---------------------------------------------
	e.must(e.root.Seal(ctx))
	_, err = e.root.KVGet(ctx, "app/db")
	e.status(503, err)
	_, err = e.anon.Unseal(ctx, "bm90LWEtc2hhcmU=")
	e.status(400, err)
	e.unseal(e.keys[0], e.keys[2], e.keys[4])
	d, err = e.root.KVGet(ctx, "app/db")
	e.must(err)
	if d["password"] != "rotated" {
		t.Fatal("data lost across seal")
	}

	// ---- break-glass root generation ----------------------------------------------
	var gr struct {
		Nonce     string `json:"nonce"`
		Complete  bool   `json:"complete"`
		RootToken string `json:"root_token"`
	}
	e.must(e.anon.Do(ctx, "POST", "sys/generate-root/update", map[string]string{"key": e.keys[0]}, &gr))
	nonce := gr.Nonce
	e.must(e.anon.Do(ctx, "POST", "sys/generate-root/update", map[string]string{"key": e.keys[1], "nonce": nonce}, &gr))
	e.must(e.anon.Do(ctx, "POST", "sys/generate-root/update", map[string]string{"key": e.keys[2], "nonce": nonce}, &gr))
	if !gr.Complete || gr.RootToken == "" {
		t.Fatalf("generate-root %+v", gr)
	}
	_, err = e.clientWith(gr.RootToken).KVGet(ctx, "app/db")
	e.must(err)

	// ---- rekey to 2-of-3 ------------------------------------------------------------
	var rk struct {
		Nonce    string   `json:"nonce"`
		Complete bool     `json:"complete"`
		Keys     []string `json:"keys_base64"`
	}
	e.must(e.root.Do(ctx, "POST", "sys/rekey/init", map[string]int{"secret_shares": 3, "secret_threshold": 2}, &rk))
	nonce = rk.Nonce
	for _, k := range e.keys[:3] {
		e.must(e.anon.Do(ctx, "POST", "sys/rekey/update", map[string]string{"key": k, "nonce": nonce}, &rk))
	}
	if !rk.Complete || len(rk.Keys) != 3 {
		t.Fatalf("rekey %+v", rk)
	}
	e.must(e.root.Seal(ctx))
	for _, k := range e.keys[:3] { // old shares no longer reconstruct the key
		_, err = e.anon.Unseal(ctx, k)
		if err != nil {
			break
		}
	}
	if err == nil {
		t.Fatal("old shares still unseal after rekey")
	}
	e.must(e.anon.Do(ctx, "POST", "sys/unseal", map[string]any{"reset": true}, nil))
	e.unseal(rk.Keys[2], rk.Keys[0])

	// ---- metrics and UI ---------------------------------------------------------
	req, _ = http.NewRequest("GET", e.srv.URL+"/v1/sys/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+e.root.Token())
	resp, err = http.DefaultClient.Do(req)
	e.must(err)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !bytes.Contains(body, []byte("openvault_http_requests_total")) || !bytes.Contains(body, []byte("openvault_policy_denials_total")) {
		t.Fatalf("metrics: %s", body[:min(len(body), 300)])
	}
	resp, err = http.Get(e.srv.URL + "/ui/")
	e.must(err)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("ui status %d", resp.StatusCode)
	}

	// ---- audit log: complete, tamper-evident, and free of secrets ---------------------
	e.must(e.root.Do(ctx, "POST", "sys/audit/checkpoint", nil, nil))
	var pk struct {
		PublicKey string `json:"public_key"`
	}
	e.must(e.anon.Do(ctx, "GET", "sys/audit/public-key", nil, &pk))
	pub, _ := base64.StdEncoding.DecodeString(pk.PublicKey)
	logBytes, err := os.ReadFile(e.auditLog)
	e.must(err)
	for _, secret := range []string{"s3cr3t-value-123", "card-4111", e.root.Token(), tok.ClientToken, sid.SecretID} {
		if bytes.Contains(logBytes, []byte(secret)) {
			t.Fatalf("audit log contains secret material %q", secret[:6])
		}
	}
	rep, err := audit.Verify(bytes.NewReader(logBytes), pub)
	e.must(err)
	if rep.VerifiedCheckpts == 0 || rep.Records < 100 {
		t.Fatalf("audit report %+v", rep)
	}
	// Tampering with any record breaks verification.
	tampered := bytes.Replace(logBytes, []byte(`"status":403`), []byte(`"status":200`), 1)
	if _, err := audit.Verify(bytes.NewReader(tampered), pub); err == nil {
		t.Fatal("tampered audit log verified")
	}
	lines := bytes.Split(bytes.TrimSpace(logBytes), []byte("\n"))
	deleted := bytes.Join(append(append([][]byte{}, lines[:20]...), lines[21:]...), []byte("\n"))
	if _, err := audit.Verify(bytes.NewReader(deleted), pub); err == nil {
		t.Fatal("audit log with a deleted line verified")
	}
}

func TestAuditFailClosed(t *testing.T) {
	be := storage.NewMemory()
	sink := &failingSink{}
	broker, err := audit.NewBroker([]audit.Sink{sink}, nil)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	c := core.New(be, broker, core.Options{Logger: log})
	srv := httptest.NewServer(api.New(c, api.Config{}, log))
	defer srv.Close()
	cl, _ := client.New(client.Config{Address: srv.URL})
	sink.fail = true
	_, err = cl.Init(context.Background(), 1, 1)
	ae, ok := err.(*client.APIError)
	if !ok || ae.StatusCode != 503 {
		t.Fatalf("expected 503 when audit fails, got %v", err)
	}
	if st, _ := c.Status(context.Background()); st.Initialized {
		t.Fatal("init ran even though the audit record could not be written")
	}
}

type failingSink struct{ fail bool }

func (f *failingSink) Name() string { return "failing" }
func (f *failingSink) Write([]byte) error {
	if f.fail {
		return io.ErrClosedPipe
	}
	return nil
}
func (f *failingSink) Close() error { return nil }
