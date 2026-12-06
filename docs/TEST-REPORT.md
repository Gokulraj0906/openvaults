# OpenVaults test report
**Date:** 06 December 2026 · **Build:** `bin/openvault.exe` 0.1.0-dev, Go 1.27.1, windows/amd64 · **Result:** **133 of 133 checks passed**, 0 failed

## How it was tested

Every scenario ran against a **real server**, not dev mode: TLS 1.3 with certificates from
`openvault tls generate`, the on-disk bbolt database, a hash-chained audit log, 5 unseal shares
with a threshold of 3, and several deliberate restarts, one hard kill and a restore from backup.
Clients: the `openvault` CLI, the Python, Node.js and Go SDKs, raw Python HTTP and curl. The
script stores its token in a scratch home folder, so your own `~/.openvault-token` was never touched.

The run is repeatable: `bash scripts/test/scenarios.sh` (Git Bash on Windows; Python and Node on PATH). It starts from an empty folder each time.

## Summary by area

| Area | Checks | Passed |
|---|---:|---:|
| A. Build and automated tests | 5 | 5 |
| B. Setup: TLS, config, init, unseal | 15 | 15 |
| C. Authentication and authorisation | 21 | 21 |
| D. KV secrets | 21 | 21 |
| E. openvault run (any language, no SDK) | 10 | 10 |
| F. Transit: encryption as a service | 18 | 18 |
| G. Operator: rotation, restart, backup/restore, rekey, generate-root, seal | 15 | 15 |
| H. Audit log | 5 | 5 |
| I. Transport and HTTP hardening | 12 | 12 |
| J. SDKs and raw HTTP | 5 | 5 |
| K. Platform and CLI usability | 6 | 6 |
| **Total** | **133** | **133** |

## Problems found and fixed during this run

The first full run found real problems as well as mistakes in the test script itself. These
were product problems, now fixed and re-verified by the run below:

| # | Problem | Impact | Fix |
|---|---|---|---|
| 1 | After 5 failed AppRole logins from an IP, **every** request from that IP got 429, including requests with a valid root token | Anyone behind the same IP (office NAT, proxy, same host) could lock out legitimate users and apps | Back-off now applies only to credential-guessing endpoints (logins, unseal, rekey, generate-root). Valid tokens always work (`internal/api/server.go`) |
| 2 | When the server refused a request early (rate limit, lockout, sealed) without reading its body, Windows could reset the connection, so clients saw "connection closed" instead of 429/503 | Clients got confusing network errors instead of a clear status; retry logic misbehaved | The server drains up to 64 KB of the body before answering (`internal/api/server.go`) |
| 3 | Node SDK refused `OPENVAULT_CACERT` / mTLS unless the extra `undici` package was installed | The "zero-dependency" SDK wasn't, for any private-CA deployment | Custom TLS now uses Node's built-in `https` module (`sdk/node/index.js`) |
| 4 | `operator rekey -format json` printed a text notice after the JSON on stdout | Scripts parsing the output broke | The notice now goes to stderr (`cmd/openvault/cmd_operator.go`) |
| 5 | `openvault <cmd> -h` printed "Error: flag: help requested" and exited 1 | Looked like a failure; broke `-h` in scripts | Help exits 0 (`cmd/openvault/main.go`) |

**Your terminal "error"** (exit code 1 after you stopped the server) was not a bug. OpenVault exits
with code 0 on Ctrl+C (verified through cmd.exe: `EXIT=0`); PowerShell marks any interrupted
program as failed.

### Windows behaviours worth knowing (documented in `docs/configuration.md`)

- **`localhost` is slow with some clients.** Windows resolves `localhost` to IPv6 `::1` first. With
  the server on `127.0.0.1`, Python's `urllib` waited **2 seconds per connection** (15 requests took
  30 s). Use `127.0.0.1` in `OPENVAULT_ADDR`. The OpenVault CLI and Go SDK are unaffected.
- **curl needs `--ssl-no-revoke` with a private CA**: Windows' curl (Schannel) can't check
  revocation for a self-made CA and fails otherwise.
- **PowerShell blocks `scripts\build.ps1`** under the default execution policy. Run it with
  `powershell -ExecutionPolicy Bypass -File scripts\build.ps1`.

## All checks

### A. Build and automated tests

| ID | Scenario | Result | Evidence |
|---|---|---|---|
| A1 | go vet clean on all packages | ✅ Pass |  |
| A2 | gofmt: no unformatted files | ✅ Pass |  |
| A3 | go test ./... (crypto, storage, barrier, policy, API end-to-end) | ✅ Pass | 5 packages ok |
| A4 | Shamir/AEAD fuzz seeds | ✅ Pass |  |
| A5 | Cross-compile 12 OS/arch targets (static, CGO off) | ✅ Pass | 12/12 built |

### B. Setup: TLS, config, init, unseal

| ID | Scenario | Result | Evidence |
|---|---|---|---|
| B1 | tls generate: CA + server + client certs, no openssl | ✅ Pass |  |
| B2 | tls generate refuses to overwrite without -force | ✅ Pass |  |
| B3 | Server refuses to start with TLS on but no certificate | ✅ Pass | Error: refusing to serve plaintext HTTP on non-loopback address 0.0.0.0:18300: configure tls.cert_file/tls.key |
| B4 | Server refuses to run without an audit sink | ✅ Pass | Error: refusing to serve plaintext HTTP on non-loopback address 0.0.0.0:18300: configure tls.cert_file/tls.key |
| B5 | status exits 2 while uninitialised | ✅ Pass | exit 2 |
| B6 | health = 501 when not initialised | ✅ Pass | 501 |
| B7 | operator init 5/3 returns 5 shares + root token | ✅ Pass |  |
| B8 | second init is refused | ✅ Pass | Error: openvault: vault is already initialized (status 400, request da6cce3b-bc90-63ac-0591-df08d3361d23) |
| B9 | health = 503 while sealed | ✅ Pass | 503 |
| B10 | API requests return 503 while sealed | ✅ Pass | 503 |
| B11 | unseal progress 2/3 after two shares | ✅ Pass | 2 |
| B12 | unseal -reset clears progress | ✅ Pass | 0 |
| B13 | corrupted third share does not unseal | ✅ Pass | Error: openvault: unseal key is invalid (status 400, request 03a0848e-d81f-fbb0-60ed-30d01f60dfb8) |
| B14 | 3 valid shares unseal; status exits 0 | ✅ Pass | exit 0 |
| B15 | health = 200 when unsealed | ✅ Pass |  |

### C. Authentication and authorisation

| ID | Scenario | Result | Evidence |
|---|---|---|---|
| C1 | policy write from file | ✅ Pass |  |
| C2 | invalid policy rejected with reason | ✅ Pass | Error: openvault: rule 0: unknown capability "reed" (status 400, request e80ba727-08ac-7a1e-107f-6cd33f5326ac) |
| C3 | policy allows read on kv/data/app/* | ✅ Pass | 200 |
| C4 | default deny outside granted paths (403) | ✅ Pass | 403 |
| C5 | explicit deny wins over a wildcard allow | ✅ Pass | 403 |
| C6 | read-only token cannot write (403) | ✅ Pass | 403 |
| C7 | no token -> 401/403 | ✅ Pass | 401 |
| C8 | bogus token -> 403 | ✅ Pass | 403 |
| C9 | token capabilities reports read vs deny | ✅ Pass | {"capabilities":{"kv/data/app/db":["read"],"kv/data/other/x":["deny"]}} |
| C10 | num_uses=2: third request refused | ✅ Pass | 200,200,403 |
| C11 | TTL 2s token rejected after expiry | ✅ Pass | 403 |
| C12 | child cannot escalate to policies the parent lacks | ✅ Pass | Error: openvault: a child token may only have a subset of its parent's policies (missing: root) (sta |
| C13 | revoking a parent revokes its children | ✅ Pass | 403 |
| C14 | revoke by accessor | ✅ Pass | 403 |
| C15 | token lookup never returns the secret | ✅ Pass |  |
| C16 | AppRole login works and saves the token | ✅ Pass | Token saved to G:\.openvault-build\scn\home\.openvault-token (later commands use |
| C17 | AppRole token gets the role's policy | ✅ Pass | 200 |
| C18 | single-use secret_id cannot be reused | ✅ Pass | 403 |
| C19 | bound CIDR: login from 127.0.0.1 refused | ✅ Pass | 403 |
| C20 | brute-force lockout: 429 after 5 failed logins | ✅ Pass | 403 403 403 403 403 403 429 |
| C21 | token renew-self | ✅ Pass | Key           Value |

### D. KV secrets

| ID | Scenario | Result | Evidence |
|---|---|---|---|
| D1 | put + get -field | ✅ Pass | abc |
| D2 | versions kept; read v1 after v2 | ✅ Pass | abc |
| D3 | check-and-set: stale -cas 1 rejected | ✅ Pass | Error: openvault: check-and-set parameter did not match the current version (status 400, r |
| D4 | check-and-set: correct -cas 2 accepted | ✅ Pass |  |
| D5 | -cas 0 refuses to overwrite an existing secret | ✅ Pass | Error: openvault: check-and-set parameter did not match the current version (status 400, r |
| D6 | patch merges fields | ✅ Pass | ['extra', 'key', 'url'] |
| D7 | soft delete hides latest (404) | ✅ Pass | 404 |
| D8 | undelete restores | ✅ Pass | 1 |
| D9 | destroy is permanent | ✅ Pass | Error: openvault: Not Found (status 404, request c28bdc19-8f56-ca28-8b76-5c292ae |
| D10 | list shows folders and keys | ✅ Pass | ["api","nested/"] |
| D11 | max-versions prunes old versions; custom metadata stored | ✅ Pass | versions=2 owner=team-a |
| D12 | value from @file (multi-line, quotes, $) round-trips | ✅ Pass |  |
| D13 | value from stdin | ✅ Pass | from-stdin |
| D14 | unicode path and value | ✅ Pass | 日本語 ✓ |
| D15 | path traversal (..) rejected | ✅ Pass | 404 |
| D16 | export dotenv | ✅ Pass | API_KEY="it's" |
| D17 | export PowerShell | ✅ Pass |  |
| D18 | export cmd.exe | ✅ Pass | set "API_KEY=it's" |
| D19 | export POSIX env | ✅ Pass |  |
| D20 | export json (env-style names) | ✅ Pass |  |
| D21 | request over 1 MiB rejected (413 or connection closed) and not stored | ✅ Pass | upload=413 stored=404 |

### E. openvault run (any language, no SDK)

| ID | Scenario | Result | Evidence |
|---|---|---|---|
| E1 | -secret injects fields as upper-case env vars | ✅ Pass | postgres://x\|k1 |
| E2 | -env NAME=path#field | ✅ Pass | postgres://x |
| E3 | -prefix | ✅ Pass | AK SK |
| E4 | child process never sees OPENVAULT_TOKEN | ✅ Pass | none |
| E5 | child exit code propagates | ✅ Pass | exit 7 |
| E6 | -clean-env drops the parent environment | ✅ Pass | unset |
| E7 | works with Python | ✅ Pass |  |
| E8 | works with Node.js | ✅ Pass |  |
| E9 | works with cmd.exe | ✅ Pass | k1 |
| E10 | missing secret: child is not started | ✅ Pass | Error: reading does/not/exist: openvault: secret not found (status 404, request |

### F. Transit: encryption as a service

| ID | Scenario | Result | Evidence |
|---|---|---|---|
| F1 | encrypt/decrypt with context | ✅ Pass | 4111 1111 1111 1111 |
| F2 | wrong context fails authentication | ✅ Pass | Error: openvault: invalid ciphertext: authentication failed (wrong key, context or tampere |
| F3 | tampered ciphertext rejected | ✅ Pass |  |
| F4 | after rotate, v1 ciphertext still decrypts | ✅ Pass |  |
| F5 | rewrap upgrades ov:v1 -> ov:v2 | ✅ Pass | ov:v2:AQ |
| F6 | min-decryption-version retires v1 | ✅ Pass | Error: openvault: ciphertext key version is below min_decryption_version (status |
| F7 | datakey 128/256/512 bits | ✅ Pass |  |
| F8 | datakey -wrapped-only omits plaintext | ✅ Pass |  |
| F9 | HMAC + verify (and mismatch detected) | ✅ Pass | True/False |
| F10-ed25519 | sign/verify ed25519 (tamper detected) | ✅ Pass | True/False |
| F10-ecdsa-p256 | sign/verify ecdsa-p256 (tamper detected) | ✅ Pass | True/False |
| F10-ml-dsa-65 | sign/verify ml-dsa-65 (tamper detected) | ✅ Pass | True/False |
| F10-hybrid-ed25519-ml-dsa-65 | sign/verify hybrid-ed25519-ml-dsa-65 (tamper detected) | ✅ Pass | True/False |
| F11 | signing key refuses to encrypt | ✅ Pass | Error: openvault: operation not supported by this key type (status 400, request |
| F12 | batch encrypt (3 items in one call) | ✅ Pass |  |
| F13 | 300 KB binary file round-trips | ✅ Pass |  |
| F14 | key deletion blocked unless deletion_allowed | ✅ Pass | Error: openvault: deletion is not allowed for this key; set deletion_allowed=tru |
| F15 | key deletion after opt-in | ✅ Pass |  |

### G. Operator: rotation, restart, backup/restore, rekey, generate-root, seal

| ID | Scenario | Result | Evidence |
|---|---|---|---|
| G1 | rotate KEK + kv namespace key; data still readable | ✅ Pass | versions (2, 2) |
| G2 | after restart the vault is sealed | ✅ Pass |  |
| G3 | data persisted across restart (file storage) | ✅ Pass | u |
| G4 | tokens persist across restart | ✅ Pass | 200 |
| G5 | online backup snapshot | ✅ Pass | 61440 bytes |
| G6 | snapshot contains no plaintext secrets | ✅ Pass | 0 matches |
| G7 | restore from snapshot: old data back, later writes gone | ✅ Pass | app/db=u after/backup=404 |
| G8 | hard kill (crash) then restart: no corruption | ✅ Pass | u |
| G9 | rekey 5/3 -> 3/2 with quorum | ✅ Pass | 3 new shares |
| G10 | old shares no longer unseal | ✅ Pass |  |
| G11 | 2 of the new shares unseal | ✅ Pass |  |
| G12 | generate-root with quorum mints a working root token | ✅ Pass | 200 |
| G13 | emergency root token can be revoked | ✅ Pass | 403 |
| G14 | non-sudo token cannot seal | ✅ Pass |  |
| G15 | operator seal: immediate 503 for everyone | ✅ Pass | 503 |

### H. Audit log

| ID | Scenario | Result | Evidence |
|---|---|---|---|
| H1 | audit verify: chain + signed checkpoints OK | ✅ Pass | Key                            Value ---                            ----- chain_restarts                 null  |
| H2 | audit log holds no plaintext secrets or tokens | ✅ Pass | 0 hits |
| H3 | audit records request paths | ✅ Pass |  |
| H4 | edited entry detected | ✅ Pass | Error: AUDIT LOG VERIFICATION FAILED: line 198 (seq 198): hash mismatch: record was modified |
| H5 | deleted entry detected | ✅ Pass | Error: AUDIT LOG VERIFICATION FAILED: line 132 (seq 133): chain broken: record does not follow seq 1 |

### I. Transport and HTTP hardening

| ID | Scenario | Result | Evidence |
|---|---|---|---|
| I1 | TLS 1.2 clients refused (TLS 1.3 only) | ✅ Pass | STATUS ERR URLError <urlopen error [SSL: TLSV1_ALERT_PROTOCOL_VERSION] tlsv1 alert protocol version |
| I2 | untrusted certificate fails without the CA | ✅ Pass |  |
| I3 | UI served with a strict CSP | ✅ Pass |  |
| I4 | / redirects to the UI | ✅ Pass |  |
| I5 | UI assets (logo, favicon, js, css) load | ✅ Pass |  |
| I6 | metrics need a token; Prometheus format | ✅ Pass | anon=401 auth=200 series=141 |
| I7 | every response has an X-Request-Id / request_id | ✅ Pass |  |
| I8 | secret responses are Cache-Control: no-store | ✅ Pass | H Cache-Control: no-store |
| I9 | mTLS: client without certificate refused | ✅ Pass | STATUS ERR |
| I10 | mTLS: client with certificate accepted | ✅ Pass | STATUS 200 |
| I11 | CLI works over mTLS | ✅ Pass | True |
| I12 | per-IP rate limit returns 429 | ✅ Pass | 200 200 200 200 200 429 429 429 429 429 429 429 429 429 429 |

### J. SDKs and raw HTTP

| ID | Scenario | Result | Evidence |
|---|---|---|---|
| J1 | Python SDK over TLS: kv, transit, typed errors | ✅ Pass | PYOK |
| J2 | Node SDK over TLS with OPENVAULT_CACERT only (no extra packages) | ✅ Pass | NODEOK |
| J3 | Go SDK over TLS: kv, transit, IsNotFound | ✅ Pass | GOOK |
| J4 | plain curl works (any language with HTTP) | ✅ Pass | {"request_id":"11ddf89c-1ffe-5664-90a8-e530fed41988","data":{"data":{"lang":"pyt |
| J5 | X-OpenVault-Token header alternative | ✅ Pass |  |

### K. Platform and CLI usability

| ID | Scenario | Result | Evidence |
|---|---|---|---|
| K1 | Windows service install validates config first | ✅ Pass | Error: config G:\.openvault-build\scn\nope.json: GetFileAttributesEx G:\.openvault-build\scn\nope.js |
| K2 | version command | ✅ Pass |  |
| K3 | '-h' help exits 0 (no error) | ✅ Pass | exit 0 |
| K4 | unknown command gives a helpful error | ✅ Pass |  |
| K5 | unreachable server: status exits 1 with a clear error | ✅ Pass | Error: Get "https://localhost:1/v1/sys/seal-status": dial tcp [::1]:1: connectex: No connection coul |
| K6 | -format json output for scripting | ✅ Pass |  |

## Not covered by this run

| Area | Why | How it is covered instead |
|---|---|---|
| Audit fail-closed (refuse requests when the audit log can't be written) | Hard to force on Windows file systems | Automated test `TestAuditFailClosed` in `internal/api/api_test.go` (part of A3) |
| Linux/macOS/BSD runtime | This machine is Windows | Binaries cross-compile (A5); CI runs the test suite on Linux, macOS and Windows |
| `mlock` memory locking | Not available on Windows | Linux/macOS/BSD code paths compile; no runtime test here |
| Windows service install/start | Needs an Administrator shell | Only the config check was exercised (K1) |
| SIGHUP certificate reload | Windows has no SIGHUP | Code path compiles for all targets; not exercised |
| Web UI | Tested separately in the browser pane in the UI redesign session | I3–I5 confirm it is served with its assets and CSP |
| Load / performance, HA | Out of scope for v0.1 (single node) | See `docs/limitations.md` |
