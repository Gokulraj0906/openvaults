# Configuration

`openvault server -config openvault.json` reads a JSON file. Relative paths in it
resolve against the file's directory. Every setting can also be overridden with
an environment variable, which is handy in containers. Print a starting point
with `openvault server -example-config`.

| JSON key | Env variable | Default | Notes |
|---|---|---|---|
| `listen_address` | `OPENVAULT_LISTEN_ADDRESS` | `0.0.0.0:8200` | |
| `tls.cert_file` / `tls.key_file` | `OPENVAULT_TLS_CERT_FILE` / `OPENVAULT_TLS_KEY_FILE` | | PEM. Reloaded on SIGHUP (`systemctl reload openvault`) |
| `tls.client_ca_file` | `OPENVAULT_TLS_CLIENT_CA_FILE` | | Enables mTLS: client certs are verified when presented |
| `tls.require_client_cert` | | `false` | Reject clients without a valid certificate |
| `tls_disable` | `OPENVAULT_TLS_DISABLE` | `false` | Plain HTTP. Off loopback it needs this explicit setting; use it only behind a TLS proxy on the same host |
| `storage.type` | `OPENVAULT_STORAGE_TYPE` | `file` | `file` (embedded bbolt, crash-safe) or `memory` (tests) |
| `storage.path` | `OPENVAULT_STORAGE_PATH` | `data/openvault.db` | |
| `audit.file` | `OPENVAULT_AUDIT_FILE` | `data/audit.log` | Hash-chained JSON lines, fsynced. The chain resumes after a restart |
| `audit.stdout` | `OPENVAULT_AUDIT_STDOUT` | `false` | For container log collectors |
| `audit.webhook_url` | `OPENVAULT_AUDIT_WEBHOOK_URL` | | POSTs each entry (SIEM) |
| `audit.webhook_auth_header` | `OPENVAULT_AUDIT_WEBHOOK_AUTH_HEADER` | | Sent as `Authorization` |
| `audit.checkpoint_every` | | `100` | Sign a checkpoint every N entries (and every minute) |
| `ui` | `OPENVAULT_UI` | `true` | Web UI at `/ui/` |
| `log_level` / `log_format` | `OPENVAULT_LOG_LEVEL` / `OPENVAULT_LOG_FORMAT` | `info` / `text` | `json` for log pipelines |
| `default_token_ttl` / `max_token_ttl` | `OPENVAULT_DEFAULT_TOKEN_TTL` / `OPENVAULT_MAX_TOKEN_TTL` | `1h` / `768h` | Go durations, plus `d` for days |
| `disable_mlock` | `OPENVAULT_DISABLE_MLOCK` | `false` | Only if swap is off or encrypted |
| `max_request_bytes` | | `1048576` | |
| `rate_limit.per_second` / `.burst` | | `50` / `100` | Per client IP. Logins also lock out after 5 failures |
| `trusted_proxies` | `OPENVAULT_TRUSTED_PROXIES` (comma list) | | CIDRs whose `X-Forwarded-For` is trusted |
| `unauthenticated_metrics` | `OPENVAULT_UNAUTHENTICATED_METRICS` | `false` | Otherwise `/v1/sys/metrics` needs a token |
| `cors_allowed_origins` | `OPENVAULT_CORS_ALLOWED_ORIGINS` (comma list) | | For browser apps on other origins |
| | `OPENVAULT_CONFIG` | | Config file path, instead of `-config` |
| | `OPENVAULT_LOG_FILE` | `%ProgramData%\OpenVault\openvault.log` | Windows service only |

Outside `-dev`, at least one audit sink is required: OpenVault refuses to serve
requests it cannot audit.

## Client environment (CLI and all SDKs)

| Variable | Meaning |
|---|---|
| `OPENVAULT_ADDR` | Server URL, default `http://127.0.0.1:8200` |
| `OPENVAULT_TOKEN` | Token. If unset, the CLI and SDKs read `~/.openvault-token`, written by `openvault login` (`%USERPROFILE%\.openvault-token` on Windows) |
| `OPENVAULT_CACERT` | PEM CA bundle for private CAs |
| `OPENVAULT_CLIENT_CERT` / `OPENVAULT_CLIENT_KEY` | mTLS client certificate |
| `OPENVAULT_SKIP_VERIFY` | `true` disables TLS verification (testing only) |
| `OPENVAULT_FORMAT` | CLI output: `table` or `json` |

## Windows notes

- **Use `127.0.0.1`, not `localhost`, in `OPENVAULT_ADDR`** when the server listens on `127.0.0.1`. Windows resolves `localhost` to IPv6 `::1` first, and some clients (Python's `urllib`, older tools) wait about 2 seconds per connection before falling back. The OpenVault CLI and Go SDK are not affected. Certificates from `openvault tls generate` include `127.0.0.1` and `::1` by default.
- **curl with a private CA**: Windows' built-in curl uses Schannel, which tries to check certificate revocation and fails for a private CA. Add `--ssl-no-revoke`: `curl --ssl-no-revoke --cacert tls/ca.crt https://127.0.0.1:8200/v1/sys/health`.
- **PowerShell scripts**: the default execution policy blocks `scripts\build.ps1`. Run it with `powershell -ExecutionPolicy Bypass -File scripts\build.ps1`.
- **Ctrl+C**: OpenVault exits with code 0. PowerShell may still report the interrupted command as failed; that is PowerShell's bookkeeping, not an error.

## Health and metrics

- `GET /v1/sys/health` returns 200 when unsealed, 503 when sealed and 501 when not initialised. `?ok=true` always returns 200, for liveness probes.
- `GET /v1/sys/metrics` serves Prometheus text format.
- `openvault status` exits 0 when unsealed, 2 when sealed or uninitialised, and 1 when unreachable.
