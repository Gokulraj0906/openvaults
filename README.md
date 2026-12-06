<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-light.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-dark.png">
    <img alt="OpenVaults" src="docs/assets/logo-dark.png" width="420">
  </picture>
</p>

<p align="center"><b>Secrets and keys, self-hosted.</b><br>
One binary · any language · Linux, macOS, Windows, BSD</p>

---

# OpenVault

A self-hosted secrets manager and key management service in a single
dependency-free binary. It covers the ground of HashiCorp Vault's core and AWS
KMS for a team that wants to own its keys:

- **Secrets (KV v2)**: versioned key/value secrets with check-and-set, soft delete, undelete and destroy.
- **Encryption as a service (transit)**: encrypt, decrypt, rewrap, data keys (envelope encryption), HMAC and signatures. Keys never leave the server.
- **Post-quantum ready**: ML-DSA-65 and hybrid Ed25519 + ML-DSA-65 signing keys, and TLS 1.3 with the hybrid X25519MLKEM768 key exchange.
- **Seal and barrier**: everything at rest is AES-256-GCM under a key hierarchy (unseal key → KEK → namespace keys → per-record DEKs). Shamir unseal shares let no single person hold the master key.
- **Access control**: tokens (TTL, use limits, cascading revocation), AppRole for machines, path-based deny-by-default policies.
- **Tamper-evident audit**: every request is hash-chained and periodically signed with a hybrid key. If the audit log can't be written, the request fails.
- **Any language**: a plain HTTP+JSON API ([OpenAPI spec](api/openapi.yaml)), zero-dependency SDKs for [Go](pkg/client), [Python](sdk/python) and [Node.js/TypeScript](sdk/node), and `openvault run`, which injects secrets as environment variables into **any** program with no code changes.
- **Any OS**: static binaries for Linux, macOS, Windows and the BSDs (amd64/arm64/arm/riscv64). Ships as a native Windows service, a hardened systemd unit, a launchd daemon, and a distroless container.
- **Web UI**, Prometheus metrics, per-IP rate limiting and login lockout.

> Status: v0.1, single node. Read [docs/limitations.md](docs/limitations.md) before running it in production.

---

## Quick start (2 minutes, any OS)

```sh
# build (Go 1.27.4+), or download a release binary
go build -o bin/openvault ./cmd/openvault       # Windows: go build -o bin\openvault.exe ./cmd/openvault

# throwaway dev server: in memory, already unsealed, prints a root token
./bin/openvault server -dev
```

The dev server prints the exports for your shell, for example:

| Shell | Command |
|---|---|
| bash / zsh | `export OPENVAULT_ADDR=http://127.0.0.1:8200 OPENVAULT_TOKEN=ovs.…` |
| PowerShell | `$env:OPENVAULT_ADDR='http://127.0.0.1:8200'; $env:OPENVAULT_TOKEN='ovs.…'` |
| cmd.exe | `set OPENVAULT_ADDR=http://127.0.0.1:8200` and `set OPENVAULT_TOKEN=ovs.…` |

```sh
openvault kv put myapp/prod db_url=postgres://app:s3cret@db/app api_key=abc123
openvault kv get myapp/prod
openvault kv get -field api_key myapp/prod

openvault run -secret myapp/prod -- node server.js     # any program, any language
openvault kv export -as dotenv myapp/prod > .env        # or: -as powershell | cmd | env | json

openvault transit create orders
openvault transit encrypt orders "4111-1111-1111-1111"  # -> ov:v1:...
```

Open the web UI at http://127.0.0.1:8200/ui/.

## Production setup

```sh
# 1. TLS certificates (no openssl needed; or bring your own / use deploy/Caddyfile)
openvault tls generate -dir tls -hosts vault.example.com,10.0.0.5

# 2. Config
openvault server -example-config > openvault.json     # edit paths; see docs/configuration.md

# 3. Start the server. It starts sealed.
openvault server -config openvault.json

# 4. Initialise ONCE. Prints 5 unseal shares + a root token, never again.
export OPENVAULT_ADDR=https://vault.example.com:8200 OPENVAULT_CACERT=tls/ca.crt
openvault operator init -shares 5 -threshold 3

# 5. Unseal: 3 different key holders each run this (after every restart too)
openvault operator unseal

# 6. Log in with the root token, create policies, AppRoles and admin tokens, then revoke root
openvault login
```

Service files for each OS:

| OS | How |
|---|---|
| Linux | [deploy/systemd/openvault.service](deploy/systemd/openvault.service): sandboxed, mlock enabled, `systemctl reload` reloads the TLS cert |
| macOS | [deploy/launchd/com.openvault.server.plist](deploy/launchd/com.openvault.server.plist) |
| Windows | `openvault service install -config C:\ProgramData\OpenVault\openvault.json`, then `openvault service start` (Administrator shell). Logs go to `C:\ProgramData\OpenVault\openvault.log` |
| Docker | [deploy/docker/docker-compose.yml](deploy/docker/docker-compose.yml): distroless, non-root, read-only root filesystem |
| FreeBSD/OpenBSD | run `openvault server -config …` from an rc.d script |

Day-2 operations (reboots, lost shares, leaked tokens, backups, rotation) are in [docs/runbooks.md](docs/runbooks.md).

## Using it from your language

**No SDK at all: `openvault run`.** The secret never touches disk or shell history, and the child process never sees your vault token. With `-secret`, field names become upper-case variables (`db_url` → `DB_URL`). With `-env`, you choose the name.

```sh
openvault run -secret myapp/prod -- python app.py
openvault run -env DATABASE_URL=myapp/prod#db_url -env STRIPE_KEY=payments#key -- java -jar app.jar
openvault run -secret shared/aws -prefix AWS_ -clean-env -- ./deploy.sh
```

**HTTP (curl, or any language with an HTTP client).** Send the token as `Authorization: Bearer <token>` or `X-OpenVault-Token`. Responses look like `{"request_id": "...", "data": {...}}`. Errors look like `{"request_id": "...", "errors": ["..."]}`.

```sh
curl -s -H "Authorization: Bearer $OPENVAULT_TOKEN" $OPENVAULT_ADDR/v1/kv/data/myapp/prod
curl -s -H "Authorization: Bearer $OPENVAULT_TOKEN" -X PUT $OPENVAULT_ADDR/v1/kv/data/myapp/prod \
     -d '{"data": {"db_url": "postgres://..."}}'
curl -s -H "Authorization: Bearer $OPENVAULT_TOKEN" -X POST $OPENVAULT_ADDR/v1/transit/encrypt/orders \
     -d "{\"plaintext\": \"$(printf 'secret' | base64)\"}"
```

Generate a client for Java, C#, Rust, PHP, Ruby, Kotlin, Swift, etc. from the spec:
`openapi-generator-cli generate -i api/openapi.yaml -g <language> -o client/`.

**Go**

```go
c, _ := client.FromEnv()
db, _ := c.KVGet(ctx, "myapp/prod")
ct, _ := c.Encrypt(ctx, "orders", []byte("4111"), nil)
```

**Python** (standard library only): `pip install ./sdk/python`

```python
vault = openvault.Client.from_env()
password = vault.kv_get("myapp/prod")["db_url"]
```

**Node.js / TypeScript** (no dependencies, Node 18+)

```js
const vault = Client.fromEnv();
const { db_url } = await vault.kvGet("myapp/prod");
```

Every SDK reads `OPENVAULT_ADDR`, `OPENVAULT_TOKEN` (falling back to the token saved by `openvault login`), `OPENVAULT_CACERT`, `OPENVAULT_CLIENT_CERT/KEY`. They retry only idempotent requests, and can keep serving cached secrets for 24h if the vault is unreachable (`cache_ttl` / `cacheTtlMs`).

## Machines: AppRole

```sh
cat > app-read.json <<'EOF'
{"rules": [{"path": "kv/data/myapp/*", "capabilities": ["read"]},
           {"path": "transit/encrypt/orders", "capabilities": ["update"]}]}
EOF
openvault policy write app-read app-read.json
openvault approle write myapp -policy app-read -token-ttl 1h -secret-id-ttl 24h -bound-cidr 10.0.0.0/8
openvault approle role-id myapp        # bake into the deployment (not secret)
openvault approle secret-id myapp      # deliver at deploy time (secret, short-lived)

# on the machine:
openvault login -method approle -role-id $ROLE_ID -secret-id $SECRET_ID
```

Policies are path patterns with capabilities `read, create, update, delete, list, sudo, deny`. `*` at the end matches a prefix, `+` matches one path segment, deny always wins, and anything not granted is denied.

## Build from source

```sh
make            # vet + test + build
make release    # every OS/arch into dist/ with SHA256SUMS

# Windows without make (PowerShell blocks unsigned scripts by default, hence -ExecutionPolicy Bypass):
powershell -ExecutionPolicy Bypass -File scripts\build.ps1 -Test
powershell -ExecutionPolicy Bypass -File scripts\build.ps1 -Release
make docker
```

Pure Go, `CGO_ENABLED=0`. Its only dependencies are the standard library, `go.etcd.io/bbolt` and `golang.org/x/sys`.

## Documentation

- **[docs/USER-GUIDE.md](docs/USER-GUIDE.md): start here.** A step-by-step guide from install to production, with troubleshooting
- [docs/configuration.md](docs/configuration.md): every setting and environment variable
- [docs/runbooks.md](docs/runbooks.md): operating procedures
- [docs/security.md](docs/security.md): threat model and cryptographic design
- [docs/limitations.md](docs/limitations.md): what v0.1 does not do yet
- [docs/TEST-REPORT.md](docs/TEST-REPORT.md): end-to-end test report (133 scenarios; rerun with `bash scripts/test/scenarios.sh`)
- [api/openapi.yaml](api/openapi.yaml): HTTP API reference
- [SECURITY.md](SECURITY.md): reporting vulnerabilities
