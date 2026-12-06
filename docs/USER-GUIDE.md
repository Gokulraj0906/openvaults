# OpenVaults user guide

A complete, step-by-step guide to installing and using OpenVaults, from your first
secret to running it in production. Commands are shown for **Windows** (cmd and
PowerShell) and **Linux/macOS** wherever they differ.

**Contents**

1. [What OpenVaults is (the 5 ideas you need)](#1-what-openvaults-is)
2. [Install](#2-install)
3. [Your first 10 minutes (dev mode)](#3-your-first-10-minutes-dev-mode)
4. [The web UI](#4-the-web-ui)
5. [Storing secrets (KV)](#5-storing-secrets-kv)
6. [Using secrets in your applications](#6-using-secrets-in-your-applications)
7. [Encryption as a service (transit)](#7-encryption-as-a-service-transit)
8. [Access control: policies, tokens and AppRole](#8-access-control-policies-tokens-and-approle)
9. [Production setup](#9-production-setup)
10. [Day-to-day operations](#10-day-to-day-operations)
11. [Troubleshooting](#11-troubleshooting)
12. [Command cheat sheet](#12-command-cheat-sheet)
13. [Glossary](#13-glossary)

---

## 1. What OpenVaults is

OpenVaults keeps your passwords, API keys, certificates and encryption keys in one
encrypted place, and hands them out only to the people and programs allowed to
have them. It is one program, `openvault`, that is both the **server** and the
**command-line client**.

Five ideas explain almost everything:

| Idea | What it means for you |
|---|---|
| **Sealed / unsealed** | All data on disk is encrypted. When the server starts it is **sealed**: it can't read anything until it is given its master key. You never type the master key itself. |
| **Unseal shares** | At setup, the master key is split into, for example, 5 **shares**, and any 3 of them can rebuild it. Give each share to a different person, so nobody can open the vault alone. After every restart, 3 people each enter their share (**unsealing**). |
| **Tokens** | Every request carries a **token** (`ovs.…`), like a temporary password. Tokens expire, can be limited to N uses, and can be revoked. Setup gives you one all-powerful **root token**. |
| **Policies** | A policy says which paths a token may read or write, e.g. "read `kv/data/myapp/*`". Anything not allowed is denied. |
| **Engines** | **KV** stores secrets (key/value, with version history). **Transit** encrypts and signs data for your apps without ever giving the key away. |

Every request is also written to a tamper-evident **audit log**.

---

## 2. Install

### Windows

1. Use the ready-built `G:\OPenVault\bin\openvault.exe`, or build it (see [Build from source](#build-from-source)).
2. Make `openvault` work from any folder by adding it to your PATH. Run this **once** in PowerShell (no admin needed):

   ```powershell
   [Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path','User') + ';G:\OPenVault\bin', 'User')
   ```

3. **Close and reopen** your terminal (open windows keep the old PATH), then check:

   ```powershell
   openvault version
   ```

> If you see *"'openvault' is not recognized as an internal or external command"*, the
> PATH step hasn't taken effect: open a new terminal, or use the full path
> `G:\OPenVault\bin\openvault.exe`.

### Linux and macOS

```sh
sudo install -m 0755 openvault /usr/local/bin/
openvault version
```

On macOS, if the binary was downloaded (not built locally), clear the quarantine flag once:
`xattr -d com.apple.quarantine /usr/local/bin/openvault`.

### Build from source

You need Go 1.27.4 or newer (older 1.27.x releases have known security bugs in the standard library; with the default `GOTOOLCHAIN=auto`, Go downloads 1.27.4 for you).

```sh
go build -o bin/openvault ./cmd/openvault          # Linux/macOS
go build -o bin\openvault.exe ./cmd/openvault       # Windows
```

To build for every OS at once: `make release` (Linux/macOS), or on Windows
`powershell -ExecutionPolicy Bypass -File scripts\build.ps1 -Release`. Binaries land in `dist\`.

---

## 3. Your first 10 minutes (dev mode)

Dev mode starts a throwaway server **in memory**, already set up and unsealed. It is
perfect for learning. Everything is lost when you stop it, and it must never be
used for real secrets.

### Step 1: start the server

Open a terminal and run:

```powershell
openvault server -dev
```

It prints something like:

```
    Address:     http://127.0.0.1:8200
    Web UI:      http://127.0.0.1:8200/ui/
    Root token:  ovs.AbC123…

    Use it from a shell:
      bash/zsh:    export OPENVAULT_ADDR='http://127.0.0.1:8200' OPENVAULT_TOKEN='ovs.AbC123…'
      PowerShell:  $env:OPENVAULT_ADDR='http://127.0.0.1:8200'; $env:OPENVAULT_TOKEN='ovs.AbC123…'
      cmd.exe:     set OPENVAULT_ADDR=http://127.0.0.1:8200& set OPENVAULT_TOKEN=ovs.AbC123…
```

**Leave this window open.** The server runs until you press Ctrl+C. The root token
changes every time dev mode starts.

### Step 2: connect a second terminal

Open a **second** terminal and paste the line for your shell from the output above
(PowerShell, cmd or bash). That tells the `openvault` client where the server is and
which token to use. These settings last only for that terminal window.

Check the connection:

```powershell
openvault status
```

You should see `sealed  false`.

### Step 3: store and read a secret

```powershell
openvault kv put myapp/database username=app password=s3cret host=db.local
openvault kv get myapp/database
openvault kv get -field password myapp/database
```

### Step 4: change it and look at the history

```powershell
openvault kv put myapp/database username=app password=n3w-s3cret host=db.local
openvault kv get -version 1 myapp/database
openvault kv metadata get myapp/database
```

Every save creates a new version; old versions stay readable until you delete them.

### Step 5: give the secret to a program

```powershell
openvault run -secret myapp/database -- python -c "import os; print(os.environ['PASSWORD'])"
```

`run` starts the program with each field as an environment variable (`username` →
`USERNAME`, `password` → `PASSWORD`, and so on). The program needs no SDK and no code
changes. See [section 6](#6-using-secrets-in-your-applications).

### Step 6: encrypt something

```powershell
openvault transit create orders
openvault transit encrypt orders "4111 1111 1111 1111"
```

You get back `ov:v1:…`. Store that in your database instead of the card number. Decrypt it with:

```powershell
openvault transit decrypt orders ov:v1:PASTE-THE-CIPHERTEXT-HERE
```

### Step 7: look at the web UI

Open http://127.0.0.1:8200/ui/ and sign in with the root token.

---

## 4. The web UI

Open `http(s)://<server>:8200/ui/` in any browser.

| Screen | What you can do |
|---|---|
| **Setup** (first run only) | Choose shares and threshold, initialise, then copy or download the shares and root token. Tick "I have stored them safely" to continue. |
| **Unseal** | Paste shares one at a time. The bar shows progress (for example 2 of 3). |
| **Sign in** | Paste a token, or use an AppRole role ID and secret ID. The token is kept only in that browser tab. |
| **01 Secrets** | Browse folders, filter with `/`, create, edit, save (Ctrl+S) and delete secrets. Values are hidden until you click **Show**, and **Copy** copies one. Use the **Version** list to see or restore older versions, **Copy as .env** for your local dev setup, and **Use this secret from code** for ready-made snippets. |
| **02 Encryption** | Create keys and try encrypt, decrypt, rewrap, data key, HMAC, sign and verify. |
| **03 Policies** | Write policies with live checking and a readable preview of the rules. |
| **04 Access** | See your token, renew it, create tokens for apps, and **Seal vault now** in an emergency. |

The UI follows your system's light or dark theme and works on phones.

---

## 5. Storing secrets (KV)

Secrets live at **paths** like `myapp/production/database`. A path holds one or
more **fields** (`username`, `password`, …). Folders are created automatically.

### Write

```sh
openvault kv put myapp/prod/db username=app password=s3cret
openvault kv put myapp/prod/tls cert=@server.crt key=@server.key    # value from a file
openvault kv put myapp/prod/db -json secret.json                     # whole secret from JSON
echo s3cret | openvault kv put myapp/prod/db password=-              # value from stdin (no shell history)
```

`put` **replaces** the whole secret (all fields). To change just one field, use `patch`:

```sh
openvault kv patch myapp/prod/db password=rotated
```

### Read

```sh
openvault kv get myapp/prod/db                    # all fields
openvault kv get -field password myapp/prod/db    # one field, raw (good for scripts)
openvault kv get -version 2 myapp/prod/db         # an older version
openvault kv get -format json myapp/prod/db       # JSON for scripts
openvault kv list myapp/                          # folders end with /
```

### Prevent accidental overwrites (check-and-set)

```sh
openvault kv put -cas 0 myapp/prod/db password=x      # only if it does NOT exist yet
openvault kv put -cas 3 myapp/prod/db password=x      # only if the current version is 3
```

If someone else changed it in the meantime, the write is refused instead of silently
overwriting their change.

### Delete, restore, destroy

| Command | Effect | Undo? |
|---|---|---|
| `openvault kv delete myapp/prod/db` | Hides the latest version | Yes: `kv undelete -versions N` |
| `openvault kv delete -versions 1,2 myapp/prod/db` | Hides specific versions | Yes |
| `openvault kv undelete -versions 3 myapp/prod/db` | Restores them | |
| `openvault kv destroy -versions 1 myapp/prod/db` | **Permanently** wipes those versions | **No** |
| `openvault kv metadata delete myapp/prod/db` | Removes the secret and all its history | **No** |

### Settings per secret

```sh
openvault kv metadata put myapp/prod/db -max-versions 5 -custom owner=payments-team
openvault kv metadata get myapp/prod/db
```

`-max-versions` keeps only the newest N versions. `-cas-required true` forces every write to use `-cas`.

---

## 6. Using secrets in your applications

Pick whichever fits. All of them use the same two settings:

| Setting | Meaning |
|---|---|
| `OPENVAULT_ADDR` | Server address, e.g. `https://vault.example.com:8200` |
| `OPENVAULT_TOKEN` | The app's token. If unset, the token saved by `openvault login` is used |
| `OPENVAULT_CACERT` | Path to `ca.crt` if you use your own certificates |

### Option A: `openvault run` (any language, zero code changes)

```sh
openvault run -secret myapp/prod/db -- node server.js
openvault run -secret myapp/prod/db -secret myapp/prod/stripe -- python app.py
openvault run -env DATABASE_URL=myapp/prod/db#url -env STRIPE_KEY=myapp/prod/stripe#key -- java -jar app.jar
openvault run -secret shared/aws -prefix AWS_ -- ./deploy.sh
openvault run -clean-env -secret myapp/prod/db -- ./app        # child gets ONLY PATH + the secrets
```

- With `-secret`, each field becomes an upper-case variable (`api_key` → `API_KEY`).
- `-env NAME=path#field` picks one field and chooses its name.
- The program never sees your vault token, and its exit code is passed through.
- If a secret can't be read, the program is not started.

### Option B: export to a file or your shell

```sh
openvault kv export -as dotenv myapp/dev > .env           # for docker compose, dotenv libraries
openvault kv export -as env myapp/dev                      # export LINES for bash/zsh
openvault kv export -as json myapp/dev
```

```powershell
openvault kv export -as powershell myapp/dev | Invoke-Expression   # PowerShell: sets $env:...
```

```
openvault kv export -as cmd myapp/dev > env.cmd
env.cmd
```

(The last two lines are for cmd.exe: the file contains `set "NAME=value"` lines.)

Exported files contain secrets in plain text, so don't commit them and delete them when you're done.

### Option C: the SDKs

**Python** (no dependencies): `pip install G:\OPenVault\sdk\python`

```python
from openvault import Client, NotFound

vault = Client.from_env()                      # reads OPENVAULT_ADDR / _TOKEN / _CACERT
db = vault.kv_get("myapp/prod/db")
print(db["password"])

vault.kv_put("myapp/prod/db", {"username": "app", "password": "new"})
ct = vault.encrypt("orders", "4111 1111 1111 1111", context="order-42")
plain = vault.decrypt("orders", ct, context="order-42")      # b"4111 1111 1111 1111"

vault = Client.from_env(cache_ttl=60)          # cache reads; keep serving them if the vault is down
```

**Node.js / TypeScript** (Node 18+, no dependencies): `npm install G:\OPenVault\sdk\node`

```js
const { Client } = require("openvault");
const vault = Client.fromEnv();
const { password } = await vault.kvGet("myapp/prod/db");
const ct = await vault.encrypt("orders", "4111 1111 1111 1111", "order-42");
```

**Go**

```go
import "github.com/gokulraj0906/openvaults/pkg/client"

c, _ := client.FromEnv()
db, _ := c.KVGet(ctx, "myapp/prod/db")
ct, _ := c.Encrypt(ctx, "orders", []byte("4111"), []byte("order-42"))
```

### Option D: plain HTTP (Java, C#, PHP, Ruby, Rust, …)

Every feature is a JSON HTTP call. Send the token in the `Authorization: Bearer` header.

```sh
curl -H "Authorization: Bearer $OPENVAULT_TOKEN" $OPENVAULT_ADDR/v1/kv/data/myapp/prod/db
```

```powershell
Invoke-RestMethod -Headers @{Authorization="Bearer $env:OPENVAULT_TOKEN"} "$env:OPENVAULT_ADDR/v1/kv/data/myapp/prod/db"
```

The response looks like `{"request_id": "…", "data": {"data": {...fields...}, "metadata": {...}}}`.
The full API is described in [api/openapi.yaml](../api/openapi.yaml). Feed it to
`openapi-generator` to generate a typed client for your language.

> **Windows curl + your own CA:** add `--ssl-no-revoke`, e.g.
> `curl --ssl-no-revoke --cacert ca.crt https://127.0.0.1:8200/v1/sys/health`.

---

## 7. Encryption as a service (transit)

Transit lets your apps encrypt data **without ever holding the key**. The app sends
plaintext and gets back ciphertext to store in its own database. Even a full
database leak exposes nothing without access to OpenVaults.

### Key types

| Type | Use |
|---|---|
| `aes256-gcm` (default) | Encrypt and decrypt, data keys, HMAC |
| `ed25519`, `ecdsa-p256` | Digital signatures |
| `ml-dsa-65` | Post-quantum signatures |
| `hybrid-ed25519-ml-dsa-65` | Classic + post-quantum together (safe even if either is broken) |

### Encrypt and decrypt

```sh
openvault transit create orders
openvault transit encrypt orders "4111 1111 1111 1111"
openvault transit encrypt -context order-42 orders "4111 1111 1111 1111"     # bind to a record
openvault transit decrypt -context order-42 orders ov:v1:…
openvault transit encrypt orders @photo.jpg                                    # a file
```

**Use `-context`** (for example the record ID). The same context is required to
decrypt, so ciphertext copied onto another record won't decrypt.

### Large data: envelope encryption with data keys

For big files, ask for a data key, encrypt locally, and store the wrapped key next to the data:

```sh
openvault transit datakey orders
```

This returns `plaintext` (use it in memory to encrypt, then throw it away) and
`ciphertext` (store it next to your data). Later, `transit decrypt` the stored
ciphertext to get the data key back.

### Signatures

```sh
openvault transit create -type hybrid-ed25519-ml-dsa-65 releases
openvault transit sign releases @app-1.4.0.zip
openvault transit verify releases ov:v1:SIGNATURE @app-1.4.0.zip       # valid: true / false
```

### HMAC (tamper-proof checksums, tokenisation)

```sh
openvault transit hmac orders "customer-42"
openvault transit verify -hmac orders HMAC-VALUE "customer-42"
```

### Rotating keys

```sh
openvault transit rotate orders                               # new version; old ciphertext still decrypts
openvault transit rewrap orders ov:v1:…                       # re-encrypt old data under the newest version (add -context if you used one)
openvault transit config orders -min-decryption-version 2    # refuse anything older than v2
openvault transit config orders -auto-rotate 720h             # rotate automatically every 30 days
openvault transit info orders
```

A key can't be deleted by accident. Deleting needs an explicit
`transit config KEY -deletion-allowed true` first.

---

## 8. Access control: policies, tokens and AppRole

**Never give the root token to an application.** Create a policy and a token (or an
AppRole) for each app, with only the access it needs.

### Step 1: write a policy

Create `myapp-read.json`:

```json
{
  "rules": [
    { "path": "kv/data/myapp/prod/*",     "capabilities": ["read"] },
    { "path": "kv/metadata/myapp/prod/*", "capabilities": ["list"] },
    { "path": "transit/encrypt/orders",   "capabilities": ["update"] },
    { "path": "transit/decrypt/orders",   "capabilities": ["update"] },
    { "path": "kv/data/myapp/prod/root-credentials", "capabilities": ["deny"] }
  ]
}
```

```sh
openvault policy write myapp-read myapp-read.json
openvault policy list
openvault policy read myapp-read
```

**Policy rules:**

- **Capabilities:** `read`, `create`, `update`, `delete`, `list`, `sudo`, `deny`.
- **Patterns:** `*` at the end matches everything below (`kv/data/myapp/*`); `+` matches exactly one segment (`kv/data/+/config`).
- **Deny wins**, and anything not listed is denied.
- **Path cheat sheet:**
  - read a secret: `kv/data/<path>`
  - list secrets: `kv/metadata/<path>`
  - encrypt: `transit/encrypt/<key>`
  - decrypt: `transit/decrypt/<key>`
  - sign: `transit/sign/<key>`
- **Checking access:** `openvault token capabilities kv/data/myapp/prod/db` shows what your current token may do on a path.

### Step 2a: give a person or a CI job a token

```sh
openvault token create -policy myapp-read -ttl 8h -display-name ci-deploy
openvault token create -policy myapp-read -num-uses 1 -field client_token     # single-use, prints just the token
```

| Command | Purpose |
|---|---|
| `openvault login` | Type a token and save it, so you don't have to set `OPENVAULT_TOKEN` |
| `openvault token lookup` | Show your token (policies, expiry) |
| `openvault token renew` | Extend it (tokens with a TTL only; the root token never expires, so it can't be renewed) |
| `openvault token revoke TOKEN` | Revoke it **and every token it created** |
| `openvault token revoke -accessor ACCESSOR` | Revoke when you only know the accessor (shown in the audit log) |

### Step 2b: give a machine an AppRole (recommended for servers)

AppRole splits the login into two halves that are delivered separately:

```sh
openvault approle write myapp -policy myapp-read -token-ttl 1h -secret-id-ttl 24h -secret-id-num-uses 1 -bound-cidr 10.0.0.0/8
openvault approle role-id myapp        # not secret: bake it into the app's config or image
openvault approle secret-id myapp      # secret: deliver it at deploy time (CI variable, orchestrator secret)
```

On the machine:

```sh
openvault login -method approle -role-id ROLE_ID -secret-id SECRET_ID
```

Or in code: `vault.approle_login(role_id, secret_id)` (Python) or
`await vault.approleLogin(roleId, secretId)` (Node). `-bound-cidr` refuses logins from
anywhere else, and a single-use secret ID can't be replayed.

### Step 3: retire the root token

Once you have admin tokens with proper policies:

```sh
openvault token revoke -self
```

If you ever need root again, the share holders can create a new one (see
[Lost the root token](#lost-access--root-token-revoked)).

---

## 9. Production setup

### Step 1: TLS certificates

No openssl needed:

```sh
openvault tls generate -dir tls -hosts vault.example.com,10.0.0.5,127.0.0.1
```

| File | What to do with it |
|---|---|
| `ca.crt` | Give to every client (`OPENVAULT_CACERT`) |
| `ca.key` | Keep offline. Needed only to issue more certificates |
| `server.crt` / `server.key` | Used by the server |
| `-client NAME` | Also issues `client.crt` / `client.key` for mutual TLS |

For a public name you can use your company PKI or Let's Encrypt instead, via [deploy/Caddyfile](../deploy/Caddyfile).

### Step 2: config file

```sh
openvault server -example-config > openvault.json
```

Edit at least the certificate paths, `storage.path` and `audit.file`. Every setting is
explained in [configuration.md](configuration.md).

### Step 3: start the server

```sh
openvault server -config openvault.json
```

Or install it as a service so it starts at boot:

| OS | How |
|---|---|
| **Windows** | In an **Administrator** PowerShell: `openvault service install -config C:\ProgramData\OpenVault\openvault.json`, then `openvault service start`. Logs: `C:\ProgramData\OpenVault\openvault.log` |
| **Linux** | Follow the steps at the top of [deploy/systemd/openvault.service](../deploy/systemd/openvault.service) |
| **macOS** | Follow [deploy/launchd/com.openvault.server.plist](../deploy/launchd/com.openvault.server.plist) |
| **Docker** | Follow [deploy/docker/docker-compose.yml](../deploy/docker/docker-compose.yml) |

### Step 4: initialise (once, ever)

```powershell
$env:OPENVAULT_ADDR='https://127.0.0.1:8200'; $env:OPENVAULT_CACERT='C:\path\to\tls\ca.crt'
openvault operator init -shares 5 -threshold 3
```

This prints **5 unseal shares and the root token exactly once**. Before you close the window:

- Give each share to a different trusted person, or keep each in a different safe place (password manager, sealed envelope in a safe, hardware key).
- Never store all the shares together, or in the same place as backups.
- If you lose more than 2 of the 5, the data **cannot be recovered by anyone**.

You can also do this step in the web UI, which adds a **Download as .txt** button and a confirmation tick-box.

### Step 5: unseal

```powershell
openvault operator unseal       # holder 1 (it asks for the share; nothing is echoed)
openvault operator unseal       # holder 2
openvault operator unseal       # holder 3, now unsealed
```

Repeat this after **every** restart. It is deliberate: a stolen server or disk is useless.

### Step 6: set up access, then revoke root

```sh
openvault login                                    # paste the root token
openvault policy write admins admins.json
openvault token create -policy admins -ttl 768h -display-name alice
openvault approle write myapp -policy myapp-read
openvault token revoke -self                       # retire root
```

### Production checklist

- [ ] TLS on (the server refuses plain HTTP off loopback unless you insist).
- [ ] Shares held by different people. Threshold ≥ 2.
- [ ] Root token revoked after setup.
- [ ] Each app has its own policy + AppRole or token; no shared tokens.
- [ ] The audit log is shipped off the host (`audit.webhook_url`), and its public key is pinned.
- [ ] Backups scheduled and a restore tested (see [section 10](#10-day-to-day-operations)).
- [ ] Linux: run as the systemd service (memory locking and sandboxing included).
- [ ] Monitoring: alert when `/v1/sys/health` isn't 200 (sealed = 503).

---

## 10. Day-to-day operations

| Task | Command |
|---|---|
| Is it up and unsealed? | `openvault status` (exit code 0 = unsealed, 2 = sealed, 1 = unreachable) |
| After a restart | Share holders run `openvault operator unseal` |
| Emergency lock | `openvault operator seal`: everyone loses access at once |
| Backup | `openvault operator backup openvault-2026-12-06.snap` (needs file storage, so not in dev mode) |
| Restore | Stop the server, replace the file at `storage.path` with the snapshot, start, unseal with the shares that were valid **when the backup was taken** |
| Verify the audit log | `openvault audit verify -fetch-key audit.log` |
| See key versions | `openvault operator key-status` |
| Rotate the master key hierarchy | `openvault operator rotate kek`, `openvault operator rotate namespace kv` |
| Replace all unseal shares | `openvault operator rekey -init -shares 5 -threshold 3`, then holders submit with `-nonce` |
| Renew TLS certificate (Linux) | Replace the files, then `systemctl reload openvault`, with no unseal needed |
| Metrics | `GET /v1/sys/metrics` (Prometheus format, needs a token) |

#### Lost access / root token revoked

```sh
openvault operator generate-root            # first share holder; prints a nonce
openvault operator generate-root -nonce N   # the other holders
```

Use the new root token to fix access, then revoke it again.

Detailed procedures (leaked token, lost share, compromised server, moving machines)
are in [runbooks.md](runbooks.md).

---

## 11. Troubleshooting

| You see | Why | Fix |
|---|---|---|
| `'openvault' is not recognized as an internal or external command` | The `bin` folder isn't on PATH | See [Install → Windows](#windows); open a **new** terminal afterwards, or use `G:\OPenVault\bin\openvault.exe` |
| `connection refused` / `No connection could be made` | The server isn't running, or `OPENVAULT_ADDR` points elsewhere | Start the server; check `echo %OPENVAULT_ADDR%` (cmd) or `$env:OPENVAULT_ADDR` (PowerShell) |
| `vault is sealed` (HTTP 503) | It restarted | Unseal with 3 shares |
| `permission denied` (403) | Token missing, expired, revoked, or the policy doesn't allow that path | `openvault token lookup`; `openvault token capabilities <path>` |
| Dev-mode token stopped working | Dev mode makes a new root token every start and forgets all data | Copy the new token from the server window |
| `too many failed authentication attempts` (429) | 5+ wrong logins or unseal shares from your IP | Wait (starts at 2 seconds and doubles each time, up to 15 minutes) |
| `rate limit exceeded` (429) | Too many requests per second from one IP | Slow down, or raise `rate_limit` in the config |
| `check-and-set parameter did not match` | Someone else saved a newer version | Read again, then retry with the new `-cas` number |
| `certificate signed by unknown authority` / `CERTIFICATE_VERIFY_FAILED` | The client doesn't trust your CA | Set `OPENVAULT_CACERT=path\to\ca.crt` |
| curl on Windows: `CRYPT_E_NO_REVOCATION_CHECK` | Schannel can't check revocation for a private CA | Add `--ssl-no-revoke` |
| Every request from Python takes about 2 s | `localhost` tries IPv6 first on Windows | Use `127.0.0.1` in `OPENVAULT_ADDR` |
| `running scripts is disabled on this system` | PowerShell execution policy | `powershell -ExecutionPolicy Bypass -File scripts\build.ps1` |
| PowerShell says the server "failed" after Ctrl+C | PowerShell marks interrupted programs as failed | Normal. OpenVaults exits with code 0 |
| `could not lock memory` warning | No permission to mlock (Linux/macOS), or Windows | Linux: use the systemd unit (`LimitMEMLOCK=infinity`). Windows: use BitLocker. Or set `disable_mlock` if swap is encrypted |
| Server won't start: "no audit sink" | Production mode requires an audit log | Set `audit.file` (or `stdout` / `webhook_url`) |
| Server won't start: plaintext on a public address | TLS is required off loopback | Configure `tls.cert_file` / `tls.key_file` |

Add `-format json` to any command to see the full raw response. Every error includes
a request ID that you can find in the server log and the audit log.

---

## 12. Command cheat sheet

```text
SERVER         openvault server -dev | -config FILE | -example-config
               openvault tls generate -dir tls -hosts NAMES [-client NAME]
               openvault service install|start|stop|uninstall        (Windows)

STATUS         openvault status | version | help | <command> -h

SETUP          openvault operator init -shares 5 -threshold 3
               openvault operator unseal [-reset] [SHARE]
               openvault operator seal

SECRETS        openvault kv put|patch PATH k=v [k=@file] [k=-] [-cas N] [-json FILE]
               openvault kv get PATH [-field F] [-version N]
               openvault kv list [PREFIX]
               openvault kv delete|undelete|destroy PATH [-versions 1,2]
               openvault kv metadata get|put|delete PATH
               openvault kv export -as dotenv|env|powershell|cmd|json PATH
               openvault run [-secret PATH]... [-env NAME=PATH#field]... [-prefix P] [-clean-env] -- CMD

ENCRYPTION     openvault transit create [-type T] KEY | list | info KEY | rotate KEY | delete KEY
               openvault transit config KEY [-min-decryption-version N] [-auto-rotate 720h] [-deletion-allowed true]
               openvault transit encrypt|decrypt|rewrap [-context C] KEY DATA
               openvault transit datakey [-bits 256] [-wrapped-only] KEY
               openvault transit sign KEY DATA | verify [-hmac] KEY SIG DATA | hmac KEY DATA

ACCESS         openvault login [TOKEN | -method approle -role-id ID -secret-id ID]
               openvault token create [-policy P]... [-ttl 1h] [-num-uses N] [-field client_token]
               openvault token lookup | renew | revoke [TOKEN | -self | -accessor A] | capabilities PATH
               openvault policy list | read NAME | write NAME FILE | delete NAME
               openvault approle write NAME [-policy P] ... | role-id NAME | secret-id NAME | list | delete NAME

OPERATIONS     openvault operator backup FILE | key-status | rotate kek | rotate namespace NS
               openvault operator rekey ... | generate-root ...
               openvault audit verify [-fetch-key | -public-key KEY] FILE
               openvault api METHOD PATH [JSON]           (call any endpoint)

COMMON FLAGS   -addr URL  -token T  -ca-cert FILE  -client-cert FILE  -client-key FILE  -format table|json
```

---

## 13. Glossary

| Term | Meaning |
|---|---|
| **Accessor** | A public ID for a token. It can look up or revoke the token but can't be used *as* the token. Shown in audit logs. |
| **AppRole** | Login method for machines: a role ID (not secret) + a secret ID (secret, short-lived). |
| **Audit log** | An append-only, hash-chained, signed record of every request. |
| **Barrier** | The encryption layer every piece of stored data passes through. |
| **CAS (check-and-set)** | "Only save if the current version is N", which prevents lost updates. |
| **Context** | Extra data bound to a transit ciphertext. It must match when decrypting. |
| **Data key** | A one-off key from transit for encrypting large data locally (envelope encryption). |
| **Dev mode** | Throwaway in-memory server for learning and testing. Never for real secrets. |
| **KEK** | Key-encryption key: the middle of the key hierarchy, rotatable. |
| **mTLS** | Mutual TLS: clients must also present a certificate. |
| **Policy** | Rules saying which paths a token may access and how. |
| **Rekey** | Replace all unseal shares (e.g. when a holder leaves). |
| **Root token** | Unlimited-power token from setup. Revoke it after creating admins. |
| **Seal / unseal** | Locked (keys wiped from memory) / unlocked (master key rebuilt from shares). |
| **Share / threshold** | One piece of the master key / how many pieces are needed. |
| **Token** | The credential sent with every request (`ovs.…`). |
| **Transit** | The encryption-as-a-service engine. Keys never leave the server. |
| **TTL** | Time to live: how long a token or secret ID stays valid. |
