# Security design and threat model

## What OpenVault protects against

| Threat | Mitigation |
|---|---|
| Stolen disk, backup or snapshot | Everything is AES-256-GCM under the barrier. The master (unseal) key is never written to disk: it exists only as Shamir shares held by people |
| One rogue administrator | It takes *threshold* shares to unseal, rekey or mint a root token. Policies are deny-by-default, and every request is audited |
| Ciphertext moved or swapped between records | Each record's AAD binds its namespace and path. Each record has its own data key |
| Tampering with the audit log | A SHA-256 hash chain plus periodic hybrid (Ed25519 + ML-DSA-65) signed checkpoints. `openvault audit verify` detects edits, deletions and reordering |
| Actions that escape the audit log | Fail-closed: if the request can't be audited it is refused (503). If the response can't be audited it is withheld (500) |
| Stolen token | Only SHA-256 hashes are stored. Tokens carry TTLs, use limits, CIDR binding and cascading revocation |
| Brute force or DoS from one client | Per-IP rate limits, login lockout after 5 failures, request size limits, timeouts |
| Network eavesdropping, including "harvest now, decrypt later" | TLS 1.3 only, with the hybrid X25519MLKEM768 key exchange negotiated by default. Optional mTLS. Plaintext HTTP is refused off loopback |
| Keys swapped to disk or in core dumps | mlockall and RLIMIT_CORE=0 on Linux, macOS and the BSDs. Keys are zeroed on seal |
| Future quantum attacks on signatures | ML-DSA-65 and hybrid transit keys. Audit checkpoints are hybrid-signed |
| Browser attacks on the UI | Strict CSP, no inline scripts, token kept in sessionStorage, CORS off by default |

## Out of scope

- An attacker with root on an **unsealed** server can read memory. Seal it (`operator seal`) the moment you suspect this.
- Windows has no mlock in OpenVault. Use BitLocker, turn off crash dumps for the service account, and prefer Linux for production.
- Collusion of *threshold* share holders.
- Side channels on shared hardware: run on dedicated hosts or confidential VMs if that matters to you.

## Key hierarchy

```
unseal key (256-bit, Shamir-split, only in memory while unsealed)
  └─ keyring: KEK versions                 stored at core/keyring, encrypted by the unseal key
       └─ namespace keys (kv, transit, auth, sys), versioned   stored at core/nskey/<ns>, encrypted by the KEK
            └─ per-record DEK               wrapped by the namespace key, stored next to the record
                 └─ record value            AES-256-GCM, AAD = label ‖ namespace ‖ path
```

Rotating the KEK re-wraps only the namespace keys. Rotating a namespace key
re-wraps only the DEKs. Neither one decrypts record values.

## Ciphertext format

`[format 0x01][alg 0x01][key id u32 BE][nonce 12B][ciphertext ‖ tag 16B]`. The
header is part of the AAD, so tampering with the version or algorithm is detected.
Transit ciphertext is `ov:v<N>:<base64>`. Nonces are random, and each key
version is rotated automatically well before 2^32 encryptions.

## Primitives

Only the Go standard library: AES-256-GCM, HKDF-SHA-256, HMAC-SHA-256, Ed25519,
ECDSA P-256, ML-DSA-65 (FIPS 204), ML-KEM-768 (in TLS) and crypto/rand. Shamir
secret sharing runs over GF(2^8) with constant-time arithmetic. There is no
hand-written cryptography beyond Shamir, and Shamir is covered by fuzz and
property tests.

## Supply chain

Two dependencies (`go.etcd.io/bbolt`, `golang.org/x/sys`), a static build with
`CGO_ENABLED=0` and `-trimpath`, SHA256SUMS, and SLSA build provenance on
releases (see `.github/workflows/ci.yml`). CI runs govulncheck, staticcheck and gosec.
