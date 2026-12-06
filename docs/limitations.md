# Known limitations (v0.1)

These are written down plainly so nobody discovers them in an incident.

| Area | Today | Plan / workaround |
|---|---|---|
| High availability | Single node, embedded bbolt storage | Raft replication is the next milestone. Until then, take frequent `operator backup` snapshots and keep a cold standby |
| Storage backends | `file` (bbolt) and `memory` | The `storage.Backend` interface (with a conformance test suite) is ready for Postgres / Raft |
| Auto-unseal | Shamir shares only | Planned: a cloud KMS, an HSM over PKCS#11, or TPM. The design keeps the unseal key behind one interface |
| Auth methods | Token, AppRole | Planned: OIDC (people), Kubernetes service accounts, TLS client certificates as an auth method (mTLS works today at the transport layer) |
| Multi-tenancy | One tenant; namespaces are internal (kv/transit/auth/sys) | Use path prefixes plus policies per team |
| Dynamic secrets | None (no database or cloud credential generation) | Store static credentials in KV and rotate them with `kv put -cas` |
| PKI engine | None. `openvault tls generate` only bootstraps the server's own TLS | |
| Windows memory locking | Not available | BitLocker plus no crash dumps; Linux is preferred for production |
| Path confidentiality | Record values are encrypted, but storage keys (paths) are plaintext in the DB file | Avoid putting secrets in path names |
| SDK languages | Go, Python, Node/TypeScript, plus the CLI `run` wrapper and the OpenAPI spec for everything else | Generate a client from `api/openapi.yaml` |
| Windows service | `openvault service install/start/stop` | The service starts sealed, like everywhere else |
