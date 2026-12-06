# Runbooks

Every command here assumes `OPENVAULT_ADDR` is set, plus `OPENVAULT_CACERT` for a private CA.

## The server restarted and everything returns 503

That is by design. OpenVault never stores its master key on disk, so it starts
**sealed** after every restart. A quorum of key holders runs:

```sh
openvault status            # shows progress, e.g. 1/3
openvault operator unseal   # each holder, on their own machine; prompts for the share
```

If a share went in by mistake, `openvault operator unseal -reset` clears the progress.

## Emergency: the server may be compromised

`openvault operator seal` (needs `sudo` on `sys/seal`) wipes every key from
memory right away. Nothing can be read until the quorum unseals again.

## A token leaked

```sh
penvault token revoke TOKENo               # also revokes every child token it created
openvault token revoke -accessor ACCESSOR  # when you only have the accessor (e.g. from the audit log)
```

Then search the audit log for that accessor to see what it touched.

## An AppRole secret_id leaked

Delete the role and create it again (`openvault approle delete NAME`, then
`approle write`). That invalidates every secret_id. Going forward, use
`-secret-id-num-uses 1` and a short `-secret-id-ttl`.

## A key holder left, or a share was lost

You need at least *threshold* valid shares. Replace them all:

```sh
openvault operator rekey -init -shares 5 -threshold 3   # prints a nonce
openvault operator rekey -nonce NONCE                    # each current holder, threshold times
```

The last submission prints the new shares, and the old ones stop working at once.
With fewer than *threshold* shares left, the data **cannot** be recovered. That
is the point of the design.

## The root token was revoked and you need admin access again

```sh
openvault operator generate-root            # first holder; prints a nonce
openvault operator generate-root -nonce N   # remaining holders
```

Fix access with the new root token, then revoke it: `openvault token revoke -self`.

## Rotating keys

| What | Command | Effect |
|---|---|---|
| A transit key | `openvault transit rotate KEY` | New version for encryption; old ciphertext still decrypts |
| Re-encrypt old data | `openvault transit rewrap KEY CIPHERTEXT` | Upgrades to the latest version without exposing the plaintext |
| Retire old versions | `openvault transit config KEY -min-decryption-version N` | Older ciphertext is refused |
| Automatic | `openvault transit config KEY -auto-rotate 720h` | |
| Barrier KEK | `openvault operator rotate kek` | Re-wraps all namespace keys |
| A namespace key | `openvault operator rotate namespace kv` | New writes use the new key; existing entries are re-wrapped in the background |
| Server TLS cert | Replace the files, then `systemctl reload openvault` (SIGHUP) | No unseal needed. On Windows, restart the service and unseal |

`openvault operator key-status` shows the current key versions.

## Backup and restore

```sh
openvault operator backup openvault-2026-12-05.snap   # needs read+sudo on sys/backup; consistent online snapshot
```

The barrier encrypts the snapshot. It is useless without the unseal shares, and
the shares are useless without it, so store them in different places. To restore:
stop the server, replace the file at `storage.path` with the snapshot, start the
server, and unseal with the shares that were current **when the snapshot was
taken**. Practise a restore every quarter.

Back up the audit log separately. It is append-only and can be verified.

## Verifying the audit log

```sh
openvault audit verify -fetch-key /var/log/openvault/audit.log
# or offline, against a public key you pinned earlier:
openvault audit verify -public-key BASE64 audit.log
```

It reports the first broken hash link, any reordered or deleted entry, and any
bad checkpoint signature. Pin the audit public key (`GET /v1/sys/audit/public-key`)
somewhere outside the server. Otherwise an attacker with root on the host could
re-sign a forged log.

## Moving to a new machine

Copy the storage file (or a backup), the config and the TLS files. Start the
server, unseal it with the existing shares, then point DNS at the new machine.
