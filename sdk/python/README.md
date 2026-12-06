# OpenVault Python SDK

No dependencies (standard library only). Python 3.8+ on Linux, macOS and Windows.

```bash
pip install ./sdk/python        # or copy the openvault/ folder into your project
```

```python
from openvault import Client, NotFound

vault = Client.from_env()                 # OPENVAULT_ADDR, OPENVAULT_TOKEN, OPENVAULT_CACERT
vault.kv_put("myapp/db", {"user": "app", "password": "s3cret"})
print(vault.kv_get("myapp/db")["password"])

# Encryption as a service: your app never holds the key
ct = vault.encrypt("orders", "card-4111", context="order-42")
print(vault.decrypt("orders", ct, context="order-42"))   # b'card-4111'

# Machines log in with AppRole
vault = Client(address="https://vault.internal:8200", ca_cert="ca.pem")
vault.approle_login(role_id, secret_id)

# Keep serving cached secrets for 24h if the vault is unreachable
vault = Client.from_env(cache_ttl=60)
```

Errors raise `NotFound`, `PermissionDenied`, `Sealed` or `OpenVaultError`
(with `.status`, `.errors`, `.request_id`).
