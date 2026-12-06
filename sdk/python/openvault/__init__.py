"""OpenVault Python SDK.

Zero dependencies (standard library only), Python 3.8+, any OS.

    from openvault import Client
    vault = Client.from_env()          # OPENVAULT_ADDR, OPENVAULT_TOKEN, OPENVAULT_CACERT
    db = vault.kv_get("myapp/db")
    print(db["password"])

    ct = vault.encrypt("orders", b"card-4111")
    assert vault.decrypt("orders", ct) == b"card-4111"
"""

from __future__ import annotations

import base64
import json
import os
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

__all__ = ["Client", "OpenVaultError", "NotFound", "PermissionDenied", "Sealed"]
__version__ = "0.1.0"


class OpenVaultError(Exception):
    """An error response from the server."""

    def __init__(self, status: int, errors: List[str], request_id: str = ""):
        self.status = status
        self.errors = errors
        self.request_id = request_id
        super().__init__(f"{'; '.join(errors) or 'HTTP ' + str(status)} (status {status}, request {request_id})")


class NotFound(OpenVaultError):
    pass


class PermissionDenied(OpenVaultError):
    pass


class Sealed(OpenVaultError):
    pass


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _bytes(value: Any) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    raise TypeError("expected bytes or str")


class Client:
    """A client for the OpenVault HTTP API."""

    def __init__(
        self,
        address: str = "http://127.0.0.1:8200",
        token: Optional[str] = None,
        ca_cert: Optional[str] = None,
        client_cert: Optional[str] = None,
        client_key: Optional[str] = None,
        verify: bool = True,
        timeout: float = 30.0,
        cache_ttl: float = 0.0,
        stale_if_error: float = 86400.0,
        retries: int = 2,
    ):
        self.address = address.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.retries = retries
        self.cache_ttl = cache_ttl
        self.stale_if_error = stale_if_error
        self._cache: Dict[str, tuple] = {}
        self._lock = threading.Lock()
        self._ssl: Optional[ssl.SSLContext] = None
        if self.address.startswith("https://"):
            ctx = ssl.create_default_context(cafile=ca_cert) if ca_cert else ssl.create_default_context()
            if client_cert:
                ctx.load_cert_chain(client_cert, client_key)
            if not verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            self._ssl = ctx

    @classmethod
    def from_env(cls, **kwargs: Any) -> "Client":
        """Build a client from OPENVAULT_* environment variables (and the
        token saved by `openvault login` when OPENVAULT_TOKEN is unset)."""
        token = os.environ.get("OPENVAULT_TOKEN")
        if not token:
            p = Path.home() / ".openvault-token"
            if p.exists():
                token = p.read_text().strip()
        return cls(
            address=os.environ.get("OPENVAULT_ADDR", "http://127.0.0.1:8200"),
            token=token,
            ca_cert=os.environ.get("OPENVAULT_CACERT"),
            client_cert=os.environ.get("OPENVAULT_CLIENT_CERT"),
            client_key=os.environ.get("OPENVAULT_CLIENT_KEY"),
            verify=os.environ.get("OPENVAULT_SKIP_VERIFY", "").lower() not in ("1", "true"),
            **kwargs,
        )

    # ---- transport -------------------------------------------------------

    def request(self, method: str, path: str, body: Any = None) -> Any:
        """Call any endpoint. `path` is relative to /v1/. Returns the `data` field."""
        url = f"{self.address}/v1/{path.lstrip('/')}"
        payload = json.dumps(body).encode() if body is not None else None
        idempotent = method in ("GET", "LIST", "HEAD")
        last: Optional[Exception] = None
        for attempt in range(self.retries + 1):
            if attempt:
                time.sleep(0.25 * attempt * attempt)
            req = urllib.request.Request(url, data=payload, method=method)
            req.add_header("Content-Type", "application/json")
            req.add_header("User-Agent", f"openvault-python/{__version__}")
            if self.token:
                req.add_header("Authorization", f"Bearer {self.token}")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout, context=self._ssl) as resp:
                    raw = resp.read()
                    if not raw:
                        return None
                    return json.loads(raw).get("data")
            except urllib.error.HTTPError as e:
                try:
                    env = json.loads(e.read() or b"{}")
                except ValueError:
                    env = {}
                err_cls = {404: NotFound, 401: PermissionDenied, 403: PermissionDenied, 503: Sealed}.get(e.code, OpenVaultError)
                err = err_cls(e.code, env.get("errors") or [], env.get("request_id", ""))
                if e.code == 429 or (idempotent and e.code in (502, 504)):
                    last = err
                    continue
                raise err from None
            except (urllib.error.URLError, OSError) as e:
                last = e
                if not idempotent:
                    raise
        assert last is not None
        raise last

    @staticmethod
    def _path(p: str) -> str:
        return "/".join(urllib.parse.quote(s, safe="") for s in p.strip("/").split("/"))

    # ---- system -------------------------------------------------------------

    def health(self) -> Dict[str, Any]:
        return self.request("GET", "sys/seal-status")

    def init(self, shares: int = 5, threshold: int = 3) -> Dict[str, Any]:
        return self.request("POST", "sys/init", {"secret_shares": shares, "secret_threshold": threshold})

    def unseal(self, share: str) -> Dict[str, Any]:
        return self.request("POST", "sys/unseal", {"key": share})

    def seal(self) -> None:
        self.request("POST", "sys/seal")

    # ---- auth ------------------------------------------------------------------

    def approle_login(self, role_id: str, secret_id: str) -> Dict[str, Any]:
        """Log in with AppRole and switch this client to the new token."""
        auth = self.request("POST", "auth/approle/login", {"role_id": role_id, "secret_id": secret_id})
        self.token = auth["client_token"]
        return auth

    def lookup_self(self) -> Dict[str, Any]:
        return self.request("GET", "auth/token/lookup-self")

    def renew_self(self, increment: Optional[str] = None) -> Dict[str, Any]:
        return self.request("POST", "auth/token/renew-self", {"increment": increment} if increment else {})

    def create_token(self, policies: Optional[List[str]] = None, ttl: Optional[str] = None, **kw: Any) -> Dict[str, Any]:
        body: Dict[str, Any] = {"policies": policies or [], **kw}
        if ttl:
            body["ttl"] = ttl
        return self.request("POST", "auth/token/create", body)

    def revoke_self(self) -> None:
        self.request("POST", "auth/token/revoke-self")

    # ---- KV ------------------------------------------------------------------------

    def kv_get(self, path: str, version: int = 0) -> Dict[str, Any]:
        """Read a secret (latest version by default)."""
        key = f"{path}@{version}"
        now = time.monotonic()
        if self.cache_ttl and not version:
            with self._lock:
                hit = self._cache.get(key)
            if hit and now - hit[1] < self.cache_ttl:
                return dict(hit[0])
        q = f"?version={version}" if version else ""
        try:
            data = self.request("GET", f"kv/data/{self._path(path)}{q}")["data"]
        except (NotFound, PermissionDenied):
            raise
        except Exception:
            if self.cache_ttl:
                with self._lock:
                    hit = self._cache.get(key)
                if hit and now - hit[1] < self.stale_if_error:
                    return dict(hit[0])  # serve stale while the vault is unreachable
            raise
        if self.cache_ttl and not version:
            with self._lock:
                self._cache[key] = (dict(data), now)
        return data

    def kv_put(self, path: str, data: Dict[str, Any], cas: Optional[int] = None) -> int:
        """Write a new version; returns the version number."""
        body: Dict[str, Any] = {"data": data}
        if cas is not None:
            body["options"] = {"cas": cas}
        self._invalidate(path)
        return self.request("PUT", f"kv/data/{self._path(path)}", body)["version"]

    def kv_patch(self, path: str, data: Dict[str, Any]) -> int:
        """Merge fields into the latest version (None removes a field)."""
        self._invalidate(path)
        return self.request("PATCH", f"kv/data/{self._path(path)}", {"data": data})["version"]

    def kv_delete(self, path: str) -> None:
        self._invalidate(path)
        self.request("DELETE", f"kv/data/{self._path(path)}")

    def kv_list(self, prefix: str = "") -> List[str]:
        p = self._path(prefix)
        try:
            return self.request("LIST", f"kv/metadata/{p + '/' if p else ''}")["keys"]
        except NotFound:
            return []

    def kv_metadata(self, path: str) -> Dict[str, Any]:
        return self.request("GET", f"kv/metadata/{self._path(path)}")

    def _invalidate(self, path: str) -> None:
        with self._lock:
            self._cache.pop(f"{path}@0", None)

    # ---- transit ------------------------------------------------------------------

    def create_key(self, name: str, type: str = "aes256-gcm") -> Dict[str, Any]:
        return self.request("POST", f"transit/keys/{self._path(name)}", {"type": type})

    def encrypt(self, key: str, plaintext: Any, context: Any = None) -> str:
        body = {"plaintext": _b64(_bytes(plaintext))}
        if context is not None:
            body["context"] = _b64(_bytes(context))
        return self.request("POST", f"transit/encrypt/{self._path(key)}", body)["ciphertext"]

    def decrypt(self, key: str, ciphertext: str, context: Any = None) -> bytes:
        body = {"ciphertext": ciphertext}
        if context is not None:
            body["context"] = _b64(_bytes(context))
        return base64.b64decode(self.request("POST", f"transit/decrypt/{self._path(key)}", body)["plaintext"])

    def rewrap(self, key: str, ciphertext: str, context: Any = None) -> str:
        body = {"ciphertext": ciphertext}
        if context is not None:
            body["context"] = _b64(_bytes(context))
        return self.request("POST", f"transit/rewrap/{self._path(key)}", body)["ciphertext"]

    def data_key(self, key: str, bits: int = 256) -> tuple:
        """Return (plaintext_key_bytes, wrapped_key_string) for envelope encryption."""
        r = self.request("POST", f"transit/datakey/{self._path(key)}", {"bits": bits})
        return base64.b64decode(r["plaintext"]), r["ciphertext"]

    def sign(self, key: str, data: Any) -> str:
        return self.request("POST", f"transit/sign/{self._path(key)}", {"input": _b64(_bytes(data))})["signature"]

    def verify(self, key: str, data: Any, signature: str) -> bool:
        return self.request("POST", f"transit/verify/{self._path(key)}", {"input": _b64(_bytes(data)), "signature": signature})["valid"]

    def hmac(self, key: str, data: Any) -> str:
        return self.request("POST", f"transit/hmac/{self._path(key)}", {"input": _b64(_bytes(data))})["hmac"]
