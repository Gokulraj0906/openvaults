# OpenVault Node.js SDK

No dependencies. Node 18+ on Linux, macOS and Windows. Includes TypeScript types.

```js
const { Client } = require("openvault");      // or: import { Client } from "openvault"

const vault = Client.fromEnv();               // OPENVAULT_ADDR, OPENVAULT_TOKEN
await vault.kvPut("myapp/db", { user: "app", password: "s3cret" });
const { password } = await vault.kvGet("myapp/db");

const ct = await vault.encrypt("orders", "card-4111", "order-42");
(await vault.decrypt("orders", ct, "order-42")).toString();   // "card-4111"

// Machines log in with AppRole
await vault.approleLogin(process.env.ROLE_ID, process.env.SECRET_ID);

// Serve cached secrets (up to 24h stale) if the vault is unreachable
const cached = Client.fromEnv({ cacheTtlMs: 60_000 });
```

For a private CA set `OPENVAULT_CACERT=ca.pem` (or pass `caCert`); for mTLS
`OPENVAULT_CLIENT_CERT` / `OPENVAULT_CLIENT_KEY`. No extra packages needed.
