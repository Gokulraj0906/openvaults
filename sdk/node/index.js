// OpenVault Node.js SDK. Zero dependencies, Node 18+ (uses global fetch).
//
//   const { Client } = require("openvault");
//   const vault = Client.fromEnv();
//   const db = await vault.kvGet("myapp/db");
"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const https = require("node:https");

class OpenVaultError extends Error {
  constructor(status, errors, requestId) {
    super(`${(errors || []).join("; ") || "HTTP " + status} (status ${status}, request ${requestId || "-"})`);
    this.name = "OpenVaultError";
    this.status = status;
    this.errors = errors || [];
    this.requestId = requestId;
  }
  get notFound() { return this.status === 404; }
  get permissionDenied() { return this.status === 401 || this.status === 403; }
  get sealed() { return this.status === 503; }
}

const b64 = (v) => Buffer.from(v).toString("base64");
const escapePath = (p) => p.replace(/^\/+|\/+$/g, "").split("/").map(encodeURIComponent).join("/");

class Client {
  /**
   * @param {object} opts
   * @param {string} [opts.address] default http://127.0.0.1:8200
   * @param {string} [opts.token]
   * @param {string} [opts.caCert] path to a PEM CA bundle for a private CA
   * @param {string} [opts.clientCert] PEM client certificate (mTLS)
   * @param {string} [opts.clientKey] PEM client key (mTLS)
   * @param {number} [opts.timeoutMs] default 30000
   * @param {number} [opts.retries] default 2
   * @param {number} [opts.cacheTtlMs] cache KV reads; also serve stale on outage
   * @param {number} [opts.staleIfErrorMs] default 24h
   */
  constructor(opts = {}) {
    this.address = (opts.address || "http://127.0.0.1:8200").replace(/\/+$/, "");
    this.token = opts.token || "";
    this.timeoutMs = opts.timeoutMs ?? 30000;
    this.retries = opts.retries ?? 2;
    this.cacheTtlMs = opts.cacheTtlMs || 0;
    this.staleIfErrorMs = opts.staleIfErrorMs ?? 24 * 3600 * 1000;
    this.cache = new Map();
    // Custom TLS (private CA, mTLS, skip-verify) goes through node:https with
    // its own agent, so the SDK stays dependency-free. Otherwise global fetch.
    this.agent = undefined;
    if (opts.caCert || opts.clientCert || opts.insecureSkipVerify) {
      this.agent = new https.Agent({
        ca: opts.caCert ? fs.readFileSync(opts.caCert) : undefined,
        cert: opts.clientCert ? fs.readFileSync(opts.clientCert) : undefined,
        key: opts.clientKey ? fs.readFileSync(opts.clientKey) : undefined,
        rejectUnauthorized: !opts.insecureSkipVerify,
        minVersion: "TLSv1.3",
        keepAlive: true,
      });
    }
  }

  /** One HTTP exchange. Resolves to { status, text }. */
  _send(method, url, headers, body) {
    if (!this.agent || !url.startsWith("https:")) {
      return fetch(url, { method, headers, body, signal: AbortSignal.timeout(this.timeoutMs) })
        .then(async (res) => ({ status: res.status, text: await res.text() }));
    }
    return new Promise((resolve, reject) => {
      const req = https.request(url, { method, headers, agent: this.agent, timeout: this.timeoutMs }, (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString("utf8") }));
        res.on("error", reject);
      });
      req.on("timeout", () => req.destroy(new Error(`request timed out after ${this.timeoutMs} ms`)));
      req.on("error", reject);
      if (body !== undefined) req.write(body);
      req.end();
    });
  }

  /** Build a client from OPENVAULT_* environment variables. */
  static fromEnv(extra = {}) {
    let token = process.env.OPENVAULT_TOKEN;
    if (!token) {
      try { token = fs.readFileSync(path.join(os.homedir(), ".openvault-token"), "utf8").trim(); } catch { /* none */ }
    }
    return new Client({
      address: process.env.OPENVAULT_ADDR,
      token,
      caCert: process.env.OPENVAULT_CACERT,
      clientCert: process.env.OPENVAULT_CLIENT_CERT,
      clientKey: process.env.OPENVAULT_CLIENT_KEY,
      insecureSkipVerify: ["1", "true"].includes((process.env.OPENVAULT_SKIP_VERIFY || "").toLowerCase()),
      ...extra,
    });
  }

  /** Call any endpoint. path is relative to /v1/. Resolves to the `data` field. */
  async request(method, p, body) {
    const url = `${this.address}/v1/${p.replace(/^\/+/, "")}`;
    const idempotent = ["GET", "LIST", "HEAD"].includes(method);
    let last;
    for (let attempt = 0; attempt <= this.retries; attempt++) {
      if (attempt) await new Promise((r) => setTimeout(r, 250 * attempt * attempt));
      const headers = { "Content-Type": "application/json", "User-Agent": "openvault-node/0.1.0" };
      if (this.token) headers.Authorization = `Bearer ${this.token}`;
      let res;
      try {
        res = await this._send(method, url, headers, body === undefined ? undefined : JSON.stringify(body));
      } catch (e) {
        last = e;
        if (idempotent) continue;
        throw e;
      }
      const text = res.text;
      let env = {};
      try { env = text ? JSON.parse(text) : {}; } catch { env = { errors: [text.slice(0, 200)] }; }
      if (res.status < 200 || res.status >= 300) {
        const err = new OpenVaultError(res.status, env.errors, env.request_id);
        if (res.status === 429 || (idempotent && (res.status === 502 || res.status === 504))) { last = err; continue; }
        throw err;
      }
      return env.data ?? null;
    }
    throw last;
  }

  // ---- system
  sealStatus() { return this.request("GET", "sys/seal-status"); }
  init(shares = 5, threshold = 3) { return this.request("POST", "sys/init", { secret_shares: shares, secret_threshold: threshold }); }
  unseal(share) { return this.request("POST", "sys/unseal", { key: share }); }
  seal() { return this.request("POST", "sys/seal"); }

  // ---- auth
  async approleLogin(roleId, secretId) {
    const auth = await this.request("POST", "auth/approle/login", { role_id: roleId, secret_id: secretId });
    this.token = auth.client_token;
    return auth;
  }
  lookupSelf() { return this.request("GET", "auth/token/lookup-self"); }
  renewSelf(increment) { return this.request("POST", "auth/token/renew-self", increment ? { increment } : {}); }
  createToken(opts = {}) { return this.request("POST", "auth/token/create", opts); }
  revokeSelf() { return this.request("POST", "auth/token/revoke-self"); }

  // ---- KV
  async kvGet(p, version = 0) {
    const key = `${p}@${version}`;
    const now = Date.now();
    const hit = this.cache.get(key);
    if (this.cacheTtlMs && !version && hit && now - hit.at < this.cacheTtlMs) return { ...hit.data };
    try {
      const r = await this.request("GET", `kv/data/${escapePath(p)}${version ? "?version=" + version : ""}`);
      if (this.cacheTtlMs && !version) this.cache.set(key, { data: { ...r.data }, at: now });
      return r.data;
    } catch (e) {
      const recoverable = !(e instanceof OpenVaultError) || e.sealed || e.status >= 500;
      if (this.cacheTtlMs && recoverable && hit && now - hit.at < this.staleIfErrorMs) return { ...hit.data };
      throw e;
    }
  }
  async kvPut(p, data, cas) {
    this.cache.delete(`${p}@0`);
    const body = { data };
    if (cas !== undefined) body.options = { cas };
    return (await this.request("PUT", `kv/data/${escapePath(p)}`, body)).version;
  }
  async kvPatch(p, data) {
    this.cache.delete(`${p}@0`);
    return (await this.request("PATCH", `kv/data/${escapePath(p)}`, { data })).version;
  }
  kvDelete(p) { this.cache.delete(`${p}@0`); return this.request("DELETE", `kv/data/${escapePath(p)}`); }
  async kvList(prefix = "") {
    const p = escapePath(prefix);
    try { return (await this.request("LIST", `kv/metadata/${p ? p + "/" : ""}`)).keys; }
    catch (e) { if (e instanceof OpenVaultError && e.notFound) return []; throw e; }
  }
  kvMetadata(p) { return this.request("GET", `kv/metadata/${escapePath(p)}`); }

  // ---- transit
  createKey(name, type = "aes256-gcm") { return this.request("POST", `transit/keys/${escapePath(name)}`, { type }); }
  async encrypt(key, plaintext, context) {
    const body = { plaintext: b64(plaintext) };
    if (context !== undefined) body.context = b64(context);
    return (await this.request("POST", `transit/encrypt/${escapePath(key)}`, body)).ciphertext;
  }
  async decrypt(key, ciphertext, context) {
    const body = { ciphertext };
    if (context !== undefined) body.context = b64(context);
    return Buffer.from((await this.request("POST", `transit/decrypt/${escapePath(key)}`, body)).plaintext, "base64");
  }
  async rewrap(key, ciphertext, context) {
    const body = { ciphertext };
    if (context !== undefined) body.context = b64(context);
    return (await this.request("POST", `transit/rewrap/${escapePath(key)}`, body)).ciphertext;
  }
  async dataKey(key, bits = 256) {
    const r = await this.request("POST", `transit/datakey/${escapePath(key)}`, { bits });
    return { plaintext: Buffer.from(r.plaintext, "base64"), ciphertext: r.ciphertext };
  }
  async sign(key, data) { return (await this.request("POST", `transit/sign/${escapePath(key)}`, { input: b64(data) })).signature; }
  async verify(key, data, signature) { return (await this.request("POST", `transit/verify/${escapePath(key)}`, { input: b64(data), signature })).valid; }
  async hmac(key, data) { return (await this.request("POST", `transit/hmac/${escapePath(key)}`, { input: b64(data) })).hmac; }
}

module.exports = { Client, OpenVaultError };
