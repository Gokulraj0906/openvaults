"use strict";
// OpenVaults web UI. Talks only to the public HTTP API, exactly like any SDK.
(() => {
  const $ = (id) => document.getElementById(id);
  const TOKEN_KEY = "openvault.token";
  const state = {
    token: sessionStorage.getItem(TOKEN_KEY) || "",
    status: null,
    view: "kv",
    prefix: "",
    secret: "",          // path of the open secret ("" = none)
    kvMode: "table",
    keyName: "", keyInfo: null, op: "",
    policy: "",
    pendingRoot: "",     // root token from init, offered at sign-in
    me: null,
  };

  // ---------------------------------------------------------------- helpers
  const el = (tag, props = {}, ...kids) => {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === "class") n.className = v;
      else if (k === "text") n.textContent = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else if (v !== undefined && v !== null && v !== false) n.setAttribute(k, v === true ? "" : v);
    }
    for (const c of kids.flat()) if (c != null) n.append(c);
    return n;
  };
  const toast = (msg, err) => {
    const t = $("toast");
    t.textContent = msg; t.className = err ? "err" : ""; t.hidden = false;
    clearTimeout(toast.timer); toast.timer = setTimeout(() => (t.hidden = true), err ? 6000 : 3000);
  };
  const enc = (s) => { const b = new TextEncoder().encode(s); let bin = ""; b.forEach((x) => (bin += String.fromCharCode(x))); return btoa(bin); };
  const dec = (b) => new TextDecoder().decode(Uint8Array.from(atob(b), (c) => c.charCodeAt(0)));
  const fmtDur = (s) => {
    if (!s) return "never expires";
    const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : m ? `${m}m` : `${s}s`;
  };
  const fmtTime = (t) => (t ? new Date(t).toLocaleString() : "—");
  async function copy(text, what = "Copied") {
    try { await navigator.clipboard.writeText(text); }
    catch {
      const ta = el("textarea", { class: "offscreen" }); ta.value = text; document.body.append(ta);
      ta.select(); document.execCommand("copy"); ta.remove();
    }
    toast(what);
  }
  const confirmed = (msg) => window.confirm(msg);

  class ApiError extends Error { constructor(msg, status, data) { super(msg); this.status = status; this.data = data; } }
  async function api(method, path, body) {
    const headers = { "Content-Type": "application/json" };
    if (state.token) headers.Authorization = "Bearer " + state.token;
    const res = await fetch("/v1/" + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    if (res.status === 204) return null;
    const json = await res.json().catch(() => ({}));
    if (!res.ok) {
      const msg = (json.errors && json.errors.join("; ")) || res.statusText || "Request failed";
      if (res.status === 503 && state.status && !state.status.sealed) setTimeout(refresh, 0); // sealed under us
      throw new ApiError(msg, res.status, json.data);
    }
    return json.data;
  }
  // Wrap a handler: errors become toasts, the button is disabled while busy.
  const act = (fn) => async (ev) => {
    if (ev && ev.preventDefault && ev.type === "submit") ev.preventDefault();
    const btn = ev && ev.currentTarget instanceof HTMLButtonElement ? ev.currentTarget : ev && ev.submitter;
    if (btn) btn.disabled = true;
    try { await fn(ev); } catch (e) { toast(e.message, true); } finally { if (btn) btn.disabled = false; }
  };

  // ---------------------------------------------------------------- shell
  function showPage(id) {
    document.querySelectorAll("main > section").forEach((s) => (s.hidden = s.id !== id));
    window.scrollTo(0, 0);
  }
  function setStatus(st) {
    const box = $("status");
    const txt = !st ? "Unreachable" : !st.initialized ? "Not initialised" : st.sealed ? "Sealed" : "Unsealed";
    box.className = "status " + (!st ? "bad" : !st.initialized ? "warn" : st.sealed ? "bad" : "ok");
    $("status-text").textContent = txt + (st && st.version ? ` · v${st.version}` : "");
  }

  async function refresh() {
    let st;
    try { st = await api("GET", "sys/seal-status"); } catch (e) { setStatus(null); throw e; }
    state.status = st; setStatus(st);
    const gate = (page) => {
      document.body.classList.add("gate");
      $("nav").hidden = true; $("whoami").hidden = true;
      showPage(page);
    };
    if (!st.initialized) { if ($("v-init").hidden) resetInit(); return gate("v-init"); }
    if (!$("init-result").hidden && !$("v-init").hidden) return; // still showing new shares
    if (st.sealed) { renderUnseal(st); return gate("v-unseal"); }
    if (!state.token) { prepLogin(); return gate("v-login"); }
    try { state.me = await api("GET", "auth/token/lookup-self"); }
    catch { forget(); prepLogin(); return gate("v-login"); }
    document.body.classList.remove("gate");
    $("nav").hidden = false; $("whoami").hidden = false;
    renderWho();
    view(state.view);
  }

  function renderWho() {
    const me = state.me; if (!me) return;
    $("who-name").textContent = me.display_name || "token";
    $("who-ttl").textContent = (me.policies || []).join(", ") + " · " + (me.expires_at ? "expires in " + fmtDur(Math.max(0, Math.round((new Date(me.expires_at) - Date.now()) / 1000))) : "no expiry");
  }

  function forget() { state.token = ""; state.me = null; sessionStorage.removeItem(TOKEN_KEY); }
  function login(t) { state.token = t; sessionStorage.setItem(TOKEN_KEY, t); return refresh(); }

  function view(name) {
    if (!["kv", "transit", "policies", "access"].includes(name)) name = "kv";
    state.view = name;
    if (location.hash !== "#" + name) history.replaceState(null, "", "#" + name);
    document.querySelectorAll(".nav button").forEach((b) => b.classList.toggle("on", b.dataset.view === name));
    showPage("v-" + name);
    const load = { kv: () => kvList(state.prefix), transit: trList, policies: polList, access: accessShow }[name];
    load().catch((e) => toast(e.message, true));
  }
  document.querySelectorAll(".nav button").forEach((b) => b.addEventListener("click", () => view(b.dataset.view)));
  window.addEventListener("hashchange", () => { if (!document.body.classList.contains("gate")) view(location.hash.slice(1)); });
  $("logout").addEventListener("click", () => { forget(); refresh(); });

  // ---------------------------------------------------------------- init
  let initText = "";
  function resetInit() { $("init-form").hidden = false; $("init-result").hidden = true; }
  $("init-go").addEventListener("click", act(async () => {
    const shares = +$("init-shares").value, threshold = +$("init-threshold").value;
    if (threshold > shares) throw new Error("Threshold cannot be larger than the number of shares");
    const r = await api("POST", "sys/init", { secret_shares: shares, secret_threshold: threshold });
    state.pendingRoot = r.root_token;
    const row = (v) => el("li", {}, el("code", { text: v }), el("button", { class: "link", text: "Copy", onclick: () => copy(v) }));
    $("init-shares-list").replaceChildren(...r.keys_base64.map(row));
    $("init-root").replaceChildren(row(r.root_token));
    initText = `OpenVaults: unseal shares (${threshold} of ${shares} needed)\nCreated ${new Date().toISOString()}\n\n` +
      r.keys_base64.map((k, i) => `Share ${i + 1}: ${k}`).join("\n") + `\n\nRoot token: ${r.root_token}\n\nGive each share to a different person. Revoke the root token once admins exist.\n`;
    $("init-form").hidden = true; $("init-result").hidden = false;
    $("init-ack").checked = false; $("init-continue").disabled = true;
    setStatus({ initialized: true, sealed: true, version: state.status && state.status.version });
  }));
  $("init-ack").addEventListener("change", (e) => ($("init-continue").disabled = !e.target.checked));
  $("init-download").addEventListener("click", () => {
    const a = el("a", { href: URL.createObjectURL(new Blob([initText], { type: "text/plain" })), download: "openvaults-unseal-shares.txt" });
    document.body.append(a); a.click(); a.remove();
  });
  $("init-continue").addEventListener("click", () => {
    $("init-result").hidden = true; $("init-form").hidden = false;
    $("init-shares-list").replaceChildren(); $("init-root").replaceChildren(); initText = "";
    refresh().catch((e) => toast(e.message, true));
  });

  // ---------------------------------------------------------------- unseal
  function renderUnseal(st) {
    $("unseal-count").textContent = `${st.progress} / ${st.threshold}`;
    $("unseal-bar").replaceChildren(...Array.from({ length: st.threshold }, (_, i) =>
      el("span", { class: i < st.progress ? "done" : i === st.progress ? "next" : "" })));
    setTimeout(() => $("unseal-key").focus(), 50);
  }
  $("unseal-form").addEventListener("submit", act(async () => {
    const key = $("unseal-key").value.trim();
    if (!key) throw new Error("Paste a share first");
    const st = await api("POST", "sys/unseal", { key });
    $("unseal-key").value = "";
    toast(st.sealed ? `Share accepted · ${st.progress} of ${st.threshold}` : "Vault unsealed");
    await refresh();
  }));
  $("unseal-reset").addEventListener("click", act(async () => { await api("POST", "sys/unseal", { reset: true }); await refresh(); }));

  // ---------------------------------------------------------------- login
  function prepLogin() {
    if (state.pendingRoot && !$("login-token-in").value) $("login-token-in").value = state.pendingRoot;
    setTimeout(() => (!$("login-token").hidden ? $("login-token-in") : $("login-role")).focus(), 50);
  }
  document.querySelectorAll("[data-login]").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll("[data-login]").forEach((x) => x.classList.toggle("on", x === b));
    $("login-token").hidden = b.dataset.login !== "token";
    $("login-approle").hidden = b.dataset.login !== "approle";
  }));
  $("login-token").addEventListener("submit", act(async () => {
    const t = $("login-token-in").value.trim();
    if (!t) throw new Error("Enter a token");
    state.token = t;
    try { await api("GET", "auth/token/lookup-self"); } catch (e) { forget(); throw new Error("That token was not accepted: " + e.message); }
    $("login-token-in").value = ""; state.pendingRoot = "";
    await login(t);
  }));
  $("login-approle").addEventListener("submit", act(async () => {
    const r = await api("POST", "auth/approle/login", { role_id: $("login-role").value.trim(), secret_id: $("login-secret").value.trim() });
    $("login-secret").value = "";
    await login(r.client_token);
  }));

  // ---------------------------------------------------------------- secrets
  let kvKeys = [];
  async function kvList(prefix) {
    state.prefix = prefix;
    try { kvKeys = (await api("LIST", "kv/metadata/" + prefix)).keys || []; }
    catch (e) { if (e.status !== 404) throw e; kvKeys = []; }
    renderCrumbs(); renderKvList();
  }
  function renderCrumbs() {
    const parts = state.prefix.split("/").filter(Boolean);
    const out = [el("button", { text: "root", onclick: () => kvList("").catch((e) => toast(e.message, true)) })];
    parts.forEach((p, i) => {
      out.push(el("span", { text: " / " }));
      const to = parts.slice(0, i + 1).join("/") + "/";
      out.push(el("button", { text: p, onclick: () => kvList(to).catch((e) => toast(e.message, true)) }));
    });
    $("kv-crumbs").replaceChildren(...out);
  }
  function renderKvList() {
    const f = $("kv-filter").value.trim().toLowerCase();
    const ul = $("kv-items"); ul.replaceChildren();
    if (state.prefix) ul.append(el("li", { class: "up", onclick: () => kvList(state.prefix.replace(/[^/]+\/$/, "")) }, el("span", { text: "← Up one level" })));
    const shown = kvKeys.filter((k) => !f || k.toLowerCase().includes(f));
    shown.forEach((k) => {
      const folder = k.endsWith("/");
      const full = state.prefix + k;
      ul.append(el("li", {
        class: (folder ? "folder" : "") + (full === state.secret ? " on" : ""),
        onclick: () => (folder ? kvList(full) : openSecret(full)).catch((e) => toast(e.message, true)),
      }, el("span", { class: "name", text: folder ? k.slice(0, -1) : k }), el("span", { class: "tag", text: folder ? "folder" : "" })));
    });
    if (!shown.length) ul.append(el("li", { class: "none", text: f ? "No matches." : "Nothing here yet. Use “New secret”." }));
  }
  $("kv-filter").addEventListener("input", renderKvList);

  function addRow(k = "", v = "", raw = false) {
    const key = el("input", { value: k, placeholder: "key", spellcheck: "false", "aria-label": "Key" });
    const val = el("input", { type: "password", value: v, placeholder: "value", spellcheck: "false", autocomplete: "off", "aria-label": "Value" });
    if (raw) val.dataset.json = "1";
    key.value = k; val.value = v;
    const show = el("button", { type: "button", text: "Show", onclick: () => { const h = val.type === "password"; val.type = h ? "text" : "password"; show.textContent = h ? "Hide" : "Show"; } });
    const tr = el("tr", {},
      el("td", {}, key), el("td", {}, val),
      el("td", { class: "ops" }, show,
        el("button", { type: "button", text: "Copy", onclick: () => copy(val.value, `Copied “${key.value}”`) }),
        el("button", { type: "button", text: "✕", title: "Remove field", onclick: () => tr.remove() })));
    $("kv-rows").append(tr);
    return key;
  }
  function rowsToObject() {
    const out = {};
    for (const tr of $("kv-rows").children) {
      const [k, v] = tr.querySelectorAll("input");
      const name = k.value.trim(); if (!name) continue;
      if (name in out) throw new Error(`Duplicate key “${name}”`);
      if (v.dataset.json) { try { out[name] = JSON.parse(v.value); continue; } catch { /* keep as text */ } }
      out[name] = v.value;
    }
    return out;
  }
  function objectToRows(obj) {
    $("kv-rows").replaceChildren();
    const entries = Object.entries(obj || {});
    entries.forEach(([k, v]) => addRow(k, typeof v === "string" ? v : JSON.stringify(v), typeof v !== "string"));
    if (!entries.length) addRow();
  }
  function currentData() {
    if (state.kvMode === "json") {
      let o; try { o = JSON.parse($("kv-json").value || "{}"); } catch { throw new Error("The JSON is not valid"); }
      if (!o || typeof o !== "object" || Array.isArray(o)) throw new Error("Secret data must be a JSON object");
      return o;
    }
    return rowsToObject();
  }
  function setKvMode(mode) {
    if (mode === state.kvMode) return;
    if (mode === "json") $("kv-json").value = JSON.stringify(rowsToObject(), null, 2);
    else objectToRows(currentData());
    state.kvMode = mode;
    $("kv-mode-json").classList.toggle("on", mode === "json");
    $("kv-mode-table").classList.toggle("on", mode === "table");
    $("kv-table").hidden = mode === "json"; $("kv-add").hidden = mode === "json"; $("kv-json").hidden = mode !== "json";
  }
  $("kv-mode-table").addEventListener("click", () => { try { setKvMode("table"); } catch (e) { toast(e.message, true); } });
  $("kv-mode-json").addEventListener("click", () => { try { setKvMode("json"); } catch (e) { toast(e.message, true); } });
  $("kv-add").addEventListener("click", () => addRow().focus());

  function showEditor(on) { $("kv-editor").hidden = !on; $("kv-empty").hidden = on; }

  async function openSecret(path, version = 0) {
    let meta = null, rec;
    try { meta = await api("GET", "kv/metadata/" + path); } catch (e) { if (e.status !== 404 && e.status !== 403) throw e; }
    try { rec = await api("GET", "kv/data/" + path + (version ? "?version=" + version : "")); }
    catch (e) { if (e.status === 404 && e.data) rec = e.data; else throw e; }
    state.secret = path;
    showEditor(true);
    $("kv-path").value = path;
    const m = rec.metadata || {};
    const sel = $("kv-version"); sel.replaceChildren();
    const versions = meta ? Object.keys(meta.versions).map(Number).sort((a, b) => b - a) : [m.version];
    versions.forEach((v) => {
      const vm = meta ? meta.versions[v] : m;
      const flag = vm.destroyed ? " · destroyed" : vm.deletion_time ? " · deleted" : "";
      sel.append(el("option", { value: v, text: `v${v}${meta && v === meta.current_version ? " (latest)" : ""}${flag}`, selected: v === m.version }));
    });
    $("kv-meta").textContent = `Created ${fmtTime(m.created_time)}`;
    $("kv-deleted").hidden = !(m.deletion_time && !m.destroyed);
    if (m.destroyed) { $("kv-deleted").hidden = false; $("kv-deleted").firstChild.textContent = "This version was destroyed and cannot be recovered. "; $("kv-undelete").hidden = true; }
    else { $("kv-deleted").firstChild.textContent = "This version is deleted. "; $("kv-undelete").hidden = false; }
    state.kvMode = "table"; $("kv-mode-table").classList.add("on"); $("kv-mode-json").classList.remove("on");
    $("kv-table").hidden = false; $("kv-add").hidden = false; $("kv-json").hidden = true;
    objectToRows(rec.data || {});
    renderHowto(path);
    renderKvList();
  }
  $("kv-version").addEventListener("change", (e) => openSecret(state.secret, +e.target.value).catch((er) => toast(er.message, true)));

  function renderHowto(path) {
    let first = "password";
    try { first = Object.keys(rowsToObject())[0] || first; } catch { /* duplicate keys: keep default */ }
    $("kv-howto").textContent =
`# CLI
openvault kv get ${path}
openvault run -secret ${path} -- your-program      # fields become env vars (${first.toUpperCase()}=…)

# HTTP
curl -H "Authorization: Bearer $OPENVAULT_TOKEN" $OPENVAULT_ADDR/v1/kv/data/${path}

# Python
openvault.Client.from_env().kv_get("${path}")["${first}"]

# Node.js
(await Client.fromEnv().kvGet("${path}")).${/^[A-Za-z_$][\w$]*$/.test(first) ? first : `["${first}"]`}`;
  }

  $("kv-new").addEventListener("click", () => {
    state.secret = ""; showEditor(true);
    $("kv-path").value = state.prefix; $("kv-version").replaceChildren(el("option", { text: "new" }));
    $("kv-meta").textContent = "Not saved yet"; $("kv-deleted").hidden = true;
    state.kvMode = "table"; $("kv-mode-table").classList.add("on"); $("kv-mode-json").classList.remove("on");
    $("kv-table").hidden = false; $("kv-add").hidden = false; $("kv-json").hidden = true;
    objectToRows({}); renderHowto(state.prefix + "name");
    renderKvList();
    const p = $("kv-path"); p.focus(); p.setSelectionRange(p.value.length, p.value.length);
  });
  $("kv-save").addEventListener("click", act(async () => {
    const path = $("kv-path").value.trim().replace(/^\/+|\/+$/g, "");
    if (!path) throw new Error("Give the secret a path, e.g. myapp/production/db");
    const data = currentData();
    if (!Object.keys(data).length) throw new Error("Add at least one field");
    const r = await api("PUT", "kv/data/" + path, { data });
    toast(`Saved ${path} · version ${r.version}`);
    const folder = path.includes("/") ? path.replace(/[^/]+$/, "") : "";
    await kvList(folder); await openSecret(path);
  }));
  $("kv-delete").addEventListener("click", act(async () => {
    if (!state.secret) return;
    if (!confirmed(`Delete the latest version of “${state.secret}”?\nIt can be restored later (soft delete).`)) return;
    await api("DELETE", "kv/data/" + state.secret);
    toast("Deleted · you can restore it from the version list");
    await openSecret(state.secret);
  }));
  $("kv-undelete").addEventListener("click", act(async () => {
    const v = +$("kv-version").value;
    await api("POST", "kv/undelete/" + state.secret, { versions: [v] });
    toast(`Restored version ${v}`); await openSecret(state.secret, v);
  }));
  $("kv-copy-env").addEventListener("click", () => {
    try {
      const lines = Object.entries(currentData()).map(([k, v]) => {
        const s = typeof v === "string" ? v : JSON.stringify(v);
        return `${k.toUpperCase().replace(/[^A-Z0-9_]/g, "_")}=${/^[\w@%+=:,./-]*$/.test(s) ? s : JSON.stringify(s)}`;
      });
      copy(lines.join("\n") + "\n", "Copied as .env");
    } catch (e) { toast(e.message, true); }
  });

  // ---------------------------------------------------------------- transit
  const OPS = {
    encrypt: { label: "Encrypt", input: "Plaintext", ctx: true },
    decrypt: { label: "Decrypt", input: "Ciphertext (ov:v…)", ctx: true },
    rewrap: { label: "Rewrap", input: "Ciphertext to upgrade to the latest key version", ctx: true },
    datakey: { label: "Data key", input: null },
    hmac: { label: "HMAC", input: "Data" },
    sign: { label: "Sign", input: "Data to sign" },
    verify: { label: "Verify", input: "Data that was signed", sig: true },
  };
  async function trList() {
    const r = await api("GET", "transit/keys");
    const names = r.keys || [];
    const infos = await Promise.all(names.slice(0, 100).map((n) => api("GET", "transit/keys/" + n).catch(() => null)));
    const ul = $("tr-keys"); ul.replaceChildren();
    names.forEach((n, i) => ul.append(el("li", { class: n === state.keyName ? "on" : "", onclick: () => trOpen(n).catch((e) => toast(e.message, true)) },
      el("span", { class: "name mono", text: n }),
      el("span", { class: "tag", text: infos[i] ? `${infos[i].type} · v${infos[i].latest_version}` : "" }))));
    if (!names.length) ul.append(el("li", { class: "none", text: "No keys yet. Create one above." }));
  }
  async function trOpen(name) {
    const info = await api("GET", "transit/keys/" + name);
    state.keyName = name; state.keyInfo = info;
    $("tr-empty").hidden = true; $("tr-panel").hidden = false;
    $("tr-name").textContent = name;
    const fact = (k, v) => el("div", {}, el("dt", { text: k }), el("dd", { text: v }));
    $("tr-facts").replaceChildren(
      fact("Type", info.type), fact("Version", "v" + info.latest_version),
      fact("Use", info.supports_encryption ? "Encryption" : "Signing"),
      fact("Auto-rotate", info.auto_rotate_period && info.auto_rotate_period !== "0s" ? info.auto_rotate_period : "off"),
      fact("Created", new Date(info.created_time).toLocaleDateString()));
    const ops = info.supports_encryption ? ["encrypt", "decrypt", "rewrap", "datakey", "hmac"] : ["sign", "verify"];
    $("tr-ops").replaceChildren(...ops.map((o) => el("button", { "data-op": o, text: OPS[o].label, onclick: () => trSetOp(o) })));
    trSetOp(ops.includes(state.op) ? state.op : ops[0]);
    document.querySelectorAll("#tr-keys li").forEach((li) => li.classList.toggle("on", li.querySelector(".name").textContent === name));
  }
  function trSetOp(op) {
    state.op = op; const o = OPS[op];
    document.querySelectorAll("#tr-ops button").forEach((b) => b.classList.toggle("on", b.dataset.op === op));
    $("tr-in").closest(".field").hidden = !o.input;
    $("tr-in-label").textContent = o.input || "";
    $("tr-in").placeholder = op === "decrypt" || op === "rewrap" ? "ov:v1:…" : "";
    $("tr-ctx-wrap").hidden = !o.ctx; $("tr-sig-wrap").hidden = !o.sig;
    $("tr-run").textContent = o.label;
    $("tr-out-wrap").hidden = true;
  }
  $("tr-create-form").addEventListener("submit", act(async () => {
    const name = $("tr-new").value.trim();
    if (!name) throw new Error("Name the key, e.g. orders");
    await api("POST", "transit/keys/" + name, { type: $("tr-type").value });
    $("tr-new").value = ""; toast(`Key “${name}” created`);
    await trList(); await trOpen(name);
  }));
  $("tr-run").addEventListener("click", act(async () => {
    const k = state.keyName, input = $("tr-in").value, ctx = $("tr-ctx").value;
    const withCtx = (b) => (ctx ? { ...b, context: enc(ctx) } : b);
    let out = "", cls = "";
    switch (state.op) {
      case "encrypt": out = (await api("POST", "transit/encrypt/" + k, withCtx({ plaintext: enc(input) }))).ciphertext; break;
      case "decrypt": out = dec((await api("POST", "transit/decrypt/" + k, withCtx({ ciphertext: input.trim() }))).plaintext); break;
      case "rewrap": out = (await api("POST", "transit/rewrap/" + k, withCtx({ ciphertext: input.trim() }))).ciphertext; break;
      case "datakey": { const r = await api("POST", "transit/datakey/" + k, { bits: 256 }); out = `plaintext (use in memory, then discard):\n${r.plaintext}\n\nciphertext (store next to your data):\n${r.ciphertext}`; break; }
      case "hmac": out = (await api("POST", "transit/hmac/" + k, { input: enc(input) })).hmac; break;
      case "sign": out = (await api("POST", "transit/sign/" + k, { input: enc(input) })).signature; break;
      case "verify": {
        const ok = (await api("POST", "transit/verify/" + k, { input: enc(input), signature: $("tr-sig").value.trim() })).valid;
        out = ok ? "✓ Valid signature" : "✕ Signature does not match"; cls = ok ? "valid" : "invalid"; break;
      }
    }
    $("tr-out").textContent = out; $("tr-out").className = cls; $("tr-out-wrap").hidden = false;
  }));
  $("tr-copy").addEventListener("click", () => copy($("tr-out").textContent));
  $("tr-rotate").addEventListener("click", act(async () => {
    if (!confirmed(`Rotate “${state.keyName}”? New data uses the new version; existing ciphertext still decrypts.`)) return;
    const r = await api("POST", `transit/keys/${state.keyName}/rotate`);
    toast(`Rotated · now v${r.latest_version}`); await trOpen(state.keyName); await trList();
  }));

  // ---------------------------------------------------------------- policies
  const CAPS = ["read", "create", "update", "delete", "list", "sudo", "deny"];
  const TEMPLATE = { rules: [{ path: "kv/data/myapp/*", capabilities: ["read", "list"] }, { path: "kv/metadata/myapp/*", capabilities: ["list"] }] };
  async function polList() {
    const r = await api("GET", "sys/policies");
    const ul = $("pol-list"); ul.replaceChildren();
    (r.keys || []).forEach((n) => ul.append(el("li", { class: n === state.policy ? "on" : "", onclick: () => polOpen(n).catch((e) => toast(e.message, true)) },
      el("span", { class: "name", text: n }), el("span", { class: "tag", text: n === "root" || n === "default" ? "built-in" : "" }))));
    if (!$("pol-body").value) { $("pol-body").value = JSON.stringify(TEMPLATE, null, 2); polCheck(); }
  }
  async function polOpen(n) {
    const p = await api("GET", "sys/policies/" + n);
    state.policy = n; $("pol-name").value = n;
    $("pol-body").value = JSON.stringify({ rules: p.rules || [] }, null, 2);
    polCheck(); polLock(); await polList();
  }
  function polLock() {
    const n = $("pol-name").value.trim();
    $("pol-save").disabled = n === "root"; $("pol-del").disabled = n === "root" || n === "default" || !n;
  }
  function polCheck() {
    const box = $("pol-check"), tb = $("pol-preview"); tb.replaceChildren();
    try {
      const p = JSON.parse($("pol-body").value);
      if (!p || !Array.isArray(p.rules)) throw new Error("Expected {\"rules\": [ … ]}");
      p.rules.forEach((r, i) => {
        if (!r || typeof r.path !== "string" || !r.path) throw new Error(`Rule ${i + 1}: missing "path"`);
        if (!Array.isArray(r.capabilities) || !r.capabilities.length) throw new Error(`Rule ${i + 1}: missing "capabilities"`);
        const bad = r.capabilities.find((c) => !CAPS.includes(c));
        if (bad) throw new Error(`Rule ${i + 1}: unknown capability "${bad}"`);
        tb.append(el("tr", {}, el("td", { text: r.path }), el("td", {}, r.capabilities.map((c) => el("span", { class: "chip" + (c === "deny" ? " deny" : ""), text: c })))));
      });
      box.textContent = `✓ ${p.rules.length} rule${p.rules.length === 1 ? "" : "s"}`; box.className = "small ok";
      return p;
    } catch (e) { box.textContent = "✕ " + e.message.replace(/^JSON\.parse: /, ""); box.className = "small err"; return null; }
  }
  $("pol-body").addEventListener("input", polCheck);
  $("pol-name").addEventListener("input", polLock);
  $("pol-new").addEventListener("click", () => {
    state.policy = ""; $("pol-name").value = ""; $("pol-body").value = JSON.stringify(TEMPLATE, null, 2);
    polCheck(); polLock(); $("pol-name").focus(); polList().catch(() => {});
  });
  $("pol-save").addEventListener("click", act(async () => {
    const n = $("pol-name").value.trim(); if (!n) throw new Error("Name the policy");
    const p = polCheck(); if (!p) throw new Error("Fix the rules first");
    await api("PUT", "sys/policies/" + n, p); toast(`Policy “${n}” saved`); state.policy = n; await polList();
  }));
  $("pol-del").addEventListener("click", act(async () => {
    const n = $("pol-name").value.trim();
    if (!confirmed(`Delete policy “${n}”? Tokens that use it lose those permissions.`)) return;
    await api("DELETE", "sys/policies/" + n); toast("Deleted"); $("pol-new").click();
  }));

  // ---------------------------------------------------------------- access
  async function accessShow() {
    const me = (state.me = await api("GET", "auth/token/lookup-self"));
    renderWho();
    const fact = (k, v) => el("div", {}, el("dt", { text: k }), el("dd", {}, v));
    $("tok-facts").replaceChildren(
      fact("Name", me.display_name || "—"),
      fact("Policies", (me.policies || []).map((p) => el("span", { class: "chip", text: p }))),
      fact("Expires", me.expires_at ? `${fmtTime(me.expires_at)} (${fmtDur(me.ttl)})` : "Never"),
      fact("Renewable", me.renewable ? "Yes" : "No"),
      fact("Uses left", me.num_uses ? String(me.num_uses) : "Unlimited"),
      fact("Accessor", el("span", { class: "mono small", text: me.accessor })));
    $("tok-renew").disabled = !me.renewable;
  }
  $("tok-renew").addEventListener("click", act(async () => { await api("POST", "auth/token/renew-self", {}); await accessShow(); toast("Token renewed"); }));
  $("tok-create").addEventListener("submit", act(async () => {
    const policies = $("tc-policies").value.split(",").map((s) => s.trim()).filter(Boolean);
    const body = { policies, ttl: $("tc-ttl").value.trim() || undefined, num_uses: +$("tc-uses").value || 0 };
    if ($("tc-name").value.trim()) body.display_name = $("tc-name").value.trim();
    const r = await api("POST", "auth/token/create", body);
    $("tc-token").textContent = r.client_token; $("tc-out").hidden = false;
  }));
  $("tc-copy").addEventListener("click", () => copy($("tc-token").textContent, "Token copied"));
  $("seal-now").addEventListener("click", act(async () => {
    if (!confirmed("Seal the vault now?\n\nEvery app and user loses access until key holders unseal it again.")) return;
    await api("POST", "sys/seal"); toast("Vault sealed"); await refresh();
  }));

  // ---------------------------------------------------------------- keyboard + polling
  document.addEventListener("keydown", (e) => {
    const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName);
    if (e.key === "/" && !typing && state.view === "kv" && !$("v-kv").hidden) { e.preventDefault(); $("kv-filter").focus(); }
    if ((e.ctrlKey || e.metaKey) && e.key === "s" && !$("v-kv").hidden && !$("kv-editor").hidden) { e.preventDefault(); $("kv-save").click(); }
  });
  setInterval(async () => {
    try {
      const st = await api("GET", "sys/seal-status");
      const changed = !state.status || st.sealed !== state.status.sealed || st.initialized !== state.status.initialized;
      state.status = st; setStatus(st);
      if (changed) await refresh();
      else if (state.me) renderWho();
    } catch { setStatus(null); }
  }, 15000);

  const initial = location.hash.slice(1);
  if (initial) state.view = initial;
  refresh().catch((e) => toast(e.message, true));
})();
