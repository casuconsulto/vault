#!/usr/bin/env bun
// vault — ciphertext-only secret store + blocking human-request slice.
//
// agent declares a secret request (fields, scope, recipient public key);
// oz fills it in the browser, which encrypts before anything leaves the
// page; the store holds ciphertext only. recipient pulls presenting a
// scope contained by the declared scope, decrypts at point of use.
// no escrow: recipient key loss = secret loss.
// spec: specs/vault-secret-store.md (ratified 2026-12-23)
// bun + sqlite (wal). javascript port of server/app.py (2026-12-31):
// routes, auth, cookies, status codes, sqlite schema, env names, and
// crypto formats (browser aes-gcm-256 + rsa-oaep wrap, ecdsa p-256
// der-signed manifest over canonical json) are parity with the python
// component; existing db, identity.pem, and oidc session file carry
// over untouched, and rollback is the python unit.
//
// human login is unified auth (spec unified-auth slice 2): oidc-lite
// code+PKCE against auth.casuconsulto.click, client `vault`, scopes
// vault:requests:read / vault:requests:accept / vault:audit:read.
// no passcode form, no per-host passkey. agent bearer + one-time
// fill-token flows are separate and unchanged.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Database } from "bun:sqlite";
import { OIDCClient, pyJson } from "./oidc_auth.js";

const MAX_BODY = 512 * 1024;
const CFG = {};
const RATE = new Map();
let DB = null;

function env(n) {
  // VAULT_<n> from the environment, or undefined.
  return process.env["VAULT_" + n];
}
function loadEnv(p) {
  // load KEY=VALUE lines from p into process.env without overriding set vars.
  if (p && fs.existsSync(p) && fs.statSync(p).isFile()) {
    for (const raw of fs.readFileSync(p, "utf8").split("\n")) {
      const line = raw.trim();
      if (line && !line.startsWith("#") && line.includes("=")) {
        const i = line.indexOf("=");
        const k = line.slice(0, i).trim();
        const v = line.slice(i + 1).trim().replace(/^"+|"+$/g, "");
        if (!(k in process.env)) process.env[k] = v;
      }
    }
  }
}
function now() {
  // current unix time in whole seconds.
  return Math.floor(Date.now() / 1000);
}
function oidc() {
  // unified-auth client for this surface (registry: client vault).
  const dbDir = path.dirname(path.resolve(CFG.db || "vault.db"));
  return new OIDCClient({
    clientId: env("OIDC_CLIENT_ID") || "vault",
    secretVar: env("OIDC_SECRET_VAR") || "AUTH_CLIENT_VAULT_SECRET",
    redirectUri: env("OIDC_REDIRECT_URI") ||
      "https://vault.casuconsulto.click/auth/callback",
    scopes: ["vault:requests:read", "vault:requests:accept",
             "vault:audit:read"],
    cookie: "__Host-vault_session",
    sessionFile: path.join(dbDir, "oidc-sessions.json"),
    sessionFileVar: "VAULT_OIDC_SESSION_FILE",
    oldCookies: ["vault_session"] });
}
function authConfigured() {
  // true when agent token and the oidc client secret are both set.
  return Boolean(env("AGENT_TOKEN") && oidc().configured);
}
function publicBase() {
  // public base url for fill links: VAULT_PUBLIC_BASE, else config, else the canonical host.
  return (env("PUBLIC_BASE") || CFG.public_base ||
    "https://vault.casuconsulto.click").replace(/\/+$/, "");
}
function db() {
  // the sqlite handle for CFG.db: WAL, busy timeout. one handle per
  // process (bun sqlite is synchronous); schema/file are the python
  // component's, unchanged.
  if (!DB) {
    DB = new Database(CFG.db);
    DB.exec("PRAGMA journal_mode=WAL");
    DB.exec("PRAGMA busy_timeout=5000");
  }
  return DB;
}
function initDb() {
  // create the requests/audit tables if absent. requests hold ciphertext only, never plaintext.
  fs.mkdirSync(path.dirname(path.resolve(CFG.db)), { recursive: true });
  db().exec(`
        CREATE TABLE IF NOT EXISTS requests(
          id TEXT PRIMARY KEY, name TEXT NOT NULL, purpose TEXT NOT NULL DEFAULT '',
          fields TEXT NOT NULL DEFAULT '[]', scope TEXT NOT NULL DEFAULT '{}',
          recipient TEXT NOT NULL DEFAULT '', recipient_pubkey_spki_b64 TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'pending',
          fill_token_hash TEXT, ciphertext_b64 TEXT, iv_b64 TEXT, wrapped_key_b64 TEXT,
          created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
          filled_at INTEGER, last_pulled_at INTEGER, pull_count INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS audit(
          id INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT, name TEXT NOT NULL DEFAULT '',
          event TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
        `);
}
function audit(rid, name, event, detail = "") {
  // append an audit row. detail carries scope/actor words only, never secret values; truncated to 500 chars.
  db().query("INSERT INTO audit(request_id,name,event,detail,created_at) VALUES (?,?,?,?,?)")
    .run(rid, name, event, [...String(detail)].slice(0, 500).join(""), now());
}
function atomic(fn) {
  // one sqlite transaction for a mutation + its audit row, matching
  // the python component's commit boundary.
  return db().transaction(fn)();
}
export function canonical(obj) {
  // canonical json for signing/comparing: sorted keys, tight separators,
  // unicode unescaped (python ensure_ascii=False; also exactly what the
  // fill page's canon() recomputes in the browser).
  if (obj === null || obj === undefined) return "null";
  if (typeof obj === "number" || typeof obj === "boolean")
    return JSON.stringify(obj);
  if (typeof obj === "string") return JSON.stringify(obj);
  if (Array.isArray(obj)) return "[" + obj.map(canonical).join(",") + "]";
  return "{" + Object.keys(obj).sort()
    .map(k => JSON.stringify(k) + ":" + canonical(obj[k])).join(",") + "}";
}
function pyEqual(a, b) {
  // python == for json values: 1 == 1.0 == True, dict key order free.
  const num = v => typeof v === "number" || typeof v === "boolean";
  if (num(a) && num(b)) return Number(a) === Number(b);
  if (a === null || b === null) return a === b;
  if (typeof a !== typeof b) return false;
  if (Array.isArray(a) || Array.isArray(b))
    return Array.isArray(a) && Array.isArray(b) && a.length === b.length &&
      a.every((x, i) => pyEqual(x, b[i]));
  if (typeof a === "object") {
    const ka = Object.keys(a), kb = Object.keys(b);
    return ka.length === kb.length &&
      ka.every(k => k in b && pyEqual(a[k], b[k]));
  }
  return a === b;
}
function isDict(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}
export function scopeContained(presented, declared) {
  // presented scope contained by declared: every presented claim
  // equals the declared claim; list claims (ops) must be subsets.
  // presenting no scope is a mismatch.
  if (!isDict(presented) || !Object.keys(presented).length) return false;
  if (!isDict(declared)) return false;
  for (const [k, v] of Object.entries(presented)) {
    if (!(k in declared)) return false;
    const d = declared[k];
    if (Array.isArray(v) && Array.isArray(d)) {
      if (!v.every(x => d.some(y => pyEqual(x, y)))) return false;
    } else if (isDict(v) && isDict(d)) {
      if (!scopeContained(v, d)) return false;
    } else if (!pyEqual(v, d)) return false;
  }
  return true;
}
// --- vault identity: ecdsa p-256 signing key for request manifests.
// client-side encryption is decided (oz 2026-12-23 12:18 cst): fill
// surfaces retrieve a signed manifest from the vault, verify it against
// the vault identity public key, and encrypt in the browser/widget.
// identity.pem lives beside the db (outside dist), mode 600, generated
// on first boot; VAULT_IDENTITY_KEY overrides the path. the python
// component generated it via openssl (pkcs8 pem); node crypto reads
// that pem and writes the same shape, so the identity — and every
// fill surface pinning its pubkey — survives the port both ways.
const SUITE = "RSA-OAEP-3072-SHA256+AES-256-GCM";
function initIdentity() {
  // load or generate (ecdsa p-256, mode 600) the manifest-signing identity beside the db; publish its spki pubkey in CFG, empty on failure.
  const p = env("IDENTITY_KEY") || path.join(
    path.dirname(path.resolve(CFG.db)), "identity.pem");
  CFG.identity_key = p;
  try {
    if (!fs.existsSync(p)) {
      fs.mkdirSync(path.dirname(path.resolve(p)), { recursive: true });
      const { privateKey } = crypto.generateKeyPairSync("ec",
        { namedCurve: "P-256" });
      fs.writeFileSync(p, privateKey.export(
        { type: "pkcs8", format: "pem" }), { mode: 0o600 });
    }
    fs.chmodSync(p, 0o600);
    const priv = crypto.createPrivateKey(fs.readFileSync(p, "utf8"));
    CFG.identity_priv = priv;
    const der = crypto.createPublicKey(priv)
      .export({ type: "spki", format: "der" });
    CFG.identity_pubkey_spki_b64 = der.toString("base64");
  } catch {
    CFG.identity_pubkey_spki_b64 = "";
    CFG.identity_priv = null;
  }
}
function signManifest(manifest) {
  // ecdsa-sha256 signature over canonical(manifest), base64, der form
  // (openssl dgst -sign output shape). throws if the key is unusable.
  const sig = crypto.sign("sha256",
    Buffer.from(canonical(manifest), "utf8"),
    { key: CFG.identity_priv, dsaEncoding: "der" });
  return sig.toString("base64");
}
function tokenHash(tok) {
  // sha256 hex of a fill token; only the hash is stored.
  return crypto.createHash("sha256").update(tok).digest("hex");
}
function tokenUrlsafe(n) {
  // secrets.token_urlsafe(n): base64url of n random bytes, no padding.
  return crypto.randomBytes(n).toString("base64url");
}
function timingEq(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
function getRequest(rid) {
  return db().query("SELECT * FROM requests WHERE id=?").get(rid) || null;
}
function expireLazy(row) {
  // lazy expiry on read/fill/wait: pending past expires_at -> expired,
  // visible, never deleted. returns fresh row.
  if (row && row.status === "pending" && row.expires_at <= now()) {
    atomic(() => {
      db().query("UPDATE requests SET status='expired', fill_token_hash=NULL WHERE id=?")
        .run(row.id);
      audit(row.id, row.name, "expired");
    });
    return getRequest(row.id);
  }
  return row;
}
function reqDict(r, fillToken = null) {
  // public request dict from a row: no ciphertext, no token hash. fillToken adds the fill_url.
  const d = { id: r.id, name: r.name, purpose: r.purpose,
    fields: JSON.parse(r.fields), scope: JSON.parse(r.scope),
    recipient: r.recipient, status: r.status,
    created_at: r.created_at, expires_at: r.expires_at,
    filled_at: r.filled_at, last_pulled_at: r.last_pulled_at,
    pull_count: r.pull_count };
  if (fillToken) d.fill_url = `${publicBase()}/fill/${r.id}?t=${fillToken}`;
  return d;
}
function esc(s, quote = true) {
  // html.escape(s, quote=True)
  let out = String(s).replace(/&/g, "&amp;")
    .replace(/</g, "&lt;").replace(/>/g, "&gt;");
  if (quote) out = out.replace(/"/g, "&quot;").replace(/'/g, "&#x27;");
  return out;
}
function pyStr(v) {
  // python str() for json scalars (create_request coercions).
  if (v === null || v === undefined) return "";
  if (typeof v === "boolean") return v ? "True" : "False";
  if (typeof v === "number")
    return Number.isInteger(v) ? String(v) : String(v);
  return String(v);
}
function pyTruthy(v) {
  if (Array.isArray(v)) return v.length > 0;
  if (isDict(v)) return Object.keys(v).length > 0;
  return Boolean(v);
}
function trunc(s, n) {
  return [...s].slice(0, n).join("");
}

class Ctx {
  // one http request: login/fill pages plus the agent api
  // (create/wait/fill/cancel/pull/manifest/status/doctor/audit).
  constructor(req, server) {
    this.req = req;
    this.server = server;
    this.method = req.method;
    this.url = new URL(req.url);
    this.path = this.url.pathname;
    this.qs = {};
    for (const [k, v] of this.url.searchParams)
      if (!(k in this.qs)) this.qs[k] = v;
    this._session = undefined;
    this._rawBody = null;
  }
  header(name) { return this.req.headers.get(name) || ""; }
  fillCors() {
    // widget iframe fetch: any origin, no credentials; the
    // one-time fill token is the auth, cors is never auth.
    return { "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET, POST, OPTIONS",
      "access-control-allow-headers": "content-type, x-fill-token",
      "access-control-max-age": "86400" };
  }
  sendJson(code, obj, extra = null) {
    // widget iframe (ios chat, Origin null): manifest/fill/
    // cancel/status/identity carry CORS on every response incl errors, or
    // fetch dies as opaque "Load failed" (oz 2026-12-23).
    if (/^\/api\/(identity|requests\/[^/]+\/(manifest|fill|cancel|status))$/
        .test(this.path.replace(/\/+$/, "")))
      extra = { ...this.fillCors(), ...(extra || {}) };
    const body = pyJson(obj);
    const headers = { "content-type": "application/json",
      "content-length": String(Buffer.byteLength(body)),
      "cache-control": "no-store", ...(extra || {}) };
    return new Response(this.method === "HEAD" ? null : body,
      { status: code, headers });
  }
  sendHtml(code, text, extra = null) {
    const headers = { "content-type": "text/html; charset=utf-8",
      "content-length": String(Buffer.byteLength(text)),
      "cache-control": "no-store", ...(extra || {}) };
    return new Response(this.method === "HEAD" ? null : text,
      { status: code, headers });
  }
  sendHeaders(status, headers, body = "") {
    const h = new Headers();
    for (const [k, v] of headers) h.append(k, v);
    h.set("content-length", String(Buffer.byteLength(body)));
    return new Response(
      body && this.method !== "HEAD" ? Buffer.from(body) : null,
      { status, headers: h });
  }
  async session() {
    // live unified-auth property session dict, or null.
    if (this._session === undefined)
      this._session = await oidc().liveSession(this.header("cookie"));
    return this._session;
  }
  async who() {
    // 'oz' oidc session | 'agent' bearer | null
    const auth = this.header("authorization");
    if (auth.startsWith("Bearer ") && env("AGENT_TOKEN") &&
        timingEq(auth.slice(7), env("AGENT_TOKEN"))) return "agent";
    return (await this.session()) ? "oz" : null;
  }
  async scopeOk(scope) {
    return OIDCClient.requireScope(await this.session(), scope);
  }
  async csrfOk(data = null) {
    const given = this.header("x-csrf-token") ||
      (data || {}).csrf || "";
    return OIDCClient.csrfOk(await this.session(), given);
  }
  rateOk(key, limit = 120) {
    const t = now();
    const hits = (RATE.get(key) || []).filter(x => t - x < 60);
    if (hits.length >= limit) { RATE.set(key, hits); return false; }
    hits.push(t); RATE.set(key, hits); return true;
  }
  clientIp() {
    return this.server.requestIP(this.req)?.address || "";
  }
  bodyJson() {
    const raw = this._rawBody ?? "{}";
    return JSON.parse(raw || "{}");
  }
  agentGate = async () => {
    // null if agent ok, else [code, obj] to send. fails closed.
    if (!env("AGENT_TOKEN"))
      return [503, { ok: false, error: "auth unconfigured" }];
    if ((await this.who()) !== "agent")
      return [401, { ok: false, error: "auth required" }];
    return null;
  };

  async route() {
    // consume POST body up front: handlers that ignore it
    // (fill-token) otherwise corrupt the next keep-alive request.
    if (this.method === "POST") {
      const n = Number(this.header("content-length") || 0);
      if (n > MAX_BODY)
        return this.sendJson(413, { ok: false,
          error: "body exceeds 512kb cap" });
      const raw = await this.req.text();
      if (Buffer.byteLength(raw) > MAX_BODY)
        return this.sendJson(413, { ok: false,
          error: "body exceeds 512kb cap" });
      this._rawBody = raw || "{}";
    }
    try { return await this._route(); }
    catch (e) {
      return this.sendJson(500, { ok: false, error: String(e.message || e) });
    }
  }

  async _route() {
    const pathname = this.path.replace(/\/+$/, "") || "/";
    const method = this.method;
    const qs = this.qs;
    if (pathname === "/healthz") {
      return this.sendJson(200, { ok: true, service: "vault",
        channel: env("CHANNEL") || CFG.channel || "dev",
        auth_configured: authConfigured(),
        oidc_configured: oidc().configured });
    }
    if (pathname === "/.deploy-token" || pathname.startsWith("/assets/")) {
      const fp = path.join(CFG.root || "", pathname.replace(/^\//, ""));
      if (CFG.root && fs.existsSync(fp) && fs.statSync(fp).isFile() &&
          path.resolve(fp).startsWith(path.resolve(CFG.root))) {
        const ctype = { png: "image/png", svg: "image/svg+xml" }
          [fp.split(".").pop()] || "text/plain";
        const body = fs.readFileSync(fp);
        return new Response(method === "HEAD" ? null : body, {
          status: 200,
          headers: { "content-type": ctype,
            "content-length": String(body.length),
            "cache-control": pathname === "/.deploy-token"
              ? "no-store" : "public, max-age=3600" } });
      }
      return this.sendJson(404, { ok: false, error: "not found" });
    }
    if (pathname === "/login" && (method === "GET" || method === "HEAD")) {
      if (await this.session()) {
        let nxt = qs.next ?? "/";
        if (!nxt.startsWith("/") || nxt.startsWith("//") ||
            nxt.includes("\\")) nxt = "/";
        return this.sendHeaders(303, [["location", nxt]], "");
      }
      const [status, headers, body] = oidc().beginLogin(qs.next ?? "/");
      return this.sendHeaders(status, headers, body);
    }
    if (pathname === "/auth/callback" && method === "GET") {
      const [status, headers, body, sess] = await oidc()
        .handleCallback(qs, this.header("cookie"));
      if (sess) audit(null, "", "oidc-login",
        "principal=" + String(sess.principal_id));
      return this.sendHeaders(status, headers, body);
    }
    if (pathname === "/logout" && (method === "GET" || method === "POST")) {
      if (method === "POST" && (await this.session()) &&
          !(await this.csrfOk()))
        return this.sendJson(403, { ok: false, error: "csrf required" });
      const [status, headers, body] = oidc()
        .endSession(this.header("cookie"), "/");
      return this.sendHeaders(status, headers, body);
    }
    if (pathname === "/api/session" && method === "GET") {
      const sess = await this.session();
      return this.sendJson(200, { ok: true, who: await this.who(),
        principal_id: sess ? sess.principal_id : null,
        username: sess ? (sess.username ?? null) : null,
        scopes: sess ? (sess.scopes ?? null) : [],
        csrf: sess ? (sess.csrf ?? null) : null });
    }
    if (pathname === "/" && (method === "GET" || method === "HEAD")) {
      return this.sendHtml(200, indexPage(await this.session()));
    }
    let m = pathname.match(/^\/fill\/([A-Za-z0-9_-]+)$/);
    if (m && method === "GET") return this.fillPage(m[1], qs.t ?? "");
    // ---- api ----
    if (pathname === "/api/identity" && method === "GET") {
      if (!CFG.identity_pubkey_spki_b64)
        return this.sendJson(501, { ok: false, error: "identity unavailable" });
      return this.sendJson(200, { ok: true,
        identity_pubkey_spki_b64: CFG.identity_pubkey_spki_b64,
        alg: "ECDSA-P256-SHA256" });
    }
    if (pathname === "/api/doctor" && method === "GET") {
      const g = await this.agentGate();
      if (g) return this.sendJson(g[0], g[1]);
      return this.doctor();
    }
    if (pathname === "/api/audit" && method === "GET") {
      if ((await this.who()) !== "agent" &&
          !(await this.scopeOk("vault:audit:read"))) {
        if (!env("AGENT_TOKEN") && !oidc().configured)
          return this.sendJson(503, { ok: false, error: "auth unconfigured" });
        return this.sendJson((await this.session()) ? 403 : 401,
          { ok: false, error: "vault:audit:read required" });
      }
      const rows = db().query(
        "SELECT * FROM audit ORDER BY id DESC LIMIT 100").all();
      return this.sendJson(200, { ok: true, audit: rows.map(r => ({
        id: r.id, request_id: r.request_id, name: r.name,
        event: r.event, detail: r.detail, created_at: r.created_at })) });
    }
    if (pathname === "/api/requests" && method === "POST") {
      const g = await this.agentGate();
      if (g) return this.sendJson(g[0], g[1]);
      return this.createRequest();
    }
    if (pathname === "/api/requests" && method === "GET") {
      if ((await this.who()) !== "agent" &&
          !(await this.scopeOk("vault:requests:read")))
        return this.sendJson((await this.session()) ? 403 : 401,
          { ok: false, error: "vault:requests:read required" });
      const rows = db().query(
        "SELECT * FROM requests ORDER BY created_at DESC").all();
      return this.sendJson(200, { ok: true,
        requests: rows.map(r => reqDict(expireLazy(r))) });
    }
    m = pathname.match(/^\/api\/requests\/([A-Za-z0-9_-]+)(?:\/(wait|fill-token|fill|cancel|pull|manifest|status))?$/);
    if (m) {
      const rid = m[1], action = m[2];
      if (action === "fill" && method === "POST") return this.fill(rid);
      if (action === "cancel" && method === "POST") return this.cancel(rid);
      if (action === "status" && method === "GET")
        return this.requestStatus(rid, qs);
      if (action === "manifest" && method === "GET")
        return this.manifest(rid, qs);
      if (!action && method === "GET" &&
          (await this.who()) !== "agent" &&
          !(await this.scopeOk("vault:requests:read")))
        return this.sendJson((await this.session()) ? 403 : 401,
          { ok: false, error: "vault:requests:read required" });
      const g = !(!action && method === "GET")
        ? await this.agentGate() : null;
      if (g) return this.sendJson(g[0], g[1]);
      if (!action && method === "GET") {
        let row = getRequest(rid);
        if (!row)
          return this.sendJson(404, { ok: false, error: "unknown request" });
        row = expireLazy(row);
        return this.sendJson(200, { ok: true, request: reqDict(row) });
      }
      if (action === "wait" && method === "GET") return this.wait(rid, qs);
      if (action === "fill-token" && method === "POST") {
        let row = getRequest(rid);
        if (!row)
          return this.sendJson(404, { ok: false, error: "unknown request" });
        row = expireLazy(row);
        if (row.status !== "pending")
          return this.sendJson(409,
            { ok: false, error: "request is " + row.status });
        const tok = tokenUrlsafe(32);
        atomic(() => {
          db().query("UPDATE requests SET fill_token_hash=? WHERE id=?")
            .run(tokenHash(tok), rid);
          audit(rid, row.name, "fill-token-minted");
        });
        row = getRequest(rid);
        return this.sendJson(200, { ok: true, fill_token: tok,
          fill_url: reqDict(row, tok).fill_url });
      }
      if (action === "pull" && method === "POST") return this.pull(rid);
      return this.sendJson(405, { ok: false, error: "method not allowed" });
    }
    return this.sendJson(404, { ok: false, error: "not found" });
  }

  createRequest() {
    if (!this.rateOk("create"))
      return this.sendJson(429, { ok: false, error: "rate limit" });
    const data = this.bodyJson();
    const name = trunc(pyStr(data.name).trim(), 200);
    const purpose = trunc(pyStr(data.purpose), 500);
    const fields = data.fields;
    const scope = data.scope;
    const recipient = trunc(pyStr(data.recipient).trim(), 200);
    const pubkey = pyStr(data.recipient_pubkey_spki_b64).trim();
    if (!name)
      return this.sendJson(400, { ok: false, error: "name required" });
    if (!Array.isArray(fields) || !fields.length)
      return this.sendJson(400, { ok: false, error: "fields required" });
    for (const f of fields)
      if (!isDict(f) || !pyTruthy(f.name))
        return this.sendJson(400,
          { ok: false, error: "each field needs a name" });
    if (!isDict(scope) || !Object.keys(scope).length)
      return this.sendJson(400, { ok: false, error: "scope required" });
    if (!recipient)
      return this.sendJson(400, { ok: false, error: "recipient required" });
    if (!pubkey)
      return this.sendJson(400,
        { ok: false, error: "recipient_pubkey_spki_b64 required" });
    let hours;
    const rawHours = "expires_hours" in data ? data.expires_hours : 72;
    if (typeof rawHours === "boolean") hours = rawHours ? 1 : 0;
    else if (typeof rawHours === "number") hours = rawHours;
    else if (typeof rawHours === "string" && rawHours.trim() !== "" &&
             !Number.isNaN(Number(rawHours))) hours = Number(rawHours);
    else return this.sendJson(400,
      { ok: false, error: "expires_hours must be a number" });
    if (hours <= 0)
      return this.sendJson(400,
        { ok: false, error: "expires_hours must be positive" });
    const rid = tokenUrlsafe(18);
    const tok = tokenUrlsafe(32);
    const t = now();
    const cleanFields = fields.map(f => ({
      name: trunc(pyStr(f.name), 200),
      label: trunc(pyStr(f.label || f.name), 200),
      kind: trunc(pyStr(f.kind || "single-line"), 50),
      required: pyTruthy("required" in f ? f.required : true) }));
    atomic(() => {
      db().query("INSERT INTO requests(id,name,purpose,fields,scope,recipient," +
        "recipient_pubkey_spki_b64,status,fill_token_hash,created_at,expires_at) " +
        "VALUES (?,?,?,?,?,?,?,'pending',?,?,?)")
        .run(rid, name, purpose, canonical(cleanFields), canonical(scope),
          recipient, pubkey, tokenHash(tok), t,
          t + Math.trunc(hours * 3600));
      audit(rid, name, "created", "recipient=" + recipient);
    });
    return this.sendJson(201,
      { ok: true, request: reqDict(getRequest(rid), tok) });
  }
  async wait(rid, qs) {
    let timeout = Number(qs.timeout ?? "25");
    if (Number.isNaN(timeout)) timeout = 25;
    timeout = Math.max(0, Math.min(timeout, 60));
    const deadline = Date.now() + timeout * 1000;
    while (true) {
      let row = getRequest(rid);
      if (!row)
        return this.sendJson(404, { ok: false, error: "unknown request" });
      row = expireLazy(row);
      if (row.status !== "pending" || Date.now() >= deadline)
        return this.sendJson(200, { ok: true, request: reqDict(row) });
      await Bun.sleep(250);
    }
  }
  async fill(rid) {
    const cors = this.fillCors();
    if (!this.rateOk("fill:" + this.clientIp()))
      return this.sendJson(429, { ok: false, error: "rate limit" }, cors);
    let data;
    try { data = this.bodyJson(); }
    catch { return this.sendJson(400, { ok: false, error: "bad json" }, cors); }
    let row = getRequest(rid);
    if (!row)
      return this.sendJson(404, { ok: false, error: "unknown request" }, cors);
    row = expireLazy(row);
    const tok = this.header("x-fill-token") || pyStr(data.fill_token);
    const tokOk = Boolean(tok && row.fill_token_hash &&
      timingEq(tokenHash(tok), row.fill_token_hash));
    if (!tokOk) {
      if (!(await this.scopeOk("vault:requests:accept")))
        return this.sendJson((await this.session()) ? 403 : 401,
          { ok: false, error: "vault:requests:accept required" }, cors);
      if (!(await this.csrfOk(data)))
        return this.sendJson(403, { ok: false, error: "csrf required" }, cors);
    }
    if (row.status === "expired")
      return this.sendJson(410, { ok: false, error: "request expired" }, cors);
    if (row.status !== "pending")
      return this.sendJson(409,
        { ok: false, error: "request is " + row.status }, cors);
    const declared = JSON.parse(row.scope);
    if ("plaintext_fields" in data || data.encryption === "vault-side")
      return this.sendJson(400, { ok: false, error:
        "plaintext fill refused: client-side encryption required" }, cors);
    if (!pyEqual(data.scope, declared))
      return this.sendJson(400,
        { ok: false, error: "scope must equal declared scope" }, cors);
    const ct = pyStr(data.ciphertext_b64), iv = pyStr(data.iv_b64),
          wk = pyStr(data.wrapped_key_b64);
    if (!ct || !iv || !wk)
      return this.sendJson(400, { ok: false,
        error: "ciphertext_b64, iv_b64, wrapped_key_b64 required" }, cors);
    // ciphertext only is stored; the one-time token is consumed.
    const sess = await this.session();
    atomic(() => {
      db().query("UPDATE requests SET status='filled', ciphertext_b64=?, iv_b64=?, " +
        "wrapped_key_b64=?, filled_at=?, fill_token_hash=NULL WHERE id=?")
        .run(ct, iv, wk, now(), rid);
      audit(rid, row.name, "filled",
        "via=" + (sess && !tokOk
          ? "session principal=" + String(sess.principal_id)
          : "fill-token"));
    });
    return this.sendJson(200,
      { ok: true, request: reqDict(getRequest(rid)) }, cors);
  }
  async cancel(rid) {
    // oz's answer, distinct from expired/denied: terminal,
    // waiter wakes with status cancelled. agent bearer may
    // also cancel (oz 2026-12-23: dummy/test requests are
    // agent-created noise; withdrawing one is strictly less
    // authority than create/fill-token-mint/pull, and doctor
    // should not nag until expiry for known dummies).
    const cors = this.fillCors();
    if (!this.rateOk("cancel:" + this.clientIp()))
      return this.sendJson(429, { ok: false, error: "rate limit" }, cors);
    let data;
    try { data = this.bodyJson(); } catch { data = {}; }
    let row = getRequest(rid);
    if (!row)
      return this.sendJson(404, { ok: false, error: "unknown request" }, cors);
    row = expireLazy(row);
    const tok = this.header("x-fill-token") || pyStr(data.fill_token);
    const tokOk = Boolean(tok && row.fill_token_hash &&
      timingEq(tokenHash(tok), row.fill_token_hash));
    const who = await this.who();
    if (who !== "agent" && !tokOk) {
      if (!(await this.scopeOk("vault:requests:accept")))
        return this.sendJson((await this.session()) ? 403 : 401,
          { ok: false, error: "vault:requests:accept required" }, cors);
      if (!(await this.csrfOk(data)))
        return this.sendJson(403, { ok: false, error: "csrf required" }, cors);
    }
    if (row.status === "cancelled")
      return this.sendJson(200, { ok: true, request: reqDict(row) }, cors);
    if (row.status === "expired")
      return this.sendJson(410, { ok: false, error: "request expired" }, cors);
    if (row.status !== "pending")
      return this.sendJson(409,
        { ok: false, error: "request is " + row.status }, cors);
    const sess = await this.session();
    atomic(() => {
      db().query("UPDATE requests SET status='cancelled' WHERE id=?")
        .run(rid);
      audit(rid, row.name, "cancelled",
        "via=" + (who === "oz" && !tokOk
          ? "session principal=" + String(sess.principal_id)
          : who === "agent" ? "agent" : "fill-token"));
    });
    return this.sendJson(200,
      { ok: true, request: reqDict(getRequest(rid)) }, cors);
  }
  async requestStatus(rid, qs) {
    // status only, fill-token or oz session: widget load
    // check so server state (cancelled/filled) is
    // authoritative even if widget state was lost.
    const cors = this.fillCors();
    let row = getRequest(rid);
    if (!row)
      return this.sendJson(404, { ok: false, error: "unknown request" }, cors);
    row = expireLazy(row);
    const tok = this.header("x-fill-token") || (qs.t ?? "");
    const tokOk = Boolean(tok && row.fill_token_hash &&
      timingEq(tokenHash(tok), row.fill_token_hash));
    if (!tokOk && !(await this.scopeOk("vault:requests:read")) &&
        !(await this.scopeOk("vault:requests:accept")))
      return this.sendJson((await this.session()) ? 403 : 401,
        { ok: false, error: "vault:requests:read required" }, cors);
    return this.sendJson(200,
      { ok: true, id: rid, status: row.status }, cors);
  }
  pull(rid) {
    const data = this.bodyJson();
    let row = getRequest(rid);
    if (!row)
      return this.sendJson(404, { ok: false, error: "unknown request" });
    row = expireLazy(row);
    const declared = JSON.parse(row.scope);
    const presented = isDict(data) ? data.scope : null;
    if (!scopeContained(presented, declared)) {
      audit(rid, row.name, "pull-refused",
        "presented=" + trunc(canonical(presented), 300));
      return this.sendJson(403, { ok: false, error: "scope mismatch" });
    }
    if (row.status !== "filled") {
      audit(rid, row.name, "pull-refused", "status=" + row.status);
      return this.sendJson(409,
        { ok: false, error: "request is " + row.status });
    }
    atomic(() => {
      db().query("UPDATE requests SET last_pulled_at=?, pull_count=pull_count+1 WHERE id=?")
        .run(now(), rid);
      audit(rid, row.name, "pulled", "recipient=" + row.recipient);
    });
    return this.sendJson(200, { ok: true, name: row.name,
      fields: JSON.parse(row.fields), scope: declared,
      ciphertext_b64: row.ciphertext_b64, iv_b64: row.iv_b64,
      wrapped_key_b64: row.wrapped_key_b64, filled_at: row.filled_at });
  }
  async manifest(rid, qs) {
    if (!CFG.identity_pubkey_spki_b64)
      return this.sendJson(501, { ok: false, error: "identity unavailable" });
    let row = getRequest(rid);
    if (!row)
      return this.sendJson(404, { ok: false, error: "unknown request" });
    row = expireLazy(row);
    const tok = this.header("x-fill-token") || (qs.t ?? "");
    const tokOk = Boolean(tok && row.fill_token_hash &&
      timingEq(tokenHash(tok), row.fill_token_hash));
    if (!tokOk && !(await this.scopeOk("vault:requests:read")) &&
        !(await this.scopeOk("vault:requests:accept")))
      return this.sendJson((await this.session()) ? 403 : 401,
        { ok: false, error: "vault:requests:read required" });
    if (row.status === "expired")
      return this.sendJson(410, { ok: false, error: "request expired" });
    if (row.status !== "pending")
      return this.sendJson(409,
        { ok: false, error: "request is " + row.status });
    const manifest = { request_id: row.id, name: row.name,
      purpose: row.purpose, fields: JSON.parse(row.fields),
      scope: JSON.parse(row.scope), recipient: row.recipient,
      recipient_pubkey_spki_b64: row.recipient_pubkey_spki_b64,
      suite: SUITE,
      fill_endpoint: `/api/requests/${row.id}/fill`,
      cancel_endpoint: `/api/requests/${row.id}/cancel`,
      expires_at: row.expires_at, template_version: 1,
      sig_format: "ecdsa-der" };
    let sig;
    try { sig = signManifest(manifest); }
    catch {
      return this.sendJson(501, { ok: false, error: "identity unavailable" });
    }
    return this.sendJson(200, { ok: true, manifest,
      signature_b64: sig,
      identity_pubkey_spki_b64: CFG.identity_pubkey_spki_b64 });
  }
  doctor() {
    const t = now();
    const rows = db().query(
      "SELECT * FROM requests ORDER BY created_at").all()
      .map(r => expireLazy(r));
    const refused = db().query(
      "SELECT * FROM audit WHERE event='pull-refused' " +
      "AND created_at>? ORDER BY id DESC LIMIT 20").all(t - 7 * 86400);
    const flags = { unfilled: [], filled_never_pulled: [],
      expired_unfilled: [], pull_refused_recent: [] };
    for (const r of rows) {
      const base = { id: r.id, name: r.name, recipient: r.recipient,
        status: r.status, age_seconds: t - r.created_at,
        created_at: r.created_at, expires_at: r.expires_at };
      if (r.status === "pending") {
        base.expires_in_seconds = r.expires_at - t;
        base.expiry_approaching = (r.expires_at - t) < 24 * 3600;
        flags.unfilled.push(base);
      } else if (r.status === "filled" && !r.last_pulled_at) {
        base.filled_at = r.filled_at;
        flags.filled_never_pulled.push(base);
      } else if (r.status === "expired") {
        flags.expired_unfilled.push(base);
      }
    }
    flags.pull_refused_recent = refused.map(r => ({
      request_id: r.request_id, name: r.name,
      detail: r.detail, created_at: r.created_at }));
    return this.sendJson(200, { ok: true, flags });
  }
  async fillPage(rid, tok) {
    let row = getRequest(rid);
    if (!row)
      return this.sendHtml(404, page("vault", "<p>unknown request</p>"));
    row = expireLazy(row);
    const tokOk = Boolean(tok && row.fill_token_hash &&
      timingEq(tokenHash(tok), row.fill_token_hash));
    if (!tokOk && !(await this.scopeOk("vault:requests:read")) &&
        !(await this.scopeOk("vault:requests:accept"))) {
      if (await this.session())
        return this.sendHtml(403, page("vault",
          "<p>vault:requests:read scope required</p>"));
      const [status, headers, body] = oidc().beginLogin(
        `/fill/${rid}` + (tok ? `?t=${tok}` : ""));
      return this.sendHeaders(status, headers, body);
    }
    if (row.status !== "pending")
      return this.sendHtml(200, page("vault",
        `<h1>${esc(row.name)}</h1><p>${esc(row.status)}</p>`));
    const sess = await this.session();
    const csrf = sess && !tokOk ? sess.csrf : "";
    return this.sendHtml(200, fillHtml(row, tokOk ? tok : "", csrf));
  }
}

function page(title, inner) {
  // wrap inner html in the page shell (inline css, favicon).
  return `<!doctype html><html lang=en><head><meta charset=utf-8>
<title>${esc(title)}</title>
<meta name=viewport content="width=device-width,initial-scale=1">
<link rel=icon href=/assets/favicon.svg>
<style>body{font-family:system-ui;background:#0d1014;color:#eee;max-width:640px;
margin:2rem auto;padding:0 1rem;line-height:1.5}input,textarea{width:100%;
box-sizing:border-box;background:#161b22;color:#eee;border:1px solid #333;
border-radius:6px;padding:.6rem;margin:.25rem 0 1rem;font:inherit}
button{background:#1db954;border:0;border-radius:6px;padding:.7rem 1.4rem;
font:inherit;cursor:pointer}code,pre{background:#161b22;border-radius:6px;
padding:.1rem .35rem}pre{padding:.8rem;overflow-x:auto}a{color:#8cf}
label{display:block}</style></head><body>${inner}</body></html>`;
}
function indexPage(sess = null) {
  // public landing page with og/twitter metadata.
  const base = publicBase();
  const who = sess
    ? `<p>logged in as ${esc(String(sess.username || sess.principal_id))}</p>` +
      `<form method=post action=/logout><input type=hidden name=csrf ` +
      `value="${esc(sess.csrf, true)}">` +
      "<button>log out</button></form>"
    : '<p><a href=/login>log in</a></p>';
  const inner = `<h1>vault</h1>
<p>sealed secret requests. an agent declares what it needs, oz fills it
in the browser, the store holds ciphertext only.</p>
${who}
<p><a href=/healthz>healthz</a></p>`;
  const head = `<meta name=description content="sealed secret requests: fill in the browser, ciphertext only at rest.">
<meta property="og:title" content="vault">
<meta property="og:description" content="sealed secret requests: fill in the browser, ciphertext only at rest.">
<meta property="og:url" content="${base}/">
<meta property="og:image" content="${base}/assets/og.png">
<meta property="og:image:alt" content="vault wordmark, sealed envelope on dark grid">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:image" content="${base}/assets/og.png">
<meta name="theme-color" content="#0d1014">
`;
  return page("vault", inner).replace("<link rel=icon", head + "<link rel=icon");
}
function sortedPretty(obj) {
  // json.dumps(obj, indent=2, sort_keys=True) shape for the scope block.
  const sort = v => Array.isArray(v) ? v.map(sort)
    : isDict(v) ? Object.fromEntries(Object.keys(v).sort()
        .map(k => [k, sort(v[k])])) : v;
  return JSON.stringify(sort(obj), null, 2);
}
function fillHtml(row, tok, csrf = "") {
  // fill page: verifies the signed manifest against the pinned identity pubkey in-page, then encrypts client-side (suite in SUITE) before posting ciphertext.
  // fill page uses the same signed-manifest flow as the widget: fetch
  // manifest, verify ecdsa signature against the identity pubkey
  // pinned here at render (page is served by vault itself), refuse
  // mismatch / unknown suite, then encrypt client-side.
  const scope = JSON.parse(row.scope);
  const inner = `<h1>${esc(row.name)}</h1>
<p>${esc(row.purpose)}</p>
<p>recipient: <code>${esc(row.recipient)}</code></p>
<p>scope</p><pre>${esc(sortedPretty(scope))}</pre>
<form id=fill><div id=fields></div>
<button id=go disabled>seal + send</button></form>
<p id=status>checking request…</p>
<script>
const RID=${JSON.stringify(row.id)}, TOK=${JSON.stringify(tok)}, CSRF=${JSON.stringify(csrf)},
PIN=${JSON.stringify(CFG.identity_pubkey_spki_b64 || "")},
SUITE=${JSON.stringify(SUITE)};
const b64d=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const b64e=b=>{let s='';const u=new Uint8Array(b);
for(let i=0;i<u.length;i+=8192)s+=String.fromCharCode(...u.subarray(i,i+8192));
return btoa(s);};
const canon=o=>Array.isArray(o)?'['+o.map(canon).join(',')+']'
:(o&&typeof o==='object')?'{'+Object.keys(o).sort().map(
k=>JSON.stringify(k)+':'+canon(o[k])).join(',')+'}':JSON.stringify(o);
// openssl emits der ecdsa sigs; webcrypto wants raw r||s.
const der2raw=d=>{let i=2;const rd=()=>{const l=d[i+1];
let v=d.subarray(i+2,i+2+l);i+=2+l;
while(v.length>32&&v[0]===0)v=v.subarray(1);
const o=new Uint8Array(32);o.set(v,32-v.length);return o;};
const r=rd(),s=rd(),o=new Uint8Array(64);o.set(r);o.set(s,32);return o;};
let M=null;
(async()=>{
 const st=document.getElementById('status');
 try{
  const headers=TOK?{'x-fill-token':TOK}:{};
  const r=await fetch('/api/requests/'+RID+'/manifest',{headers});
  if(!r.ok)throw new Error((await r.json()).error||r.status);
  const d=await r.json(); M=d.manifest;
  if(M.request_id!==RID||M.suite!==SUITE)
   throw new Error('manifest mismatch');
  const pin=await crypto.subtle.importKey('spki',b64d(PIN),
   {name:'ECDSA',namedCurve:'P-256'},false,['verify']);
  const ok=await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},pin,
   der2raw(b64d(d.signature_b64)),
   new TextEncoder().encode(canon(M)));
  if(!ok)throw new Error('manifest signature mismatch');
  const box=document.getElementById('fields');
  for(const f of M.fields){
   const lab=document.createElement('label');
   lab.textContent=f.label||f.name;
   // secret fields: autocomplete=off, not current-password — these
   // are new secrets being handed over, not a login to recall.
   const el=document.createElement(f.kind==='multiline'?'textarea':'input');
   if(f.kind!=='multiline')el.type='password';
   el.dataset.field=f.name;el.autocomplete='off';
   if(f.required)el.required=true;
   lab.appendChild(el);box.appendChild(lab);
  }
  document.getElementById('go').disabled=false;
  st.textContent='';
 }catch(err){st.textContent='refused: '+err.message;}
})();
document.getElementById('fill').onsubmit=async e=>{
 e.preventDefault();
 const st=document.getElementById('status');
 if(!M)return;
 const els=[...document.querySelectorAll('[data-field]')];
 const fields={};
 for(const el of els)fields[el.dataset.field]=el.value;
 try{
  const pub=await crypto.subtle.importKey('spki',
   b64d(M.recipient_pubkey_spki_b64),
   {name:'RSA-OAEP',hash:'SHA-256'},false,['encrypt']);
  const aes=await crypto.subtle.generateKey(
   {name:'AES-GCM',length:256},true,['encrypt']);
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const aad=new TextEncoder().encode(canon(M.scope));
  const ct=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad},
   aes,new TextEncoder().encode(JSON.stringify({fields})));
  const raw=await crypto.subtle.exportKey('raw',aes);
  const wrapped=await crypto.subtle.encrypt({name:'RSA-OAEP'},pub,raw);
  const headers={'content-type':'application/json'};
  if(CSRF)headers['x-csrf-token']=CSRF;
  if(TOK)headers['x-fill-token']=TOK;
  const r=await fetch(M.fill_endpoint,{method:'POST',headers,
   body:JSON.stringify({ciphertext_b64:b64e(ct),iv_b64:b64e(iv),
    wrapped_key_b64:b64e(wrapped),scope:M.scope})});
  if(!r.ok)throw new Error((await r.json()).error||r.status);
  for(const el of els)el.value='';
  st.textContent='sealed.';
 }catch(err){st.textContent='failed: '+err.message;}
};
</script>`;
  return page("vault — " + row.name, inner);
}

function main() {
  // parse args, load env file, init db + identity, serve on 127.0.0.1:--port forever.
  const args = process.argv.slice(2);
  const opt = { port: 8142, db: "vault.db", env: "", root: "" };
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--port") opt.port = Number(args[++i]);
    else if (args[i] === "--db") opt.db = args[++i];
    else if (args[i] === "--env") opt.env = args[++i];
    else if (args[i] === "--root") opt.root = args[++i];
  }
  loadEnv(opt.env);
  Object.assign(CFG, { root: opt.root, db: opt.db,
    channel: env("CHANNEL") || "dev",
    public_base: env("PUBLIC_BASE") || "" });
  initDb(); initIdentity();
  Bun.serve({
    hostname: "127.0.0.1",
    port: opt.port,
    async fetch(req, server) {
      if (req.method === "OPTIONS") {
        const p = new URL(req.url).pathname.replace(/\/+$/, "");
        const ctx = new Ctx(req, server);
        if (/^\/api\/(identity|requests\/[^/]+\/(manifest|fill|cancel|status))$/.test(p)) {
          return new Response(null, { status: 204, headers: {
            ...ctx.fillCors(), "content-length": "0" } });
        }
        return ctx.sendJson(403, { ok: false, error: "origin not allowed" });
      }
      if (!["GET", "HEAD", "POST"].includes(req.method)) {
        // python BaseHTTPRequestHandler answered unimplemented
        // methods 501; keep the status, body shape is ours.
        return new Response(null, { status: 501,
          headers: { "content-length": "0" } });
      }
      return new Ctx(req, server).route();
    },
  });
  console.log("vault on", opt.port);
}

if (import.meta.main) main();
