// unified-auth oidc-lite client (spec: unified-auth slice 2).
//
// javascript (bun) port of oidc_auth.py, behavior-parity: authorization
// code + PKCE S256 redirect to the IdP at auth.casuconsulto.click,
// opaque server-side property session (24h, then silent
// re-authorize), scope guards, csrf. properties never see a passcode.
// fail closed: unconfigured client secret or IdP unreachable = no new
// login; existing property sessions keep working until expiry
// (introspection is cached and a network failure never kills a live
// session, an active:false does).
//
// id_token ES256 verification against the IdP jwks via node crypto
// (the python component did pure-python p-256 math; same accept/
// reject surface), plus userinfo for profile. secret + issuer
// override come from the environment at call time: AUTH_ISSUER
// (tests/stub) and the per-client secret var named in the client
// registry. session file format, pending-cookie HMAC construction,
// and cookie strings are byte-identical to the python component, so
// live sessions and in-flight logins survive the port and rollback.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const ISSUER = "https://auth.casuconsulto.click";
export const SESSION_S = 24 * 3600;
export const PENDING_S = 600;
export const INTROSPECT_CACHE_S = 300;
export const HTTP_TIMEOUT_S = 5;

export function b64u(raw) {
  return Buffer.from(raw).toString("base64url");
}
export function unb64u(s) {
  return Buffer.from(String(s), "base64url");
}
function sha(s) {
  return crypto.createHash("sha256").update(String(s)).digest("hex");
}
function rand(n = 32) {
  return b64u(crypto.randomBytes(n));
}
function nowS() {
  return Math.floor(Date.now() / 1000);
}
// python json.dumps default shape (separators ", " / ": ",
// ensure_ascii) for the pending-cookie payload: opaque either way,
// kept identical so cross-version cookies read the same.
export function pyJson(obj) {
  if (obj === null || obj === undefined) return "null";
  if (typeof obj === "boolean") return obj ? "true" : "false";
  if (typeof obj === "number") {
    if (!Number.isFinite(obj)) return obj > 0 ? "Infinity" : obj < 0 ? "-Infinity" : "NaN";
    return Number.isInteger(obj) && Math.abs(obj) < 1e16 ? String(obj) : pyFloat(obj);
  }
  if (typeof obj === "string") return pyJsonString(obj);
  if (Array.isArray(obj)) return "[" + obj.map(pyJson).join(", ") + "]";
  const parts = [];
  for (const [k, v] of Object.entries(obj)) {
    if (v === undefined) continue;
    parts.push(pyJsonString(k) + ": " + pyJson(v));
  }
  return "{" + parts.join(", ") + "}";
}
function pyFloat(n) {
  // python repr(float): shortest round-trip, always a "." or exponent.
  let s = String(n);
  if (/^-?\d+$/.test(s)) s += ".0";
  return s.replace(/e([+-])(\d)$/, "e$10$2");
}
function pyJsonString(s) {
  let out = '"';
  for (const ch of s) {
    const c = ch.codePointAt(0);
    if (ch === '"') out += '\\"';
    else if (ch === "\\") out += "\\\\";
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (ch === "\t") out += "\\t";
    else if (ch === "\b") out += "\\b";
    else if (ch === "\f") out += "\\f";
    else if (c < 0x20) out += "\\u" + c.toString(16).padStart(4, "0");
    else if (c < 0x7f) out += ch;
    else if (c <= 0xffff) out += "\\u" + c.toString(16).padStart(4, "0");
    else {
      const v = c - 0x10000;
      out += "\\u" + (0xd800 + (v >> 10)).toString(16) +
             "\\u" + (0xdc00 + (v & 0x3ff)).toString(16);
    }
  }
  return out + '"';
}

export function scopeAllowed(granted, wanted) {
  // segment-wise scope match; '*:*' and per-segment '*' wildcards.
  const w = wanted.split(":");
  for (const g of granted || []) {
    if (g === "*:*") return true;
    const gp = String(g).split(":");
    if (gp.length === w.length &&
        gp.every((seg, i) => seg === "*" || seg === w[i])) return true;
  }
  return false;
}

export function parseCookies(header) {
  const out = {};
  for (const part of (header || "").split(";")) {
    const t = part.trim();
    const i = t.indexOf("=");
    const k = i < 0 ? t : t.slice(0, i);
    if (k) out[k] = i < 0 ? "" : t.slice(i + 1);
  }
  return out;
}

// ---- es256 (p-256) verify -------------------------------------------
export function verifyEs256Raw(xBytes, yBytes, signed, sigRaw) {
  // ecdsa p-256 sha256 verify; sig is raw r||s (jws form).
  try {
    if (sigRaw.length !== 64) return false;
    const key = crypto.createPublicKey({ format: "jwk", key: {
      kty: "EC", crv: "P-256",
      x: b64u(xBytes), y: b64u(yBytes) } });
    return crypto.verify("sha256", signed,
      { key, dsaEncoding: "ieee-p1363" }, sigRaw);
  } catch { return false; }
}

export class OIDCError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.status = status;
  }
}
class HTTPError extends Error {
  constructor(status) { super("http " + status); this.status = status; }
}

export class OIDCClient {
  // one registered IdP client bound to one property surface.
  // env: mapping read at call time (default process.env).
  // sessionFile: json store of hashed session ids, mode 600;
  // sessionFileVar names an env override. oldCookies: pre-cutover
  // cookie names cleared on callback/logout and never accepted.
  constructor({ clientId, secretVar, redirectUri, scopes, cookie,
                sessionFile = null, sessionFileVar = null,
                oldCookies = [], env = null }) {
    this.clientId = clientId;
    this.secretVar = secretVar;
    this.redirectUri = redirectUri;
    this.scopes = [...scopes];
    this.cookie = cookie;
    this._sessionFile = sessionFile;
    this.sessionFileVar = sessionFileVar;
    this.oldCookies = [...oldCookies];
    this._env = env;
    this._jwks = null; // [issuer, keys, at]
  }
  get env() { return this._env ?? process.env; }
  get issuer() { return (this.env.AUTH_ISSUER || ISSUER).replace(/\/+$/, ""); }
  get secret() { return this.env[this.secretVar] || null; }
  get configured() { return Boolean(this.secret); }
  get sessionFile() {
    if (this.sessionFileVar && this.env[this.sessionFileVar])
      return this.env[this.sessionFileVar];
    return this._sessionFile ||
      path.join("/tmp", `oidc-sessions-${this.clientId}.json`);
  }

  // ---- server-side property sessions (json file, hashed ids) --
  _loadSessions() {
    try {
      const data = JSON.parse(fs.readFileSync(this.sessionFile, "utf8"));
      return data && typeof data === "object" && !Array.isArray(data)
        ? data : {};
    } catch { return {}; }
  }
  _saveSessions(sessions) {
    const file = this.sessionFile;
    fs.mkdirSync(path.dirname(path.resolve(file)),
      { recursive: true, mode: 0o700 });
    const tmp = `${file}.tmp-${process.pid}-${crypto.randomBytes(4).toString("hex")}`;
    const fd = fs.openSync(tmp, "w", 0o600);
    try {
      fs.fchmodSync(fd, 0o600);
      fs.writeFileSync(fd, JSON.stringify(sessions));
    } finally { fs.closeSync(fd); }
    fs.renameSync(tmp, file);
  }
  static _prune(sessions) {
    const t = nowS();
    const out = {};
    for (const [k, v] of Object.entries(sessions))
      if (v && typeof v === "object" && (v.expires_at || 0) > t) out[k] = v;
    return out;
  }
  session(cookieHeader) {
    // live property session dict for the cookie, or null.
    // old pre-cutover cookies are never read.
    const token = parseCookies(cookieHeader)[this.cookie];
    if (!token) return null;
    const s = OIDCClient._prune(this._loadSessions())[sha(token)];
    if (!s) return null;
    return { ...s, id_hash: sha(token) };
  }
  async liveSession(cookieHeader) {
    // session() + cached introspection: definitive active:false
    // kills it, IdP trouble leaves it standing until expiry.
    const s = this.session(cookieHeader);
    if (!s || !s.access_token || !this.configured) return s;
    if (nowS() - (s.introspected_at || 0) < INTROSPECT_CACHE_S) return s;
    let data;
    try {
      data = await this._postForm("/introspect", {
        token: s.access_token, client_id: this.clientId,
        client_secret: this.secret });
    } catch { return s; }
    const sessions = OIDCClient._prune(this._loadSessions());
    if (!data.active) {
      delete sessions[s.id_hash];
      this._saveSessions(sessions);
      return null;
    }
    if (sessions[s.id_hash]) {
      sessions[s.id_hash].introspected_at = nowS();
      this._saveSessions(sessions);
    }
    return s;
  }
  static requireScope(session, scope) {
    return Boolean(session) && scopeAllowed(session.scopes, scope);
  }
  static csrfOk(session, given) {
    const want = (session || {}).csrf || "";
    if (!want || !given) return false;
    const a = Buffer.from(String(given)), b = Buffer.from(want);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }

  // ---- idp http ------------------------------------------------
  async _postForm(p, fields) {
    const r = await fetch(this.issuer + p, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(fields).toString(),
      signal: AbortSignal.timeout(HTTP_TIMEOUT_S * 1000) });
    if (!r.ok) throw new HTTPError(r.status);
    return r.json();
  }
  async _getJson(p, token = null) {
    const r = await fetch(this.issuer + p, {
      headers: token ? { authorization: `Bearer ${token}` } : {},
      signal: AbortSignal.timeout(HTTP_TIMEOUT_S * 1000) });
    if (!r.ok) throw new HTTPError(r.status);
    return r.json();
  }
  async _verifyIdToken(idToken, nonce) {
    const parts = String(idToken || "").split(".");
    if (parts.length !== 3) throw new OIDCError("id_token malformed", 401);
    let header, claims, sig;
    try {
      header = JSON.parse(unb64u(parts[0]).toString("utf8"));
      claims = JSON.parse(unb64u(parts[1]).toString("utf8"));
      sig = unb64u(parts[2]);
    } catch { throw new OIDCError("id_token malformed", 401); }
    if (header.alg !== "ES256") throw new OIDCError("id_token alg", 401);
    if (!this._jwks || this._jwks[0] !== this.issuer ||
        nowS() - this._jwks[2] > 3600) {
      let keys;
      try { keys = (await this._getJson("/jwks.json")).keys || []; }
      catch { throw new OIDCError("jwks fetch failed", 503); }
      this._jwks = [this.issuer, keys, nowS()];
    }
    let jwk = this._jwks[1].find(k => k.kid === header.kid);
    if (!jwk) {
      // key rotation: one forced refresh, then refuse.
      let keys;
      try { keys = (await this._getJson("/jwks.json")).keys || []; }
      catch { throw new OIDCError("jwks fetch failed", 503); }
      this._jwks = [this.issuer, keys, nowS()];
      jwk = keys.find(k => k.kid === header.kid);
      if (!jwk) throw new OIDCError("id_token kid unknown", 401);
    }
    let ok = false;
    try {
      ok = verifyEs256Raw(unb64u(jwk.x), unb64u(jwk.y),
        Buffer.from(`${parts[0]}.${parts[1]}`), sig);
    } catch { ok = false; }
    if (!ok) throw new OIDCError("id_token signature", 401);
    if (claims.iss !== this.issuer || claims.aud !== this.clientId ||
        (claims.exp || 0) < nowS() ||
        (nonce && claims.nonce !== nonce) || !claims.sub)
      throw new OIDCError("id_token claims", 401);
    return claims;
  }

  // ---- login redirect + callback -------------------------------
  _signPending(payload) {
    const body = b64u(pyJson(payload));
    const mac = b64u(crypto.createHmac("sha256",
      this.secret || "unconfigured").update(body).digest());
    return `${body}.${mac}`;
  }
  _readPending(value) {
    if (!value || !value.includes(".")) return null;
    const i = value.lastIndexOf(".");
    const body = value.slice(0, i), mac = value.slice(i + 1);
    const want = b64u(crypto.createHmac("sha256",
      this.secret || "unconfigured").update(body).digest());
    const a = Buffer.from(mac), b = Buffer.from(want);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    let payload;
    try { payload = JSON.parse(unb64u(body).toString("utf8")); }
    catch { return null; }
    return (payload.exp || 0) > nowS() ? payload : null;
  }
  static _safeReturn(r, fallback = "/") {
    if (typeof r === "string" && r.startsWith("/") &&
        !r.startsWith("//") && !r.includes("\\")) return r;
    return fallback;
  }
  _cookie(name, value, maxAge) {
    return `${name}=${value}; Path=/; HttpOnly; Secure; ` +
           `SameSite=Lax; Max-Age=${maxAge}`;
  }
  _clearOld() {
    return this.oldCookies.map(name =>
      ["set-cookie", this._cookie(name, "", 0)]);
  }
  beginLogin(returnTo = "/") {
    // [status, headers, body]: 303 to the IdP authorize, or
    // 503 fail-closed when the client secret is unconfigured.
    if (!this.configured)
      return [503, [["content-type", "text/plain"]],
              "auth client unconfigured"];
    const verifier = rand(48);
    const challenge = b64u(crypto.createHash("sha256")
      .update(verifier).digest());
    const state = rand(24), nonce = rand(24);
    const pending = this._signPending({
      state, nonce, verifier,
      return_to: OIDCClient._safeReturn(returnTo),
      exp: nowS() + PENDING_S });
    const q = new URLSearchParams({
      client_id: this.clientId, response_type: "code",
      redirect_uri: this.redirectUri,
      scope: ["openid", "profile", ...this.scopes].join(" "),
      state, nonce, code_challenge: challenge,
      code_challenge_method: "S256" }).toString();
    return [303, [
      ["location", `${this.issuer}/authorize?${q}`],
      ["set-cookie", this._cookie(
        `${this.cookie}_pending`, pending, PENDING_S)],
    ], ""];
  }
  async handleCallback(query, cookieHeader) {
    // [status, headers, body, session|null]. query: flat dict of
    // first values. mints the 24h property session.
    const q = name => query[name];
    const clearPending = ["set-cookie",
      this._cookie(`${this.cookie}_pending`, "", 0)];
    const fail = (msg, status = 400) => [status,
      [clearPending, ["content-type", "text/plain"]],
      `login failed: ${msg}`, null];
    if (!this.configured) return fail("auth client unconfigured", 503);
    if (q("error")) return fail(String(q("error")), 401);
    const pending = this._readPending(
      parseCookies(cookieHeader)[`${this.cookie}_pending`]);
    if (!pending || q("state") !== pending.state)
      return fail("state mismatch");
    if (!q("code")) return fail("no code");
    let tok;
    try {
      tok = await this._postForm("/token", {
        grant_type: "authorization_code", code: q("code"),
        client_id: this.clientId, client_secret: this.secret,
        redirect_uri: this.redirectUri,
        code_verifier: pending.verifier });
    } catch (e) {
      if (e instanceof HTTPError)
        return fail("token exchange refused", 401);
      return fail("identity provider unreachable", 503);
    }
    let claims;
    try {
      claims = await this._verifyIdToken(tok.id_token, pending.nonce);
    } catch (e) {
      if (e instanceof OIDCError) return fail(e.message, e.status);
      throw e;
    }
    let profile = {};
    try {
      profile = await this._getJson("/userinfo", tok.access_token);
      if (profile.sub != null && profile.sub !== claims.sub)
        return fail("userinfo sub mismatch", 401);
    } catch (e) {
      if (e instanceof OIDCError) throw e;
      profile = {}; // claims suffice
    }
    const token = rand(32);
    const record = {
      principal_id: claims.sub,
      username: claims.preferred_username ||
        profile.preferred_username || null,
      display: claims.name || profile.name || null,
      scopes: (tok.scope || "").split(/\s+/).filter(Boolean),
      roles: profile.roles || [],
      access_token: tok.access_token ?? null,
      csrf: rand(24),
      created_at: nowS(), expires_at: nowS() + SESSION_S,
      introspected_at: nowS(),
    };
    const sessions = OIDCClient._prune(this._loadSessions());
    sessions[sha(token)] = record;
    this._saveSessions(sessions);
    const headers = [["location", pending.return_to || "/"],
      ["set-cookie", this._cookie(this.cookie, token, SESSION_S)],
      clearPending, ...this._clearOld()];
    return [303, headers, "", { ...record, id_hash: sha(token) }];
  }
  endSession(cookieHeader, redirectTo = "/") {
    // [status, headers, body]: drop the server-side session,
    // clear cookies, 303 to redirectTo (local path only).
    const token = parseCookies(cookieHeader)[this.cookie];
    if (token) {
      const sessions = OIDCClient._prune(this._loadSessions());
      delete sessions[sha(token)];
      this._saveSessions(sessions);
    }
    return [303, [
      ["location", OIDCClient._safeReturn(redirectTo)],
      ["set-cookie", this._cookie(this.cookie, "", 0)],
      ...this._clearOld()], ""];
  }
}
