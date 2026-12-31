// unified-auth cutover tests (bun): synthetic IdP stub, redirect,
// callback, scope guards, csrf, old cookie refused. mirror of the
// python test_oidc_auth.py suite.
import { test, expect, beforeAll, afterAll } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { verifyEs256Raw, unb64u } from "../server/oidc_auth.js";

// synthetic IdP stub: authorize/token/userinfo/introspect/jwks over
// local http, es256 id_tokens. grantScopes=null grants everything
// requested; set a list to simulate a read-only principal.
class StubIdP {
  constructor(clientId, clientSecret) {
    this.clientId = clientId;
    this.clientSecret = clientSecret;
    this.principalId = "principal-test-1";
    this.username = "oz";
    this.grantScopes = null;
    this.codes = new Map();
    this.tokens = new Map();
    const { privateKey, publicKey } = crypto.generateKeyPairSync("ec",
      { namedCurve: "P-256" });
    this.priv = privateKey;
    this.jwk = { ...publicKey.export({ format: "jwk" }),
      kid: "stub1", alg: "ES256", use: "sig" };
    const stub = this;
    this.server = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      async fetch(req) {
        const u = new URL(req.url);
        const q = Object.fromEntries(u.searchParams);
        const json = (code, obj) => new Response(JSON.stringify(obj),
          { status: code,
            headers: { "content-type": "application/json" } });
        if (req.method === "GET" && u.pathname === "/authorize") {
          const code = crypto.randomBytes(24).toString("base64url");
          stub.codes.set(code, { challenge: q.code_challenge,
            nonce: q.nonce, scope: q.scope || "",
            redirect_uri: q.redirect_uri, client_id: q.client_id });
          const loc = q.redirect_uri + "?" + new URLSearchParams(
            { code, state: q.state || "" });
          return new Response(null,
            { status: 303, headers: { location: loc } });
        }
        if (req.method === "GET" && u.pathname === "/jwks.json")
          return json(200, { keys: [stub.jwk] });
        if (req.method === "GET" && u.pathname === "/userinfo") {
          const tok = (req.headers.get("authorization") || "").slice(7);
          if (!stub.tokens.has(tok))
            return json(401, { error: "invalid_token" });
          return json(200, { sub: stub.principalId,
            preferred_username: stub.username, name: stub.username,
            roles: ["admin"] });
        }
        if (req.method === "POST") {
          const form = Object.fromEntries(
            new URLSearchParams(await req.text()));
          if (u.pathname === "/token") {
            const row = stub.codes.get(form.code);
            stub.codes.delete(form.code);
            const challenge = crypto.createHash("sha256")
              .update(form.code_verifier || "").digest("base64url");
            if (!row || form.client_id !== stub.clientId ||
                form.client_secret !== stub.clientSecret ||
                form.redirect_uri !== row.redirect_uri ||
                challenge !== row.challenge)
              return json(400, { error: "invalid_grant" });
            const requested = row.scope.split(/\s+/).filter(Boolean);
            const granted = stub.grantScopes === null ? requested
              : requested.filter(s => stub.grantScopes.includes(s) ||
                  s === "openid" || s === "profile");
            const access = crypto.randomBytes(32).toString("base64url");
            stub.tokens.set(access,
              { scope: granted.join(" "), active: true });
            return json(200, { access_token: access,
              token_type: "Bearer", expires_in: 3600,
              scope: granted.join(" "),
              id_token: stub.signIdToken(row.nonce) });
          }
          if (u.pathname === "/introspect") {
            if (form.client_secret !== stub.clientSecret)
              return json(401, { error: "invalid_client" });
            const row = stub.tokens.get(form.token);
            if (!row || !row.active) return json(200, { active: false });
            return json(200, { active: true, sub: stub.principalId,
              client_id: stub.clientId, scope: row.scope });
          }
        }
        return json(404, { error: "not found" });
      } });
    this.issuer = `http://127.0.0.1:${this.server.port}`;
  }
  signIdToken(nonce) {
    const b64u = o => Buffer.from(JSON.stringify(o)).toString("base64url");
    const now = Math.floor(Date.now() / 1000);
    const head = b64u({ alg: "ES256", kid: "stub1", typ: "JWT" });
    const pay = b64u({ iss: this.issuer, sub: this.principalId,
      aud: this.clientId, exp: now + 600, iat: now, nonce,
      preferred_username: this.username, name: this.username });
    const sig = crypto.sign("sha256", Buffer.from(`${head}.${pay}`),
      { key: this.priv, dsaEncoding: "ieee-p1363" })
      .toString("base64url");
    return `${head}.${pay}.${sig}`;
  }
  stop() { this.server.stop(true); }
}

const ROOT = path.dirname(import.meta.dir);
const PORT = 18143;
const BASE = `http://127.0.0.1:${PORT}`;
const AGENT = { authorization: "Bearer tok" };
let stub, proc;

async function req(method, p, body = null, headers = {}, raw = false) {
  const r = await fetch(BASE + p, { method, redirect: "manual",
    headers: { ...(body !== null && !raw
      ? { "content-type": "application/json" } : {}), ...headers },
    body: body === null ? undefined
      : raw ? body : JSON.stringify(body) });
  return [r.status, r.headers, await r.text()];
}
async function login(grantScopes = null) {
  // full oidc flow through the stub; returns [cookie, csrf, info].
  stub.grantScopes = grantScopes;
  const [s, h] = await req("GET", "/login?next=/");
  expect(s).toBe(303);
  const pending = h.get("set-cookie").split(";")[0];
  expect(pending.startsWith("__Host-vault_session_pending=")).toBe(true);
  const loc = h.get("location");
  expect(loc.startsWith(stub.issuer + "/authorize?")).toBe(true);
  const q = new URL(loc).searchParams;
  expect(q.get("client_id")).toBe("vault");
  expect(q.get("code_challenge_method")).toBe("S256");
  expect(q.get("scope")).toContain("vault:requests:accept");
  const authResp = await fetch(loc, { redirect: "manual" });
  expect(authResp.status).toBe(303);
  const cb = authResp.headers.get("location");
  const p = cb.slice(cb.indexOf("/auth/callback"));
  const [s2, h2] = await req("GET", p, null, { cookie: pending });
  expect(s2).toBe(303);
  const cookies = h2.getSetCookie();
  const sess = cookies.find(c => c.startsWith("__Host-vault_session="));
  expect(sess).toContain("HttpOnly");
  expect(sess).toContain("Secure");
  expect(sess).toContain("SameSite=Lax");
  expect(sess).toContain("Max-Age=86400");
  expect(cookies.some(c => c.startsWith("vault_session=;"))).toBe(true);
  const cookie = sess.split(";")[0];
  const [, , body] = await req("GET", "/api/session", null, { cookie });
  const info = JSON.parse(body);
  expect(info.principal_id).toBe("principal-test-1");
  return [cookie, info.csrf, info];
}
async function createRequest() {
  const [s, , b] = await req("POST", "/api/requests", {
    name: "t", purpose: "p",
    fields: [{ name: "K", label: "k", kind: "single-line",
               required: true }],
    scope: { service: "x" }, recipient: "r",
    recipient_pubkey_spki_b64: "ZHVtbXk=" }, AGENT);
  expect(s).toBe(201);
  return JSON.parse(b).request;
}

beforeAll(async () => {
  stub = new StubIdP("vault", "test-client-secret");
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "vault-oidc-"));
  proc = Bun.spawn(["bun", path.join(ROOT, "server/app.js"),
    "--port", String(PORT), "--db", path.join(tmp, "vault.db")], {
    env: { ...process.env, AUTH_ISSUER: stub.issuer,
      AUTH_CLIENT_VAULT_SECRET: "test-client-secret",
      VAULT_OIDC_REDIRECT_URI: BASE + "/auth/callback",
      VAULT_AGENT_TOKEN: "tok", VAULT_CHANNEL: "dev" },
    stdout: "ignore", stderr: "ignore" });
  for (let i = 0; i < 50; i++) {
    try { if ((await req("GET", "/healthz"))[0] === 200) break; }
    catch {}
    await Bun.sleep(100);
  }
});
afterAll(() => { proc.kill(); stub.stop(); });

test("es256 known answer", () => {
  // node-generated vector: anchors the verify (same vector as python suite)
  const jwk = { x: "SzLv3ts9wGBU-4hnW6XtEjn-WvuOqQ9QympvCxGavLw",
                y: "w_q84bOizounueumTRGczAzrPNCu2XBeK5XNgHtSvqY" };
  const tok = "eyJhbGciOiJFUzI1NiIsImtpZCI6InRlc3QxIiwidHlwIjoiSldUIn0" +
    ".eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZSIsInN1YiI6InAxIi" +
    "wiYXVkIjoicG9uZCIsImV4cCI6OTk5OTk5OTk5OSwiaWF0IjoxLCJu" +
    "b25jZSI6Im4xIiwicHJlZmVycmVkX3VzZXJuYW1lIjoib3oifQ" +
    ".WXDqhaLRfEVyKeVNjCZuAuFCua_Ut0prxF4t9tUWGeM6vfq6sktTML" +
    "Zxdk6LFC4sen55RKXw1NKYKIzV2AToPg";
  const [h, p, sig] = tok.split(".");
  expect(verifyEs256Raw(unb64u(jwk.x), unb64u(jwk.y),
    Buffer.from(`${h}.${p}`), unb64u(sig))).toBe(true);
  expect(verifyEs256Raw(unb64u(jwk.x), unb64u(jwk.y),
    Buffer.from(`${h}.${p}x`), unb64u(sig))).toBe(false);
});

test("unauthed redirect and old cookie refused", async () => {
  const [s, h] = await req("GET", "/login?next=/fill/x");
  expect(s).toBe(303);
  expect(h.get("location")).toContain("/authorize?");
  const [, , b] = await req("GET", "/api/session", null,
    { cookie: "vault_session=9999999999.abc" });
  expect(JSON.parse(b).principal_id).toBeNull();
  const [s2] = await req("GET", "/api/requests", null,
    { cookie: "vault_session=9999999999.abc" });
  expect(s2).toBe(401);
  const [, , b3] = await req("POST", "/login", "passcode=pw", {}, true);
  expect(b3.toLowerCase().replace("no passcode", ""))
    .not.toContain("passcode");
});

test("callback full scopes fill and csrf", async () => {
  const [cookie, csrf, info] = await login();
  expect(info.scopes).toContain("vault:requests:accept");
  const r = await createRequest();
  expect((await req("GET", "/api/requests", null, { cookie }))[0]).toBe(200);
  expect((await req("GET", "/api/audit", null, { cookie }))[0]).toBe(200);
  const fill = { ciphertext_b64: "Y3Q=", iv_b64: "aXY=",
    wrapped_key_b64: "d2s=", scope: { service: "x" } };
  const [sCsrf, , bCsrf] = await req("POST",
    `/api/requests/${r.id}/fill`, fill, { cookie });
  expect(sCsrf).toBe(403);
  expect(bCsrf).toContain("csrf");
  const [sFill] = await req("POST", `/api/requests/${r.id}/fill`, fill,
    { cookie, "x-csrf-token": csrf });
  expect(sFill).toBe(200);
  const [, , auditBody] = await req("GET", "/api/audit", null, { cookie });
  const events = JSON.parse(auditBody).audit;
  expect(events.some(e =>
    e.detail.includes("principal=principal-test-1"))).toBe(true);
});

test("read-only cannot accept", async () => {
  const [cookie, csrf] = await login(["vault:requests:read"]);
  const r = await createRequest();
  expect((await req("GET", "/api/requests", null, { cookie }))[0]).toBe(200);
  expect((await req("GET", "/api/audit", null, { cookie }))[0]).toBe(403);
  const fill = { ciphertext_b64: "Y3Q=", iv_b64: "aXY=",
    wrapped_key_b64: "d2s=", scope: { service: "x" } };
  expect((await req("POST", `/api/requests/${r.id}/fill`, fill,
    { cookie, "x-csrf-token": csrf }))[0]).toBe(403);
  expect((await req("POST", `/api/requests/${r.id}/cancel`, {},
    { cookie, "x-csrf-token": csrf }))[0]).toBe(403);
});
