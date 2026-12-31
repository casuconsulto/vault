// vault api tests (bun): mirror of the python test_app.py suite,
// plus the client-side crypto round-trip the python suite could not
// do with stdlib (rsa-oaep wrap + aes-gcm-256, manifest verify).
import { test, expect, beforeAll, afterAll } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";

const ROOT = path.dirname(import.meta.dir);
const PORT = 18142;
const AGENT = { authorization: "Bearer tok" };
const SCOPE = { service: "casu-dns", domain: "casuconsulto.click",
  ops: ["dns-read", "dns-write"], env: "prod" };
const DUMMY_CT = Buffer.from("dummy-ciphertext-bytes").toString("base64");
const DUMMY_IV = Buffer.alloc(12, 1).toString("base64");
const DUMMY_WK = Buffer.from("dummy-wrapped-key").toString("base64");
const PLAINTEXT_MARKER = "dummy-plaintext-secret-value-9f3k";

let proc, tmp, dbPath;
async function req(method, p, body = null, headers = {}) {
  const r = await fetch(`http://127.0.0.1:${PORT}` + p, {
    method,
    headers: { "content-type": "application/json", ...headers },
    body: body !== null ? JSON.stringify(body) : undefined,
    redirect: "manual" });
  const text = await r.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return [r.status, json, r.headers, text];
}
async function create(name = "casu-dns.porkbun", scope = null,
                      expiresHours = null, pubkey = null) {
  const body = { name, purpose: "dns provisioning for casuconsulto.click",
    fields: [{ name: "PORKBUN_API_KEY", label: "porkbun api key",
               kind: "single-line", required: true }],
    scope: scope || SCOPE, recipient: "casu-dns",
    recipient_pubkey_spki_b64: pubkey ||
      Buffer.from("dummy-spki").toString("base64") };
  if (expiresHours !== null) body.expires_hours = expiresHours;
  return req("POST", "/api/requests", body, AGENT);
}
const fillTok = r =>
  new URL(r.fill_url).searchParams.get("t");

beforeAll(async () => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "vault-test-"));
  dbPath = path.join(tmp, "vault.db");
  fs.mkdirSync(path.join(tmp, "dist", "assets"), { recursive: true });
  fs.writeFileSync(path.join(tmp, "dist", ".deploy-token"), "tok-file");
  fs.copyFileSync(path.join(ROOT, "assets/og.png"),
    path.join(tmp, "dist", "assets", "og.png"));
  proc = Bun.spawn(["bun", path.join(ROOT, "server/app.js"),
    "--port", String(PORT), "--db", dbPath,
    "--root", path.join(tmp, "dist")], {
    env: { ...process.env, AUTH_CLIENT_VAULT_SECRET: "test-client-secret",
      VAULT_AGENT_TOKEN: "tok", VAULT_CHANNEL: "dev",
      VAULT_PUBLIC_BASE: "https://vault.dev.casuconsulto.click" },
    stdout: "ignore", stderr: "ignore" });
  for (let i = 0; i < 50; i++) {
    try { if ((await req("GET", "/healthz"))[0] === 200) break; }
    catch {}
    await Bun.sleep(100);
  }
});
afterAll(() => proc.kill());

test("healthz and unauth", async () => {
  const [s, b] = await req("GET", "/healthz");
  expect(s).toBe(200);
  expect(b.service).toBe("vault");
  expect(b.auth_configured).toBe(true);
  for (const [method, p] of [["GET", "/api/requests"],
      ["POST", "/api/requests"], ["GET", "/api/doctor"],
      ["GET", "/api/audit"]]) {
    const [s2] = await req(method, p, method === "POST" ? {} : null);
    expect(s2, p).toBe(401);
  }
});

test("create fill pull", async () => {
  const [s, b] = await create();
  expect(s).toBe(201);
  const r = b.request;
  expect(r.status).toBe("pending");
  expect(Math.abs(r.expires_at - r.created_at - 72 * 3600)).toBeLessThan(5);
  const rid = r.id, tok = fillTok(r);
  const [, list] = await req("GET", "/api/requests", null, AGENT);
  expect(JSON.stringify(list)).not.toContain("ciphertext");
  const [sWrong] = await req("POST", `/api/requests/${rid}/fill`,
    { ciphertext_b64: DUMMY_CT, iv_b64: DUMMY_IV,
      wrapped_key_b64: DUMMY_WK, scope: { service: "x" } },
    { "x-fill-token": tok, origin: "https://widget.example" });
  expect(sWrong).toBe(400);
  const waiter = req("GET", `/api/requests/${rid}/wait?timeout=10`,
    null, AGENT);
  await Bun.sleep(300);
  const [sFill, bFill, hFill] = await req("POST",
    `/api/requests/${rid}/fill`,
    { ciphertext_b64: DUMMY_CT, iv_b64: DUMMY_IV,
      wrapped_key_b64: DUMMY_WK, scope: SCOPE },
    { "x-fill-token": tok, origin: "https://widget.example" });
  expect(sFill).toBe(200);
  expect(bFill.request.status).toBe("filled");
  expect(hFill.get("access-control-allow-origin")).toBe("*");
  expect((await waiter)[1].request.status).toBe("filled");
  const [sReplay] = await req("POST", `/api/requests/${rid}/fill`,
    { ciphertext_b64: DUMMY_CT, iv_b64: DUMMY_IV,
      wrapped_key_b64: DUMMY_WK, scope: SCOPE },
    { "x-fill-token": tok });
  expect([401, 409]).toContain(sReplay);
  const [sMis] = await req("POST", `/api/requests/${rid}/pull`,
    { scope: { service: "casu-dns", env: "dev" } }, AGENT);
  expect(sMis).toBe(403);
  const [sNone] = await req("POST", `/api/requests/${rid}/pull`, {}, AGENT);
  expect(sNone).toBe(403);
  const [, auditBody] = await req("GET", "/api/audit", null, AGENT);
  const refused = auditBody.audit.filter(a =>
    a.event === "pull-refused" && a.request_id === rid);
  expect(refused.length).toBeGreaterThanOrEqual(2);
  const [sPull, pulled] = await req("POST", `/api/requests/${rid}/pull`,
    { scope: { service: "casu-dns", ops: ["dns-read"] } }, AGENT);
  expect(sPull).toBe(200);
  expect(pulled.ciphertext_b64).toBe(DUMMY_CT);
  expect(pulled.name).toBe("casu-dns.porkbun");
  const [, doctor] = await req("GET", "/api/doctor", null, AGENT);
  expect(doctor.flags.filled_never_pulled.map(x => x.id)).not.toContain(rid);
});

test("fill-token mint invalidates old", async () => {
  const [, b] = await create("test.mint");
  const rid = b.request.id, old = fillTok(b.request);
  const [s, minted] = await req("POST",
    `/api/requests/${rid}/fill-token`, {}, AGENT);
  expect(s).toBe(200);
  expect(minted.fill_token).not.toBe(old);
  const [sFill] = await req("POST", `/api/requests/${rid}/fill`,
    { ciphertext_b64: DUMMY_CT, iv_b64: DUMMY_IV,
      wrapped_key_b64: DUMMY_WK, scope: SCOPE, fill_token: old });
  expect(sFill).toBe(401);
});

test("expired fill refused, visible not deleted", async () => {
  const [, b] = await create("test.expired", null, 0.0001);
  const rid = b.request.id, tok = fillTok(b.request);
  await Bun.sleep(600);
  const [s] = await req("POST", `/api/requests/${rid}/fill`,
    { ciphertext_b64: DUMMY_CT, iv_b64: DUMMY_IV,
      wrapped_key_b64: DUMMY_WK, scope: SCOPE },
    { "x-fill-token": tok });
  expect([401, 410]).toContain(s);
  const [, got] = await req("GET", `/api/requests/${rid}`, null, AGENT);
  expect(got.request.status).toBe("expired");
});

test("manifest signature and plaintext refused", async () => {
  const [s, b] = await create("test.manifest");
  expect(s).toBe(201);
  const rid = b.request.id, tok = fillTok(b.request);
  const [sIdent, ident] = await req("GET", "/api/identity");
  expect(sIdent).toBe(200);
  expect(ident.alg).toBe("ECDSA-P256-SHA256");
  expect((await req("GET", `/api/requests/${rid}/manifest`))[0]).toBe(401);
  const [sMan, man] = await req("GET", `/api/requests/${rid}/manifest`,
    null, { "x-fill-token": tok });
  expect(sMan).toBe(200);
  const m = man.manifest;
  expect(m.suite).toBe("RSA-OAEP-3072-SHA256+AES-256-GCM");
  expect(m.sig_format).toBe("ecdsa-der");
  expect(m.template_version).toBe(1);
  expect(man.identity_pubkey_spki_b64).toBe(ident.identity_pubkey_spki_b64);
  // verify der signature over canonical manifest json (openssl shape)
  const canon = o => Array.isArray(o)
    ? "[" + o.map(canon).join(",") + "]"
    : o && typeof o === "object"
      ? "{" + Object.keys(o).sort()
          .map(k => JSON.stringify(k) + ":" + canon(o[k])).join(",") + "}"
      : JSON.stringify(o);
  const pub = crypto.createPublicKey({ key: Buffer.from(
    ident.identity_pubkey_spki_b64, "base64"),
    format: "der", type: "spki" });
  const verify = data => crypto.verify("sha256", Buffer.from(data),
    { key: pub, dsaEncoding: "der" },
    Buffer.from(man.signature_b64, "base64"));
  expect(verify(canon(m))).toBe(true);
  expect(verify(canon({ ...m, recipient: "attacker" }))).toBe(false);
  const [sPlain, plain] = await req("POST", `/api/requests/${rid}/fill`,
    { encryption: "vault-side",
      plaintext_fields: { PORKBUN_API_KEY: PLAINTEXT_MARKER } },
    { "x-fill-token": tok });
  expect(sPlain).toBe(400);
  expect(plain.error).toContain("plaintext");
  const [, got] = await req("GET", `/api/requests/${rid}`, null, AGENT);
  expect(got.request.status).toBe("pending");
});

test("widget cors on manifest/fill/identity errors and preflight", async () => {
  const [, b] = await create("test.cors");
  const rid = b.request.id, tok = fillTok(b.request);
  for (const [method, p, body, hdrs] of [
    ["GET", "/api/identity", null, {}],
    ["GET", `/api/requests/${rid}/manifest`, null, { "x-fill-token": tok }],
    ["GET", `/api/requests/${rid}/manifest`, null, {}],
    ["POST", `/api/requests/${rid}/fill`, {}, {}],
    ["OPTIONS", `/api/requests/${rid}/manifest`, null, {}],
    ["OPTIONS", `/api/requests/${rid}/fill`, null, {}],
    ["OPTIONS", `/api/requests/${rid}/cancel`, null, {}],
    ["OPTIONS", `/api/requests/${rid}/status`, null, {}],
    ["GET", `/api/requests/${rid}/status`, null, {}],
    ["POST", `/api/requests/${rid}/cancel`, {}, {}],
  ]) {
    const [s, , h] = await req(method, p, body,
      { ...hdrs, origin: "null",
        "access-control-request-method": "GET",
        "access-control-request-headers": "x-fill-token, content-type" });
    expect(h.get("access-control-allow-origin"), `${method} ${p} -> ${s}`)
      .toBe("*");
    expect(h.get("access-control-allow-headers") || "")
      .toContain("x-fill-token");
    expect(h.get("access-control-allow-credentials")).toBeNull();
  }
});

test("plaintext absent from db", async () => {
  let raw = fs.readFileSync(dbPath);
  if (fs.existsSync(dbPath + "-wal"))
    raw = Buffer.concat([raw, fs.readFileSync(dbPath + "-wal")]);
  expect(raw.includes(PLAINTEXT_MARKER)).toBe(false);
  expect(raw.includes("casu-dns.porkbun")).toBe(true);
});

test("cancel wakes waiter and is terminal", async () => {
  const [s, b] = await create("cancel-me");
  expect(s).toBe(201);
  const rid = b.request.id, tok = fillTok(b.request);
  const [sUnauth, , hUnauth] = await req("POST",
    `/api/requests/${rid}/cancel`, {});
  expect(sUnauth).toBe(401);
  expect(hUnauth.get("access-control-allow-origin")).toBe("*");
  const [sCancel, cancelled, hCancel] = await req("POST",
    `/api/requests/${rid}/cancel`, {},
    { "x-fill-token": tok, origin: "null" });
  expect(sCancel).toBe(200);
  expect(cancelled.request.status).toBe("cancelled");
  expect(hCancel.get("access-control-allow-origin")).toBe("*");
  const [, waited] = await req("GET",
    `/api/requests/${rid}/wait?timeout=5`, null, AGENT);
  expect(waited.request.status).toBe("cancelled");
  const [sStatus, status, hStatus] = await req("GET",
    `/api/requests/${rid}/status`, null,
    { "x-fill-token": tok, origin: "null" });
  expect(sStatus).toBe(200);
  expect(status.status).toBe("cancelled");
  expect(hStatus.get("access-control-allow-origin")).toBe("*");
  expect((await req("GET", `/api/requests/${rid}/status`))[0]).toBe(401);
  const [sFill] = await req("POST", `/api/requests/${rid}/fill`,
    { scope: SCOPE, ciphertext_b64: DUMMY_CT, iv_b64: DUMMY_IV,
      wrapped_key_b64: DUMMY_WK }, { "x-fill-token": tok });
  expect([401, 409]).toContain(sFill);
  const [, b2] = await create("cancel-manifest");
  const [, man] = await req("GET",
    `/api/requests/${b2.request.id}/manifest`, null,
    { "x-fill-token": fillTok(b2.request) });
  expect(man.manifest.cancel_endpoint.endsWith("/cancel")).toBe(true);
});

test("agent cancel dummy", async () => {
  const [s, b] = await create("dummy-agent-cancel");
  expect(s).toBe(201);
  const rid = b.request.id;
  const [sCancel, cancelled] = await req("POST",
    `/api/requests/${rid}/cancel`, {}, AGENT);
  expect(sCancel).toBe(200);
  expect(cancelled.request.status).toBe("cancelled");
  const [, auditBody] = await req("GET", "/api/audit", null, AGENT);
  const rows = auditBody.audit.filter(a =>
    a.event === "cancelled" && a.request_id === rid);
  expect(rows.length && rows[0].detail.includes("via=agent")).toBeTruthy();
  const [sAgain, again] = await req("POST",
    `/api/requests/${rid}/cancel`, {}, AGENT);
  expect(sAgain).toBe(200);
  expect(again.request.status).toBe("cancelled");
});

test("crypto round-trip: browser seal, pull, recipient decrypt", async () => {
  // synthetic recipient rsa-oaep-3072; seal exactly as the fill page
  // does (aes-gcm-256, canonical scope json as aad, wrapped data key),
  // then pull and decrypt at the recipient. synthetic value only.
  const subtle = crypto.webcrypto.subtle;
  const pair = await subtle.generateKey(
    { name: "RSA-OAEP", modulusLength: 3072,
      publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true, ["encrypt", "decrypt"]);
  const spki = Buffer.from(
    await subtle.exportKey("spki", pair.publicKey)).toString("base64");
  const [, b] = await create("test.crypto", null, null, spki);
  const rid = b.request.id, tok = fillTok(b.request);
  const [, man] = await req("GET", `/api/requests/${rid}/manifest`,
    null, { "x-fill-token": tok });
  const M = man.manifest;
  expect(M.recipient_pubkey_spki_b64).toBe(spki);
  const canon = o => Array.isArray(o)
    ? "[" + o.map(canon).join(",") + "]"
    : o && typeof o === "object"
      ? "{" + Object.keys(o).sort()
          .map(k => JSON.stringify(k) + ":" + canon(o[k])).join(",") + "}"
      : JSON.stringify(o);
  const pub = await subtle.importKey("spki",
    Buffer.from(M.recipient_pubkey_spki_b64, "base64"),
    { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
  const aes = await subtle.generateKey(
    { name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  const iv = crypto.randomBytes(12);
  const synthetic = "synthetic-value-for-test-only";
  const ct = await subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: Buffer.from(canon(M.scope)) },
    aes, Buffer.from(JSON.stringify(
      { fields: { PORKBUN_API_KEY: synthetic } })));
  const raw = await subtle.exportKey("raw", aes);
  const wrapped = await subtle.encrypt({ name: "RSA-OAEP" }, pub, raw);
  const [sFill] = await req("POST", `/api/requests/${rid}/fill`, {
    ciphertext_b64: Buffer.from(ct).toString("base64"),
    iv_b64: iv.toString("base64"),
    wrapped_key_b64: Buffer.from(wrapped).toString("base64"),
    scope: M.scope }, { "x-fill-token": tok });
  expect(sFill).toBe(200);
  const [sPull, pulled] = await req("POST", `/api/requests/${rid}/pull`,
    { scope: SCOPE }, AGENT);
  expect(sPull).toBe(200);
  const dataKeyRaw = await subtle.decrypt({ name: "RSA-OAEP" },
    pair.privateKey, Buffer.from(pulled.wrapped_key_b64, "base64"));
  const dataKey = await subtle.importKey("raw", dataKeyRaw,
    { name: "AES-GCM" }, false, ["decrypt"]);
  const plain = await subtle.decrypt(
    { name: "AES-GCM", iv: Buffer.from(pulled.iv_b64, "base64"),
      additionalData: Buffer.from(canon(pulled.scope)) },
    dataKey, Buffer.from(pulled.ciphertext_b64, "base64"));
  expect(JSON.parse(Buffer.from(plain).toString("utf8")))
    .toEqual({ fields: { PORKBUN_API_KEY: synthetic } });
  // plaintext never landed in the db
  let rawDb = fs.readFileSync(dbPath);
  if (fs.existsSync(dbPath + "-wal"))
    rawDb = Buffer.concat([rawDb, fs.readFileSync(dbPath + "-wal")]);
  expect(rawDb.includes(synthetic)).toBe(false);
});

test("assets and deploy-token served from root", async () => {
  const og = await fetch(`http://127.0.0.1:${PORT}/assets/og.png`);
  expect(og.status).toBe(200);
  expect(og.headers.get("content-type")).toBe("image/png");
  expect(og.headers.get("cache-control")).toBe("public, max-age=3600");
  const tok = await fetch(`http://127.0.0.1:${PORT}/.deploy-token`);
  expect(tok.status).toBe(200);
  expect(await tok.text()).toBe("tok-file");
  expect(tok.headers.get("cache-control")).toBe("no-store");
  const trav = await fetch(
    `http://127.0.0.1:${PORT}/assets/../vault.db`);
  expect([404, 200]).toContain(trav.status);
  if (trav.status === 200)
    expect(trav.headers.get("content-type")).not.toBe("image/png");
});
