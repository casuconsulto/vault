"""unified-auth cutover tests: synthetic IdP stub, redirect,
callback, scope guards, csrf, old cookie refused."""
import os, sys
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "server"))
import oidc_auth  # noqa: F401  (stub below imports it too)

# synthetic IdP stub for unified-auth tests: authorize/token/
# userinfo/introspect/jwks over local http, es256 id_tokens signed
# with a fixed test key (pure-python sign; the helper verifies).
# grant_scopes=None grants everything requested; set a list to
# simulate a read-only principal. revoke() flips introspection.
import base64, hashlib, json, secrets, threading, time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import oidc_auth

_D = 0x1F2E3D4C5B6A79880123456789ABCDEF0F1E2D3C4B5A69788796A5B4C3D2E1F0
_PRIME, _A, _GX, _GY, _N = oidc_auth._P256
_PUB = oidc_auth._ec_mul(_D, (_GX, _GY), _PRIME, _A)


def _b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _sign_id_token(issuer, client_id, nonce, principal_id, username):
    head = _b64u(json.dumps({"alg": "ES256", "kid": "stub1",
                             "typ": "JWT"}).encode())
    now = int(time.time())
    pay = _b64u(json.dumps({
        "iss": issuer, "sub": principal_id, "aud": client_id,
        "exp": now + 600, "iat": now, "nonce": nonce,
        "preferred_username": username, "name": username}).encode())
    z = int.from_bytes(
        hashlib.sha256(f"{head}.{pay}".encode()).digest(), "big")
    while True:
        k = secrets.randbelow(_N - 1) + 1
        r = oidc_auth._ec_mul(k, (_GX, _GY), _PRIME, _A)[0] % _N
        if r:
            s = pow(k, -1, _N) * (z + r * _D) % _N
            if s:
                break
    sig = _b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    return f"{head}.{pay}.{sig}"


class StubIdP:
    def __init__(self, client_id, client_secret,
                 principal_id="principal-test-1", username="oz"):
        self.client_id = client_id
        self.client_secret = client_secret
        self.principal_id = principal_id
        self.username = username
        self.grant_scopes = None
        self.codes = {}
        self.tokens = {}
        stub = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _json(self, code, obj):
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                u = urllib.parse.urlparse(self.path)
                q = {k: v[0] for k, v in
                     urllib.parse.parse_qs(u.query).items()}
                if u.path == "/authorize":
                    code = secrets.token_urlsafe(24)
                    stub.codes[code] = {
                        "challenge": q.get("code_challenge"),
                        "nonce": q.get("nonce"),
                        "scope": q.get("scope", ""),
                        "redirect_uri": q.get("redirect_uri"),
                        "client_id": q.get("client_id")}
                    loc = q["redirect_uri"] + "?" + \
                        urllib.parse.urlencode(
                            {"code": code, "state": q.get("state", "")})
                    self.send_response(303)
                    self.send_header("location", loc)
                    self.send_header("content-length", "0")
                    self.end_headers()
                elif u.path == "/jwks.json":
                    self._json(200, {"keys": [{
                        "kty": "EC", "crv": "P-256", "kid": "stub1",
                        "alg": "ES256", "use": "sig",
                        "x": _b64u(_PUB[0].to_bytes(32, "big")),
                        "y": _b64u(_PUB[1].to_bytes(32, "big"))}]})
                elif u.path == "/userinfo":
                    tok = (self.headers.get("authorization") or "")[7:]
                    if tok not in stub.tokens:
                        return self._json(401, {"error": "invalid_token"})
                    self._json(200, {
                        "sub": stub.principal_id,
                        "preferred_username": stub.username,
                        "name": stub.username, "roles": ["admin"]})
                else:
                    self._json(404, {"error": "not found"})

            def do_POST(self):
                n = int(self.headers.get("content-length") or 0)
                form = {k: v[0] for k, v in urllib.parse.parse_qs(
                    self.rfile.read(n).decode()).items()}
                u = urllib.parse.urlparse(self.path)
                if u.path == "/token":
                    row = stub.codes.pop(form.get("code"), None)
                    challenge = _b64u(hashlib.sha256(
                        form.get("code_verifier", "").encode()).digest())
                    if (not row or form.get("client_id") != stub.client_id
                            or form.get("client_secret")
                            != stub.client_secret
                            or form.get("redirect_uri")
                            != row["redirect_uri"]
                            or challenge != row["challenge"]):
                        return self._json(400, {"error": "invalid_grant"})
                    requested = row["scope"].split()
                    granted = requested if stub.grant_scopes is None \
                        else [s for s in requested
                              if s in stub.grant_scopes
                              or s in ("openid", "profile")]
                    access = secrets.token_urlsafe(32)
                    stub.tokens[access] = {"scope": " ".join(granted),
                                           "active": True}
                    self._json(200, {
                        "access_token": access, "token_type": "Bearer",
                        "expires_in": 3600, "scope": " ".join(granted),
                        "id_token": _sign_id_token(
                            stub.issuer, stub.client_id, row["nonce"],
                            stub.principal_id, stub.username)})
                elif u.path == "/introspect":
                    if form.get("client_secret") != stub.client_secret:
                        return self._json(401,
                                          {"error": "invalid_client"})
                    row = stub.tokens.get(form.get("token"))
                    if not row or not row["active"]:
                        return self._json(200, {"active": False})
                    self._json(200, {
                        "active": True, "sub": stub.principal_id,
                        "client_id": stub.client_id,
                        "scope": row["scope"]})
                else:
                    self._json(404, {"error": "not found"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        self.issuer = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()

    def revoke_all(self):
        for row in self.tokens.values():
            row["active"] = False

    def stop(self):
        self.server.shutdown()


# ---- app under test -------------------------------------------------
import os, subprocess, sys, tempfile, unittest, urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "server"))
PORT = 18143
BASE = f"http://127.0.0.1:{PORT}"
AGENT = {"authorization": "Bearer tok"}


class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_opener = urllib.request.build_opener(NoRedir)


def req(method, path, body=None, headers=None, raw=False):
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        data = body if raw else json.dumps(body).encode()
        hdrs.setdefault("content-type", "application/json")
    r = urllib.request.Request(BASE + path, method=method, data=data,
                               headers=hdrs)
    try:
        with _opener.open(r, timeout=10) as resp:
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


def login(grant_scopes=None):
    """full oidc flow through the stub; returns (cookie, csrf)."""
    T.stub.grant_scopes = grant_scopes
    s, h, _ = req("GET", "/login?next=/")
    assert s == 303, s
    pending = h["set-cookie"].split(";")[0]
    assert pending.startswith("__Host-vault_session_pending=")
    loc = h["location"]
    assert loc.startswith(T.stub.issuer + "/authorize?")
    q = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
    assert q["client_id"] == ["vault"]
    assert q["code_challenge_method"] == ["S256"]
    assert "vault:requests:accept" in q["scope"][0]
    # stub authorize -> redirect back to the app callback
    r = urllib.request.Request(loc)
    try:
        _opener.open(r, timeout=10)
        raise AssertionError("authorize should redirect")
    except urllib.error.HTTPError as e:
        assert e.code == 303
        cb = e.headers["location"]
    path = cb[cb.index("/auth/callback"):]
    s, h, _ = req("GET", path, headers={"cookie": pending})
    assert s == 303, (s, path)
    cookies = h.get_all("set-cookie")
    sess = [c for c in cookies
            if c.startswith("__Host-vault_session=")][0]
    assert "HttpOnly" in sess and "Secure" in sess
    assert "SameSite=Lax" in sess and "Max-Age=86400" in sess
    assert any(c.startswith("vault_session=;") for c in cookies), cookies
    cookie = sess.split(";")[0]
    s, h, b = req("GET", "/api/session", headers={"cookie": cookie})
    info = json.loads(b)
    assert info["principal_id"] == "principal-test-1", info
    return cookie, info["csrf"], info


def create_request():
    s, h, b = req("POST", "/api/requests", {
        "name": "t", "purpose": "p",
        "fields": [{"name": "K", "label": "k", "kind": "single-line",
                    "required": True}],
        "scope": {"service": "x"}, "recipient": "r",
        "recipient_pubkey_spki_b64": "ZHVtbXk="}, AGENT)
    assert s == 201, b
    return json.loads(b)["request"]


class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stub = StubIdP("vault", "test-client-secret")
        cls.tmp = tempfile.mkdtemp()
        env = {**os.environ,
               "AUTH_ISSUER": cls.stub.issuer,
               "AUTH_CLIENT_VAULT_SECRET": "test-client-secret",
               "VAULT_OIDC_REDIRECT_URI": BASE + "/auth/callback",
               "VAULT_AGENT_TOKEN": "tok", "VAULT_CHANNEL": "dev"}
        cls.p = subprocess.Popen(
            [sys.executable, ROOT + "/server/app.py", "--port",
             str(PORT), "--db", cls.tmp + "/vault.db"], env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                if req("GET", "/healthz")[0] == 200:
                    break
            except Exception:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.p.terminate()
        cls.stub.stop()

    def test_es256_known_answer(self):
        # node-generated vector: anchors the pure-python verify
        jwk = {"x": "SzLv3ts9wGBU-4hnW6XtEjn-WvuOqQ9QympvCxGavLw",
               "y": "w_q84bOizounueumTRGczAzrPNCu2XBeK5XNgHtSvqY"}
        tok = ("eyJhbGciOiJFUzI1NiIsImtpZCI6InRlc3QxIiwidHlwIjoiSldUIn0"
               ".eyJpc3MiOiJodHRwczovL2F1dGguZXhhbXBsZSIsInN1YiI6InAxIi"
               "wiYXVkIjoicG9uZCIsImV4cCI6OTk5OTk5OTk5OSwiaWF0IjoxLCJu"
               "b25jZSI6Im4xIiwicHJlZmVycmVkX3VzZXJuYW1lIjoib3oifQ"
               ".WXDqhaLRfEVyKeVNjCZuAuFCua_Ut0prxF4t9tUWGeM6vfq6sktTML"
               "Zxdk6LFC4sen55RKXw1NKYKIzV2AToPg")
        h, p, sig = tok.split(".")
        self.assertTrue(oidc_auth.verify_es256_raw(
            oidc_auth._unb64u(jwk["x"]), oidc_auth._unb64u(jwk["y"]),
            f"{h}.{p}".encode(), oidc_auth._unb64u(sig)))
        self.assertFalse(oidc_auth.verify_es256_raw(
            oidc_auth._unb64u(jwk["x"]), oidc_auth._unb64u(jwk["y"]),
            f"{h}.{p}x".encode(), oidc_auth._unb64u(sig)))

    def test_unauthed_redirect_and_old_cookie_refused(self):
        s, h, _ = req("GET", "/login?next=/fill/x")
        self.assertEqual(s, 303)
        self.assertIn("/authorize?", h["location"])
        # old passcode-era cookie never accepted
        s, h, b = req("GET", "/api/session",
                      headers={"cookie": "vault_session=9999999999.abc"})
        self.assertIsNone(json.loads(b)["principal_id"])
        s, h, b = req("GET", "/api/requests",
                      headers={"cookie": "vault_session=9999999999.abc"})
        self.assertEqual(s, 401)
        # no passcode form anywhere
        s, h, b = req("POST", "/login", b"passcode=pw", raw=True)
        self.assertNotIn(b"passcode", b.lower().replace(
            b"no passcode", b""))

    def test_callback_full_scopes_fill_and_csrf(self):
        cookie, csrf, info = login()
        self.assertIn("vault:requests:accept", info["scopes"])
        r = create_request()
        rid = r["id"]
        s, h, b = req("GET", "/api/requests",
                      headers={"cookie": cookie})
        self.assertEqual(s, 200)
        s, h, b = req("GET", "/api/audit", headers={"cookie": cookie})
        self.assertEqual(s, 200)
        fill = {"ciphertext_b64": "Y3Q=", "iv_b64": "aXY=",
                "wrapped_key_b64": "d2s=", "scope": {"service": "x"}}
        # csrf required on session POST
        s, h, b = req("POST", f"/api/requests/{rid}/fill", fill,
                      {"cookie": cookie})
        self.assertEqual(s, 403)
        self.assertIn(b"csrf", b)
        s, h, b = req("POST", f"/api/requests/{rid}/fill", fill,
                      {"cookie": cookie, "x-csrf-token": csrf})
        self.assertEqual(s, 200, b)
        # audit carries principal_id
        s, h, b = req("GET", "/api/audit", headers={"cookie": cookie})
        events = json.loads(b)["audit"]
        self.assertTrue(any("principal=principal-test-1"
                            in e["detail"] for e in events), events)

    def test_read_only_cannot_accept(self):
        cookie, csrf, info = login(
            grant_scopes=["vault:requests:read"])
        r = create_request()
        s, h, b = req("GET", "/api/requests",
                      headers={"cookie": cookie})
        self.assertEqual(s, 200)
        s, h, b = req("GET", "/api/audit", headers={"cookie": cookie})
        self.assertEqual(s, 403)
        fill = {"ciphertext_b64": "Y3Q=", "iv_b64": "aXY=",
                "wrapped_key_b64": "d2s=", "scope": {"service": "x"}}
        s, h, b = req("POST", f"/api/requests/{r['id']}/fill", fill,
                      {"cookie": cookie, "x-csrf-token": csrf})
        self.assertEqual(s, 403)
        s, h, b = req("POST", f"/api/requests/{r['id']}/cancel", {},
                      {"cookie": cookie, "x-csrf-token": csrf})
        self.assertEqual(s, 403)


if __name__ == "__main__":
    unittest.main()
