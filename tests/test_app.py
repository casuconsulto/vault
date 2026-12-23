import base64, hashlib, json, os, shutil, subprocess, sys, tempfile, threading, time, unittest
import urllib.request, urllib.error, urllib.parse
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = 18142
AGENT = {"authorization": "Bearer tok"}
SCOPE = {"service": "casu-dns", "domain": "casuconsulto.click",
         "ops": ["dns-read", "dns-write"], "env": "prod"}
# opaque dummy ciphertext: stdlib has no rsa/aes; the crypto roundtrip
# is tested casu-side where the recipient key lives.
DUMMY_CT = base64.b64encode(b"dummy-ciphertext-bytes").decode()
DUMMY_IV = base64.b64encode(b"\x01" * 12).decode()
DUMMY_WK = base64.b64encode(b"dummy-wrapped-key").decode()
PLAINTEXT_MARKER = "dummy-plaintext-secret-value-9f3k"

def req(method, path, body=None, headers=None):
    r = urllib.request.Request(f"http://127.0.0.1:{PORT}" + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"content-type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            return resp.status, json.load(resp), resp.headers
    except urllib.error.HTTPError as e:
        return e.code, json.load(e), e.headers

def create(name="casu-dns.porkbun", scope=None, expires_hours=None):
    body = {"name": name, "purpose": "dns provisioning for casuconsulto.click",
            "fields": [{"name": "PORKBUN_API_KEY", "label": "porkbun api key",
                        "kind": "single-line", "required": True}],
            "scope": scope or SCOPE, "recipient": "casu-dns",
            "recipient_pubkey_spki_b64": base64.b64encode(b"dummy-spki").decode()}
    if expires_hours is not None: body["expires_hours"] = expires_hours
    return req("POST", "/api/requests", body, AGENT)

class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.db = cls.tmp + "/vault.db"
        env = {**os.environ, "CASU_UI_PASSCODE_HASH": hashlib.sha256(b"pw").hexdigest(),
               "VAULT_SECRET": "s", "VAULT_AGENT_TOKEN": "tok",
               "VAULT_CHANNEL": "dev",
               "VAULT_PUBLIC_BASE": "https://vault.dev.casuconsulto.click"}
        cls.p = subprocess.Popen([sys.executable, ROOT + "/server/app.py",
            "--port", str(PORT), "--db", cls.db], env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                if req("GET", "/healthz")[0] == 200: break
            except Exception: time.sleep(0.1)
    @classmethod
    def tearDownClass(cls): cls.p.terminate()

    def test_healthz_and_unauth(self):
        s, b, _ = req("GET", "/healthz")
        self.assertEqual(s, 200)
        self.assertEqual(b["service"], "vault"); self.assertTrue(b["auth_configured"])
        for method, path in [("GET", "/api/requests"), ("POST", "/api/requests"),
                             ("GET", "/api/doctor"), ("GET", "/api/audit")]:
            s, b, _ = req(method, path, {} if method == "POST" else None)
            self.assertEqual(s, 401, path)

    def test_create_fill_pull(self):
        s, b, _ = create()
        self.assertEqual(s, 201)
        r = b["request"]
        self.assertEqual(r["status"], "pending")
        self.assertAlmostEqual(r["expires_at"] - r["created_at"], 72 * 3600, delta=5)
        rid = r["id"]
        tok = urllib.parse.parse_qs(urllib.parse.urlparse(r["fill_url"]).query)["t"][0]
        # list/get metadata only, never ciphertext
        s, b, _ = req("GET", "/api/requests", headers=AGENT)
        self.assertNotIn("ciphertext", json.dumps(b))
        # fill with wrong scope refused
        s, b, _ = req("POST", f"/api/requests/{rid}/fill",
                      {"ciphertext_b64": DUMMY_CT, "iv_b64": DUMMY_IV,
                       "wrapped_key_b64": DUMMY_WK, "scope": {"service": "x"}},
                      {"x-fill-token": tok, "origin": "https://widget.example"})
        self.assertEqual(s, 400)
        # wait long-poll returns filled once fill lands
        result = {}
        def waiter():
            result["r"] = req("GET", f"/api/requests/{rid}/wait?timeout=10", headers=AGENT)
        th = threading.Thread(target=waiter); th.start(); time.sleep(0.3)
        s, b, h = req("POST", f"/api/requests/{rid}/fill",
                      {"ciphertext_b64": DUMMY_CT, "iv_b64": DUMMY_IV,
                       "wrapped_key_b64": DUMMY_WK, "scope": SCOPE},
                      {"x-fill-token": tok, "origin": "https://widget.example"})
        self.assertEqual(s, 200); self.assertEqual(b["request"]["status"], "filled")
        self.assertEqual(h.get("access-control-allow-origin"), "*")
        th.join(10)
        self.assertEqual(result["r"][1]["request"]["status"], "filled")
        # fill token one-time: replay refused
        s, b, _ = req("POST", f"/api/requests/{rid}/fill",
                      {"ciphertext_b64": DUMMY_CT, "iv_b64": DUMMY_IV,
                       "wrapped_key_b64": DUMMY_WK, "scope": SCOPE},
                      {"x-fill-token": tok})
        self.assertIn(s, (401, 409))
        # pull scope mismatch -> 403 + audit; no scope -> 403
        s, b, _ = req("POST", f"/api/requests/{rid}/pull",
                      {"scope": {"service": "casu-dns", "env": "dev"}}, AGENT)
        self.assertEqual(s, 403)
        s, b, _ = req("POST", f"/api/requests/{rid}/pull", {}, AGENT)
        self.assertEqual(s, 403)
        s, b, _ = req("GET", "/api/audit", headers=AGENT)
        refused = [a for a in b["audit"] if a["event"] == "pull-refused"
                   and a["request_id"] == rid]
        self.assertGreaterEqual(len(refused), 2)
        # pull ok with contained scope (ops subset)
        s, b, _ = req("POST", f"/api/requests/{rid}/pull",
                      {"scope": {"service": "casu-dns", "ops": ["dns-read"]}}, AGENT)
        self.assertEqual(s, 200)
        self.assertEqual(b["ciphertext_b64"], DUMMY_CT)
        self.assertEqual(b["name"], "casu-dns.porkbun")
        # doctor: pulled, so not filled-never-pulled
        s, b, _ = req("GET", "/api/doctor", headers=AGENT)
        self.assertNotIn(rid, [x["id"] for x in b["flags"]["filled_never_pulled"]])

    def test_fill_token_mint_invalidates_old(self):
        s, b, _ = create(name="test.mint")
        rid = b["request"]["id"]
        old = urllib.parse.parse_qs(
            urllib.parse.urlparse(b["request"]["fill_url"]).query)["t"][0]
        s, b, _ = req("POST", f"/api/requests/{rid}/fill-token", {}, AGENT)
        self.assertEqual(s, 200); new = b["fill_token"]
        self.assertNotEqual(old, new)
        s, b, _ = req("POST", f"/api/requests/{rid}/fill",
                      {"ciphertext_b64": DUMMY_CT, "iv_b64": DUMMY_IV,
                       "wrapped_key_b64": DUMMY_WK, "scope": SCOPE,
                       "fill_token": old})
        self.assertEqual(s, 401)

    def test_expired_fill_refused(self):
        s, b, _ = create(name="test.expired", expires_hours=0.0001)  # 0.36s
        rid = b["request"]["id"]
        tok = urllib.parse.parse_qs(
            urllib.parse.urlparse(b["request"]["fill_url"]).query)["t"][0]
        time.sleep(0.6)
        s, b, _ = req("POST", f"/api/requests/{rid}/fill",
                      {"ciphertext_b64": DUMMY_CT, "iv_b64": DUMMY_IV,
                       "wrapped_key_b64": DUMMY_WK, "scope": SCOPE},
                      {"x-fill-token": tok})
        self.assertIn(s, (401, 410))
        s, b, _ = req("GET", f"/api/requests/{rid}", headers=AGENT)
        self.assertEqual(b["request"]["status"], "expired")  # visible, not deleted

    @unittest.skipUnless(shutil.which("openssl"), "openssl needed")
    def test_manifest_signature_and_plaintext_refused(self):
        s, b, _ = create(name="test.manifest")
        self.assertEqual(s, 201); rid = b["request"]["id"]
        tok = urllib.parse.parse_qs(
            urllib.parse.urlparse(b["request"]["fill_url"]).query)["t"][0]
        # identity is public
        s, ident, _ = req("GET", "/api/identity")
        self.assertEqual(s, 200); self.assertEqual(ident["alg"], "ECDSA-P256-SHA256")
        # manifest needs fill token or oz session
        s, b, _ = req("GET", f"/api/requests/{rid}/manifest")
        self.assertEqual(s, 401)
        s, b, _ = req("GET", f"/api/requests/{rid}/manifest",
                      headers={"x-fill-token": tok})
        self.assertEqual(s, 200)
        m = b["manifest"]
        self.assertEqual(m["suite"], "RSA-OAEP-3072-SHA256+AES-256-GCM")
        self.assertEqual(m["sig_format"], "ecdsa-der")
        self.assertEqual(m["template_version"], 1)
        self.assertEqual(b["identity_pubkey_spki_b64"],
                         ident["identity_pubkey_spki_b64"])
        # verify signature with openssl over canonical manifest json
        pub_der = self.tmp + "/identity.der"
        open(pub_der, "wb").write(
            base64.b64decode(ident["identity_pubkey_spki_b64"]))
        canon = lambda o: json.dumps(o, sort_keys=True,
                                     separators=(",", ":"),
                                     ensure_ascii=False).encode()
        sig = self.tmp + "/sig.der"
        open(sig, "wb").write(base64.b64decode(b["signature_b64"]))
        def verify(data):
            msg = self.tmp + "/msg.bin"; open(msg, "wb").write(data)
            return subprocess.run(
                ["openssl", "dgst", "-sha256", "-verify", pub_der,
                 "-keyform", "DER", "-signature", sig, msg],
                capture_output=True).returncode
        self.assertEqual(verify(canon(m)), 0)
        tampered = dict(m, recipient="attacker")
        self.assertNotEqual(verify(canon(tampered)), 0)
        # plaintext fill refused, named; request stays pending
        s, b, _ = req("POST", f"/api/requests/{rid}/fill",
                      {"encryption": "vault-side",
                       "plaintext_fields": {"PORKBUN_API_KEY": PLAINTEXT_MARKER}},
                      {"x-fill-token": tok})
        self.assertEqual(s, 400); self.assertIn("plaintext", b["error"])
        s, b, _ = req("GET", f"/api/requests/{rid}", headers=AGENT)
        self.assertEqual(b["request"]["status"], "pending")

    def test_widget_cors_manifest_fill_identity_errors_preflight(self):
        # ios chat widget iframe (Origin null) fetch died "Load
        # failed": manifest/identity lacked CORS (oz 2026-12-23)
        s, b, _ = create(name="test.cors"); rid = b["request"]["id"]
        tok = urllib.parse.parse_qs(
            urllib.parse.urlparse(b["request"]["fill_url"]).query)["t"][0]
        for method, path, body, hdrs in [
            ("GET", "/api/identity", None, {}),
            ("GET", f"/api/requests/{rid}/manifest", None,
             {"x-fill-token": tok}),
            ("GET", f"/api/requests/{rid}/manifest", None, {}),  # 401
            ("POST", f"/api/requests/{rid}/fill", {}, {}),        # 401
            ("OPTIONS", f"/api/requests/{rid}/manifest", None, {}),
            ("OPTIONS", f"/api/requests/{rid}/fill", None, {}),
            ("OPTIONS", f"/api/requests/{rid}/cancel", None, {}),
            ("OPTIONS", f"/api/requests/{rid}/status", None, {}),
            ("GET", f"/api/requests/{rid}/status", None, {}),  # 401
            ("POST", f"/api/requests/{rid}/cancel", {}, {}),   # 401
        ]:
            if method == "OPTIONS":
                r = urllib.request.Request(f"http://127.0.0.1:{PORT}" + path, method=method,
                    headers={**hdrs, "origin": "null"})
                with urllib.request.urlopen(r) as resp:
                    s, h = resp.status, resp.headers
            else:
                s, b, h = req(method, path, body,
                    {**hdrs, "origin": "null",
                     "access-control-request-method": "GET",
                     "access-control-request-headers":
                         "x-fill-token, content-type"})
            self.assertEqual(h.get("access-control-allow-origin"), "*",
                             f"{method} {path} -> {s}")
            self.assertIn("x-fill-token",
                          h.get("access-control-allow-headers", ""))
            self.assertNotIn("access-control-allow-credentials", h)

    def test_keepalive_unread_post_body_does_not_corrupt_next(self):
        # fill-token ignores its {} body; next request on the
        # same connection must not parse as "{}GET" (501)
        import http.client
        s, b, _ = create(name="test.keepalive"); rid = b["request"]["id"]
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
        c.request("POST", f"/api/requests/{rid}/fill-token", "{}",
                  {"content-type": "application/json", **AGENT})
        r = c.getresponse(); tok = json.loads(r.read())["fill_token"]
        self.assertEqual(r.status, 200)
        c.request("GET", f"/api/requests/{rid}/manifest",
                  headers={"x-fill-token": tok, "origin": "null"})
        r = c.getresponse(); body = json.loads(r.read())
        self.assertEqual(r.status, 200)
        self.assertTrue(body["signature_b64"])
        self.assertEqual(r.getheader("access-control-allow-origin"), "*")
        c.close()

    def test_plaintext_absent_from_db(self):
        # even if a client mistakenly had plaintext, only what was sent
        # as ciphertext is stored; marker never sent -> absent from bytes.
        raw = open(self.db, "rb").read()
        wal = self.db + "-wal"
        if os.path.exists(wal): raw += open(wal, "rb").read()
        self.assertNotIn(PLAINTEXT_MARKER.encode(), raw)
        self.assertIn(b"casu-dns.porkbun", raw)  # inventory by name is there

    def test_cancel_wakes_waiter_and_is_terminal(self):
        s, b, _ = create("cancel-me")
        self.assertEqual(s, 201)
        rid = b["request"]["id"]
        tok = urllib.parse.parse_qs(
            urllib.parse.urlparse(b["request"]["fill_url"]).query)["t"][0]
        # unauth cancel refused, request untouched
        s, b, h = req("POST", f"/api/requests/{rid}/cancel", {})
        self.assertEqual(s, 401)
        self.assertEqual(h.get("access-control-allow-origin"), "*")
        # fill-token cancel: status cancelled, distinct terminal
        s, b, h = req("POST", f"/api/requests/{rid}/cancel", {},
                      {"x-fill-token": tok, "origin": "null"})
        self.assertEqual(s, 200, b)
        self.assertEqual(b["request"]["status"], "cancelled")
        self.assertEqual(h.get("access-control-allow-origin"), "*")
        # waiter wakes immediately with cancelled, not a hang
        s, b, _ = req("GET", f"/api/requests/{rid}/wait?timeout=5",
                      None, AGENT)
        self.assertEqual(b["request"]["status"], "cancelled")
        # server status authoritative for widget replay
        s, b, h = req("GET", f"/api/requests/{rid}/status", None,
                      {"x-fill-token": tok, "origin": "null"})
        self.assertEqual(s, 200, b)
        self.assertEqual(b["status"], "cancelled")
        self.assertEqual(h.get("access-control-allow-origin"), "*")
        s, b, _ = req("GET", f"/api/requests/{rid}/status")
        self.assertEqual(s, 401)
        # fill after cancel refused (status terminal)
        s, b, _ = req("POST", f"/api/requests/{rid}/fill",
                      {"scope": SCOPE, "ciphertext_b64": DUMMY_CT,
                       "iv_b64": DUMMY_IV, "wrapped_key_b64": DUMMY_WK},
                      {"x-fill-token": tok})
        self.assertIn(s, (401, 409))
        # manifest carries signed cancel endpoint
        s, b, _ = create("cancel-manifest")
        rid2 = b["request"]["id"]
        tok2 = urllib.parse.parse_qs(
            urllib.parse.urlparse(b["request"]["fill_url"]).query)["t"][0]
        s, b, _ = req("GET", f"/api/requests/{rid2}/manifest", None,
                      {"x-fill-token": tok2})
        self.assertEqual(s, 200, b)
        self.assertTrue(b["manifest"]["cancel_endpoint"]
                        .endswith("/cancel"))

    def test_agent_cancel_dummy(self):
        # agent bearer withdraws its own dummy/test request so
        # doctor stops nagging before expiry (oz 2026-12-23);
        # audit names via=agent, filled stays terminal-409.
        s, b, _ = create("dummy-agent-cancel")
        self.assertEqual(s, 201)
        rid = b["request"]["id"]
        s, b, _ = req("POST", f"/api/requests/{rid}/cancel", {}, AGENT)
        self.assertEqual(s, 200, b)
        self.assertEqual(b["request"]["status"], "cancelled")
        s, b, _ = req("GET", "/api/audit", headers=AGENT)
        rows = [a for a in b["audit"] if a["event"] == "cancelled"
                and a["request_id"] == rid]
        self.assertTrue(rows and "via=agent" in rows[0]["detail"], rows)
        # idempotent on already-cancelled
        s, b, _ = req("POST", f"/api/requests/{rid}/cancel", {}, AGENT)
        self.assertEqual(s, 200)
        self.assertEqual(b["request"]["status"], "cancelled")

if __name__ == "__main__":
    unittest.main()
