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
    def test_vault_side_fill_seals_immediately(self):
        # provisional plaintext-over-tls path: server seals into the
        # same envelope; plaintext marker must not land in db bytes.
        key = self.tmp + "/recipient.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA",
                        "-pkeyopt", "rsa_keygen_bits:2048", "-out", key],
                       check=True, capture_output=True)
        der = subprocess.run(["openssl", "pkey", "-in", key, "-pubout",
                              "-outform", "DER"], check=True,
                             capture_output=True).stdout
        body = {"name": "test.vault-side", "purpose": "x",
                "fields": [{"name": "K", "label": "k", "kind": "single-line",
                            "required": True}],
                "scope": SCOPE, "recipient": "casu-dns",
                "recipient_pubkey_spki_b64": base64.b64encode(der).decode()}
        s, b, _ = req("POST", "/api/requests", body, AGENT)
        self.assertEqual(s, 201); rid = b["request"]["id"]
        tok = urllib.parse.parse_qs(
            urllib.parse.urlparse(b["request"]["fill_url"]).query)["t"][0]
        s, b, _ = req("POST", f"/api/requests/{rid}/fill",
                      {"encryption": "vault-side",
                       "plaintext_fields": {"K": PLAINTEXT_MARKER}},
                      {"x-fill-token": tok})
        self.assertEqual(s, 200); self.assertEqual(b["request"]["status"], "filled")
        s, b, _ = req("POST", f"/api/requests/{rid}/pull",
                      {"scope": {"service": "casu-dns"}}, AGENT)
        self.assertEqual(s, 200)
        self.assertNotIn(PLAINTEXT_MARKER, json.dumps(b))
        raw = open(self.db, "rb").read()
        if os.path.exists(self.db + "-wal"):
            raw += open(self.db + "-wal", "rb").read()
        self.assertNotIn(PLAINTEXT_MARKER.encode(), raw)

    def test_plaintext_absent_from_db(self):
        # even if a client mistakenly had plaintext, only what was sent
        # as ciphertext is stored; marker never sent -> absent from bytes.
        raw = open(self.db, "rb").read()
        wal = self.db + "-wal"
        if os.path.exists(wal): raw += open(wal, "rb").read()
        self.assertNotIn(PLAINTEXT_MARKER.encode(), raw)
        self.assertIn(b"casu-dns.porkbun", raw)  # inventory by name is there

if __name__ == "__main__":
    unittest.main()
