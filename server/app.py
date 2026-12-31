#!/usr/bin/env python3
"""vault — ciphertext-only secret store + blocking human-request slice.

agent declares a secret request (fields, scope, recipient public key);
oz fills it in the browser, which encrypts before anything leaves the
page; the store holds ciphertext only. recipient pulls presenting a
scope contained by the declared scope, decrypts at point of use.
no escrow: recipient key loss = secret loss.
spec: specs/vault-secret-store.md (ratified 2026-12-23)
stdlib + sqlite (wal).

human login is unified auth (spec unified-auth slice 2): oidc-lite
code+PKCE against auth.casuconsulto.click, client `vault`, scopes
vault:requests:read / vault:requests:accept / vault:audit:read.
no passcode form, no per-host passkey. agent bearer + one-time
fill-token flows are separate and unchanged.
"""
import argparse, base64, hashlib, hmac, html, json, os, re, secrets, sqlite3, subprocess, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import urllib.parse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oidc_auth

MAX_BODY = 512 * 1024
CFG = {}
RATE = {}

def env(n):
    """VAULT_<n> from the environment, or None."""
    return os.environ.get("VAULT_" + n)
def load_env(path):
    """load KEY=VALUE lines from path into os.environ without overriding set vars."""
    if path and os.path.isfile(path):
        for line in open(path):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"'))
def now():
    """current unix time in whole seconds."""
    return int(time.time())
def oidc():
    """unified-auth client for this surface (registry: client vault)."""
    db_dir = os.path.dirname(os.path.abspath(CFG.get("db") or "vault.db"))
    return oidc_auth.OIDCClient(
        client_id=env("OIDC_CLIENT_ID") or "vault",
        secret_var=env("OIDC_SECRET_VAR") or "AUTH_CLIENT_VAULT_SECRET",
        redirect_uri=env("OIDC_REDIRECT_URI")
        or "https://vault.casuconsulto.click/auth/callback",
        scopes=["vault:requests:read", "vault:requests:accept",
                "vault:audit:read"],
        cookie="__Host-vault_session",
        session_file=os.path.join(db_dir, "oidc-sessions.json"),
        session_file_var="VAULT_OIDC_SESSION_FILE",
        old_cookies=("vault_session",))
def auth_configured():
    """true when agent token and the oidc client secret are both set."""
    return bool(env("AGENT_TOKEN") and oidc().configured)
def public_base():
    """public base url for fill links: VAULT_PUBLIC_BASE, else config, else the canonical host."""
    return (env("PUBLIC_BASE") or CFG.get("public_base") or
            "https://vault.casuconsulto.click").rstrip("/")
def db():
    """open a sqlite connection to CFG['db']: row factory, WAL, busy timeout."""
    c = sqlite3.connect(CFG["db"], timeout=10); c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL"); c.execute("PRAGMA busy_timeout=5000")
    return c
def init_db():
    """create the requests/audit tables if absent. requests hold ciphertext only, never plaintext."""
    os.makedirs(os.path.dirname(os.path.abspath(CFG["db"])), exist_ok=True)
    with db() as c:
        c.executescript("""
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
        """)
def audit(c, rid, name, event, detail=""):
    """append an audit row. detail carries scope/actor words only, never secret values; truncated to 500 chars."""
    # audit by name, never value: detail carries scope/actor words only.
    c.execute("INSERT INTO audit(request_id,name,event,detail,created_at) VALUES (?,?,?,?,?)",
              (rid, name, event, str(detail)[:500], now()))
def canonical(obj):
    """canonical json for signing/comparing: sorted keys, tight separators."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
def scope_contained(presented, declared):
    """presented scope contained by declared: every presented claim
    equals the declared claim; list claims (ops) must be subsets.
    presenting no scope is a mismatch."""
    if not isinstance(presented, dict) or not presented: return False
    if not isinstance(declared, dict): return False
    for k, v in presented.items():
        if k not in declared: return False
        d = declared[k]
        if isinstance(v, list) and isinstance(d, list):
            if not all(x in d for x in v): return False
        elif isinstance(v, dict) and isinstance(d, dict):
            if not scope_contained(v, d): return False
        elif v != d: return False
    return True
# --- vault identity: ecdsa p-256 signing key for request manifests.
# client-side encryption is decided (oz 2026-12-23 12:18 cst): fill
# surfaces retrieve a signed manifest from the vault, verify it against
# the vault identity public key, and encrypt in the browser/widget.
# identity.pem lives beside the db (outside dist), mode 600, generated
# on first boot via openssl; VAULT_IDENTITY_KEY overrides the path.
SUITE = "RSA-OAEP-3072-SHA256+AES-256-GCM"
def _openssl(args, inp=b""):
    r = subprocess.run(["openssl"] + args, input=inp,
                       capture_output=True, timeout=15)
    if r.returncode != 0: raise RuntimeError("openssl failed")
    return r.stdout
def init_identity():
    """load or generate (openssl, ecdsa p-256, mode 600) the manifest-signing identity beside the db; publish its spki pubkey in CFG, empty on failure."""
    path = env("IDENTITY_KEY") or os.path.join(
        os.path.dirname(os.path.abspath(CFG["db"])), "identity.pem")
    CFG["identity_key"] = path
    try:
        if not os.path.isfile(path):
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            _openssl(["genpkey", "-algorithm", "EC",
                      "-pkeyopt", "ec_paramgen_curve:P-256", "-out", path])
        os.chmod(path, 0o600)
        der = _openssl(["pkey", "-in", path, "-pubout", "-outform", "DER"])
        CFG["identity_pubkey_spki_b64"] = base64.b64encode(der).decode()
    except Exception:
        CFG["identity_pubkey_spki_b64"] = ""
def sign_manifest(manifest):
    """ecdsa-sha256 signature over canonical(manifest), base64. raises if openssl fails."""
    sig = _openssl(["dgst", "-sha256", "-sign", CFG["identity_key"]],
                   canonical(manifest).encode())
    return base64.b64encode(sig).decode()
def token_hash(tok):
    """sha256 hex of a fill token; only the hash is stored."""
    return hashlib.sha256(tok.encode()).hexdigest()
def expire_lazy(c, row):
    """lazy expiry on read/fill/wait: pending past expires_at -> expired,
    visible, never deleted. returns fresh row."""
    if row and row["status"] == "pending" and row["expires_at"] <= now():
        c.execute("UPDATE requests SET status='expired', fill_token_hash=NULL WHERE id=?",
                  (row["id"],))
        audit(c, row["id"], row["name"], "expired")
        c.commit()
        return c.execute("SELECT * FROM requests WHERE id=?", (row["id"],)).fetchone()
    return row
def req_dict(r, fill_token=None):
    """public request dict from a row: no ciphertext, no token hash. fill_token adds the fill_url."""
    d = {"id": r["id"], "name": r["name"], "purpose": r["purpose"],
         "fields": json.loads(r["fields"]), "scope": json.loads(r["scope"]),
         "recipient": r["recipient"], "status": r["status"],
         "created_at": r["created_at"], "expires_at": r["expires_at"],
         "filled_at": r["filled_at"], "last_pulled_at": r["last_pulled_at"],
         "pull_count": r["pull_count"]}
    if fill_token:
        d["fill_url"] = f"{public_base()}/fill/{r['id']}?t={fill_token}"
    return d

class H(BaseHTTPRequestHandler):
    """http handler: login/fill pages plus the agent api (create/wait/fill/cancel/pull/manifest/status/doctor/audit). see module docstring."""
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def send_json(self, code, obj, extra=None):
        # widget iframe (ios chat, Origin null): manifest/fill/
        # cancel/status/identity carry CORS on every response incl errors, or
        # fetch dies as opaque "Load failed" (oz 2026-12-23).
        if re.match(r"^/api/(identity|requests/[^/]+/(manifest|fill|cancel|status))$",
                    urllib.parse.urlparse(self.path).path.rstrip("/")):
            extra = {**self.fill_cors(), **(extra or {})}
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.send_header("cache-control", "no-store")
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)
    def send_html(self, code, text, extra=None):
        body = text.encode()
        self.send_response(code)
        self.send_header("content-type", "text/html; charset=utf-8")
        self.send_header("content-length", str(len(body)))
        self.send_header("cache-control", "no-store")
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)
    def fill_cors(self):
        # widget iframe fetch: any origin, no credentials; the
        # one-time fill token is the auth, cors is never auth.
        return {"access-control-allow-origin": "*",
                "access-control-allow-methods": "GET, POST, OPTIONS",
                "access-control-allow-headers": "content-type, x-fill-token",
                "access-control-max-age": "86400"}
    def session(self):
        """live unified-auth property session dict, or None."""
        if not hasattr(self, "_session"):
            self._session = oidc().live_session(
                self.headers.get("cookie", ""))
        return self._session
    def who(self):
        """'oz' oidc session | 'agent' bearer | None"""
        auth = self.headers.get("authorization", "")
        if auth.startswith("Bearer ") and env("AGENT_TOKEN") and hmac.compare_digest(auth[7:], env("AGENT_TOKEN")):
            return "agent"
        return "oz" if self.session() else None
    def scope_ok(self, scope):
        return oidc_auth.OIDCClient.require_scope(self.session(), scope)
    def csrf_ok(self, data=None):
        given = self.headers.get("x-csrf-token") or \
            (data or {}).get("csrf") or ""
        return oidc_auth.OIDCClient.csrf_ok(self.session(), given)
    def send_headers(self, status, headers, body=b""):
        self.send_response(status)
        for k, v in headers: self.send_header(k, v)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        if body and self.command != "HEAD": self.wfile.write(body)
    def rate_ok(self, key, limit=120):
        t = now(); hits = [x for x in RATE.get(key, []) if t - x < 60]
        if len(hits) >= limit: RATE[key] = hits; return False
        hits.append(t); RATE[key] = hits; return True
    def body_json(self):
        raw = getattr(self, "_raw_body", None)
        if raw is None:
            n = int(self.headers.get("content-length") or 0)
            if n > MAX_BODY: raise ValueError("body exceeds 512kb cap")
            raw = self.rfile.read(n) if n else b"{}"
        return json.loads(raw or b"{}")
    def do_OPTIONS(self):
        u = urllib.parse.urlparse(self.path)
        if re.match(r"^/api/(identity|requests/[^/]+/(manifest|fill|cancel|status))$",
                    u.path.rstrip("/")):
            self.send_response(204)
            for k, v in self.fill_cors().items(): self.send_header(k, v)
            self.send_header("content-length", "0"); self.end_headers(); return
        return self.send_json(403, {"ok": False, "error": "origin not allowed"})
    def do_GET(self): self.route()
    def do_HEAD(self): self.route()
    def do_POST(self): self.route()
    def route(self):
        # consume POST body up front: handlers that ignore it
        # (fill-token) otherwise corrupt the next keep-alive
        # request ("{}GET" -> 501, oz widget 2026-12-23)
        self._raw_body = None
        if self.command == "POST":
            n = int(self.headers.get("content-length") or 0)
            if n > MAX_BODY:
                return self.send_json(413, {"ok": False,
                    "error": "body exceeds 512kb cap"})
            self._raw_body = self.rfile.read(n) if n else b"{}"
        try: self._route()
        except (BrokenPipeError, ConnectionResetError): pass
        except Exception as e: self.send_json(500, {"ok": False, "error": str(e)})
    def agent_gate(self):
        """None if agent ok, else (code, obj) to send. fails closed."""
        if not env("AGENT_TOKEN"):
            return 503, {"ok": False, "error": "auth unconfigured"}
        if self.who() != "agent":
            return 401, {"ok": False, "error": "auth required"}
        return None
    def _route(self):
        u = urllib.parse.urlparse(self.path)
        path, method = u.path.rstrip("/") or "/", self.command
        qs = urllib.parse.parse_qs(u.query)
        if path == "/healthz":
            return self.send_json(200, {"ok": True, "service": "vault",
                "channel": env("CHANNEL") or CFG.get("channel", "dev"),
                "auth_configured": auth_configured(),
                "oidc_configured": oidc().configured})
        if path == "/.deploy-token" or path.startswith("/assets/"):
            fp = os.path.join(CFG.get("root", ""), path.lstrip("/"))
            if CFG.get("root") and os.path.isfile(fp) and os.path.abspath(fp).startswith(os.path.abspath(CFG["root"])):
                ctype = {"png": "image/png", "svg": "image/svg+xml"}.get(fp.rsplit(".", 1)[-1], "text/plain")
                body = open(fp, "rb").read()
                self.send_response(200); self.send_header("content-type", ctype)
                self.send_header("content-length", str(len(body)))
                self.send_header("cache-control", "no-store" if path == "/.deploy-token" else "public, max-age=3600")
                self.end_headers()
                if method != "HEAD": self.wfile.write(body)
                return
            return self.send_json(404, {"ok": False, "error": "not found"})
        if path == "/login" and method in ("GET", "HEAD"):
            if self.session():
                nxt = qs.get("next", ["/"])[0]
                if not nxt.startswith("/") or nxt.startswith("//") or "\\" in nxt:
                    nxt = "/"
                self.send_response(303); self.send_header("location", nxt)
                self.send_header("content-length", "0"); self.end_headers(); return
            status, headers, body = oidc().begin_login(qs.get("next", ["/"])[0])
            return self.send_headers(status, headers, body.encode())
        if path == "/auth/callback" and method == "GET":
            status, headers, body, sess = oidc().handle_callback(
                qs, self.headers.get("cookie", ""))
            if sess:
                with db() as c:
                    audit(c, None, "", "oidc-login",
                          "principal=" + str(sess["principal_id"]))
                    c.commit()
            return self.send_headers(status, headers, body.encode())
        if path == "/logout" and method in ("GET", "POST"):
            if method == "POST" and self.session() and not self.csrf_ok():
                return self.send_json(403, {"ok": False, "error": "csrf required"})
            status, headers, body = oidc().end_session(
                self.headers.get("cookie", ""), "/")
            return self.send_headers(status, headers, body.encode())
        if path == "/api/session" and method == "GET":
            sess = self.session()
            return self.send_json(200, {"ok": True, "who": self.who(),
                "principal_id": sess["principal_id"] if sess else None,
                "username": sess.get("username") if sess else None,
                "scopes": sess.get("scopes") if sess else [],
                "csrf": sess.get("csrf") if sess else None})
        if path == "/" and method in ("GET", "HEAD"):
            return self.send_html(200, index_page(self.session()))
        m = re.match(r"^/fill/([A-Za-z0-9_-]+)$", path)
        if m and method == "GET":
            return self.fill_page(m.group(1), qs.get("t", [""])[0])
        # ---- api ----
        if path == "/api/identity" and method == "GET":
            if not CFG.get("identity_pubkey_spki_b64"):
                return self.send_json(501, {"ok": False, "error": "identity unavailable"})
            return self.send_json(200, {"ok": True,
                "identity_pubkey_spki_b64": CFG["identity_pubkey_spki_b64"],
                "alg": "ECDSA-P256-SHA256"})
        if path == "/api/doctor" and method == "GET":
            g = self.agent_gate()
            if g: return self.send_json(*g)
            return self.doctor()
        if path == "/api/audit" and method == "GET":
            if self.who() != "agent" and not self.scope_ok("vault:audit:read"):
                if not env("AGENT_TOKEN") and not oidc().configured:
                    return self.send_json(503, {"ok": False, "error": "auth unconfigured"})
                return self.send_json(401 if not self.session() else 403,
                    {"ok": False, "error": "vault:audit:read required"})
            with db() as c:
                rows = c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 100").fetchall()
            return self.send_json(200, {"ok": True, "audit": [
                {"id": r["id"], "request_id": r["request_id"], "name": r["name"],
                 "event": r["event"], "detail": r["detail"],
                 "created_at": r["created_at"]} for r in rows]})
        if path == "/api/requests" and method == "POST":
            g = self.agent_gate()
            if g: return self.send_json(*g)
            return self.create_request()
        if path == "/api/requests" and method == "GET":
            if self.who() != "agent" and not self.scope_ok("vault:requests:read"):
                return self.send_json(401 if not self.session() else 403,
                    {"ok": False, "error": "vault:requests:read required"})
            with db() as c:
                rows = c.execute("SELECT * FROM requests ORDER BY created_at DESC").fetchall()
                out = [req_dict(expire_lazy(c, r)) for r in rows]
            return self.send_json(200, {"ok": True, "requests": out})
        m = re.match(r"^/api/requests/([A-Za-z0-9_-]+)(?:/(wait|fill-token|fill|cancel|pull|manifest|status))?$", path)
        if m:
            rid, action = m.group(1), m.group(2)
            if action == "fill" and method == "POST":
                return self.fill(rid)
            if action == "cancel" and method == "POST":
                return self.cancel(rid)
            if action == "status" and method == "GET":
                return self.request_status(rid, qs)
            if action == "manifest" and method == "GET":
                return self.manifest(rid, qs)
            if action is None and method == "GET" and \
                    self.who() != "agent" and \
                    not self.scope_ok("vault:requests:read"):
                return self.send_json(401 if not self.session() else 403,
                    {"ok": False, "error": "vault:requests:read required"})
            g = self.agent_gate() if not (action is None and method == "GET") else None
            if g: return self.send_json(*g)
            if action is None and method == "GET":
                with db() as c:
                    row = c.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
                    if not row: return self.send_json(404, {"ok": False, "error": "unknown request"})
                    row = expire_lazy(c, row)
                return self.send_json(200, {"ok": True, "request": req_dict(row)})
            if action == "wait" and method == "GET":
                return self.wait(rid, qs)
            if action == "fill-token" and method == "POST":
                with db() as c:
                    row = c.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
                    if not row: return self.send_json(404, {"ok": False, "error": "unknown request"})
                    row = expire_lazy(c, row)
                    if row["status"] != "pending":
                        return self.send_json(409, {"ok": False, "error": "request is " + row["status"]})
                    tok = secrets.token_urlsafe(32)
                    c.execute("UPDATE requests SET fill_token_hash=? WHERE id=?",
                              (token_hash(tok), rid))
                    audit(c, rid, row["name"], "fill-token-minted")
                    c.commit()
                    row = c.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
                return self.send_json(200, {"ok": True, "fill_token": tok,
                    "fill_url": req_dict(row, tok)["fill_url"]})
            if action == "pull" and method == "POST":
                return self.pull(rid)
            return self.send_json(405, {"ok": False, "error": "method not allowed"})
        return self.send_json(404, {"ok": False, "error": "not found"})
    def create_request(self):
        if not self.rate_ok("create"):
            return self.send_json(429, {"ok": False, "error": "rate limit"})
        data = self.body_json()
        name = str(data.get("name") or "").strip()[:200]
        purpose = str(data.get("purpose") or "")[:500]
        fields = data.get("fields")
        scope = data.get("scope")
        recipient = str(data.get("recipient") or "").strip()[:200]
        pubkey = str(data.get("recipient_pubkey_spki_b64") or "").strip()
        if not name: return self.send_json(400, {"ok": False, "error": "name required"})
        if not isinstance(fields, list) or not fields:
            return self.send_json(400, {"ok": False, "error": "fields required"})
        for f in fields:
            if not isinstance(f, dict) or not f.get("name"):
                return self.send_json(400, {"ok": False, "error": "each field needs a name"})
        if not isinstance(scope, dict) or not scope:
            return self.send_json(400, {"ok": False, "error": "scope required"})
        if not recipient: return self.send_json(400, {"ok": False, "error": "recipient required"})
        if not pubkey:
            return self.send_json(400, {"ok": False, "error": "recipient_pubkey_spki_b64 required"})
        try: hours = float(data.get("expires_hours", 72))
        except Exception: return self.send_json(400, {"ok": False, "error": "expires_hours must be a number"})
        if hours <= 0: return self.send_json(400, {"ok": False, "error": "expires_hours must be positive"})
        rid = secrets.token_urlsafe(18)
        tok = secrets.token_urlsafe(32)
        t = now()
        clean_fields = [{"name": str(f["name"])[:200],
                         "label": str(f.get("label") or f["name"])[:200],
                         "kind": str(f.get("kind") or "single-line")[:50],
                         "required": bool(f.get("required", True))} for f in fields]
        with db() as c:
            c.execute("INSERT INTO requests(id,name,purpose,fields,scope,recipient,"
                      "recipient_pubkey_spki_b64,status,fill_token_hash,created_at,expires_at) "
                      "VALUES (?,?,?,?,?,?,?,'pending',?,?,?)",
                      (rid, name, purpose, canonical(clean_fields), canonical(scope),
                       recipient, pubkey, token_hash(tok), t, t + int(hours * 3600)))
            audit(c, rid, name, "created", "recipient=" + recipient)
            c.commit()
            row = c.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
        return self.send_json(201, {"ok": True, "request": req_dict(row, tok)})
    def wait(self, rid, qs):
        try: timeout = float(qs.get("timeout", ["25"])[0])
        except Exception: timeout = 25
        timeout = max(0.0, min(timeout, 60.0))
        deadline = time.time() + timeout
        while True:
            with db() as c:
                row = c.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
                if not row: return self.send_json(404, {"ok": False, "error": "unknown request"})
                row = expire_lazy(c, row)
            if row["status"] != "pending" or time.time() >= deadline:
                return self.send_json(200, {"ok": True, "request": req_dict(row)})
            time.sleep(0.25)
    def fill(self, rid):
        cors = self.fill_cors()
        if not self.rate_ok("fill:" + self.client_address[0]):
            return self.send_json(429, {"ok": False, "error": "rate limit"}, cors)
        try: data = self.body_json()
        except Exception:
            return self.send_json(400, {"ok": False, "error": "bad json"}, cors)
        with db() as c:
            row = c.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
            if not row: return self.send_json(404, {"ok": False, "error": "unknown request"}, cors)
            was_pending = row["status"] == "pending"
            row = expire_lazy(c, row)
            tok = self.headers.get("x-fill-token") or str(data.get("fill_token") or "")
            tok_ok = bool(tok and row["fill_token_hash"] and
                          hmac.compare_digest(token_hash(tok), row["fill_token_hash"]))
            if not tok_ok:
                if not self.scope_ok("vault:requests:accept"):
                    return self.send_json(401 if not self.session() else 403,
                        {"ok": False, "error": "vault:requests:accept required"}, cors)
                if not self.csrf_ok(data):
                    return self.send_json(403, {"ok": False, "error": "csrf required"}, cors)
            if row["status"] == "expired":
                return self.send_json(410, {"ok": False, "error": "request expired"}, cors)
            if row["status"] != "pending":
                return self.send_json(409, {"ok": False, "error": "request is " + row["status"]}, cors)
            declared = json.loads(row["scope"])
            if "plaintext_fields" in data or data.get("encryption") == "vault-side":
                return self.send_json(400, {"ok": False, "error":
                    "plaintext fill refused: client-side encryption required"}, cors)
            if data.get("scope") != declared:
                return self.send_json(400, {"ok": False, "error": "scope must equal declared scope"}, cors)
            ct, iv, wk = (str(data.get("ciphertext_b64") or ""),
                          str(data.get("iv_b64") or ""),
                          str(data.get("wrapped_key_b64") or ""))
            if not ct or not iv or not wk:
                return self.send_json(400, {"ok": False,
                    "error": "ciphertext_b64, iv_b64, wrapped_key_b64 required"}, cors)
            # ciphertext only is stored; the one-time token is consumed.
            c.execute("UPDATE requests SET status='filled', ciphertext_b64=?, iv_b64=?, "
                      "wrapped_key_b64=?, filled_at=?, fill_token_hash=NULL WHERE id=?",
                      (ct, iv, wk, now(), rid))
            audit(c, rid, row["name"], "filled",
                  "via=" + ("session principal=" + str(self.session()["principal_id"])
                            if self.session() and not tok_ok else "fill-token"))
            c.commit()
            row = c.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
        return self.send_json(200, {"ok": True, "request": req_dict(row)}, cors)
    def cancel(self, rid):
        # oz's answer, distinct from expired/denied: terminal,
        # waiter wakes with status cancelled. agent bearer may
        # also cancel (oz 2026-12-23: dummy/test requests are
        # agent-created noise; withdrawing one is strictly less
        # authority than create/fill-token-mint/pull, and doctor
        # should not nag until expiry for known dummies).
        cors = self.fill_cors()
        if not self.rate_ok("cancel:" + self.client_address[0]):
            return self.send_json(429, {"ok": False, "error": "rate limit"}, cors)
        try: data = self.body_json()
        except Exception: data = {}
        with db() as c:
            row = c.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
            if not row: return self.send_json(404, {"ok": False, "error": "unknown request"}, cors)
            row = expire_lazy(c, row)
            tok = self.headers.get("x-fill-token") or str(data.get("fill_token") or "")
            tok_ok = bool(tok and row["fill_token_hash"] and
                          hmac.compare_digest(token_hash(tok), row["fill_token_hash"]))
            who = self.who()
            if who != "agent" and not tok_ok:
                if not self.scope_ok("vault:requests:accept"):
                    return self.send_json(401 if not self.session() else 403,
                        {"ok": False, "error": "vault:requests:accept required"}, cors)
                if not self.csrf_ok(data):
                    return self.send_json(403, {"ok": False, "error": "csrf required"}, cors)
            if row["status"] == "cancelled":
                return self.send_json(200, {"ok": True, "request": req_dict(row)}, cors)
            if row["status"] == "expired":
                return self.send_json(410, {"ok": False, "error": "request expired"}, cors)
            if row["status"] != "pending":
                return self.send_json(409, {"ok": False, "error": "request is " + row["status"]}, cors)
            c.execute("UPDATE requests SET status='cancelled' WHERE id=?",
                      (rid,))
            audit(c, rid, row["name"], "cancelled",
                  "via=" + ("session principal=" + str(self.session()["principal_id"])
                            if who == "oz" and not tok_ok else
                            "agent" if who == "agent" else "fill-token"))
            c.commit()
            row = c.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
        return self.send_json(200, {"ok": True, "request": req_dict(row)}, cors)
    def request_status(self, rid, qs):
        # status only, fill-token or oz session: widget load
        # check so server state (cancelled/filled) is
        # authoritative even if widget state was lost.
        cors = self.fill_cors()
        with db() as c:
            row = c.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
            if not row: return self.send_json(404, {"ok": False, "error": "unknown request"}, cors)
            row = expire_lazy(c, row)
        tok = self.headers.get("x-fill-token") or qs.get("t", [""])[0]
        tok_ok = bool(tok and row["fill_token_hash"] and
                      hmac.compare_digest(token_hash(tok), row["fill_token_hash"]))
        if not tok_ok and not (self.scope_ok("vault:requests:read")
                               or self.scope_ok("vault:requests:accept")):
            return self.send_json(401 if not self.session() else 403,
                {"ok": False, "error": "vault:requests:read required"}, cors)
        return self.send_json(200, {"ok": True, "id": rid,
            "status": row["status"]}, cors)
    def pull(self, rid):
        data = self.body_json()
        with db() as c:
            row = c.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
            if not row: return self.send_json(404, {"ok": False, "error": "unknown request"})
            row = expire_lazy(c, row)
            declared = json.loads(row["scope"])
            presented = data.get("scope") if isinstance(data, dict) else None
            if not scope_contained(presented, declared):
                audit(c, rid, row["name"], "pull-refused",
                      "presented=" + canonical(presented)[:300])
                c.commit()
                return self.send_json(403, {"ok": False, "error": "scope mismatch"})
            if row["status"] != "filled":
                audit(c, rid, row["name"], "pull-refused", "status=" + row["status"])
                c.commit()
                return self.send_json(409, {"ok": False, "error": "request is " + row["status"]})
            c.execute("UPDATE requests SET last_pulled_at=?, pull_count=pull_count+1 WHERE id=?",
                      (now(), rid))
            audit(c, rid, row["name"], "pulled", "recipient=" + row["recipient"])
            c.commit()
            return self.send_json(200, {"ok": True, "name": row["name"],
                "fields": json.loads(row["fields"]), "scope": declared,
                "ciphertext_b64": row["ciphertext_b64"], "iv_b64": row["iv_b64"],
                "wrapped_key_b64": row["wrapped_key_b64"],
                "filled_at": row["filled_at"]})
    def manifest(self, rid, qs):
        if not CFG.get("identity_pubkey_spki_b64"):
            return self.send_json(501, {"ok": False, "error": "identity unavailable"})
        with db() as c:
            row = c.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
            if not row: return self.send_json(404, {"ok": False, "error": "unknown request"})
            row = expire_lazy(c, row)
        tok = self.headers.get("x-fill-token") or qs.get("t", [""])[0]
        tok_ok = bool(tok and row["fill_token_hash"] and
                      hmac.compare_digest(token_hash(tok), row["fill_token_hash"]))
        if not tok_ok and not (self.scope_ok("vault:requests:read")
                               or self.scope_ok("vault:requests:accept")):
            return self.send_json(401 if not self.session() else 403,
                {"ok": False, "error": "vault:requests:read required"})
        if row["status"] == "expired":
            return self.send_json(410, {"ok": False, "error": "request expired"})
        if row["status"] != "pending":
            return self.send_json(409, {"ok": False, "error": "request is " + row["status"]})
        manifest = {"request_id": row["id"], "name": row["name"],
                    "purpose": row["purpose"], "fields": json.loads(row["fields"]),
                    "scope": json.loads(row["scope"]), "recipient": row["recipient"],
                    "recipient_pubkey_spki_b64": row["recipient_pubkey_spki_b64"],
                    "suite": SUITE,
                    "fill_endpoint": f"/api/requests/{row['id']}/fill",
                    "cancel_endpoint": f"/api/requests/{row['id']}/cancel",
                    "expires_at": row["expires_at"], "template_version": 1,
                    "sig_format": "ecdsa-der"}
        try: sig = sign_manifest(manifest)
        except Exception:
            return self.send_json(501, {"ok": False, "error": "identity unavailable"})
        return self.send_json(200, {"ok": True, "manifest": manifest,
            "signature_b64": sig,
            "identity_pubkey_spki_b64": CFG["identity_pubkey_spki_b64"]})
    def doctor(self):
        t = now()
        with db() as c:
            rows = c.execute("SELECT * FROM requests ORDER BY created_at").fetchall()
            rows = [expire_lazy(c, r) for r in rows]
            refused = c.execute("SELECT * FROM audit WHERE event='pull-refused' "
                                "AND created_at>? ORDER BY id DESC LIMIT 20",
                                (t - 7 * 86400,)).fetchall()
        flags = {"unfilled": [], "filled_never_pulled": [],
                 "expired_unfilled": [], "pull_refused_recent": []}
        for r in rows:
            base = {"id": r["id"], "name": r["name"], "recipient": r["recipient"],
                    "status": r["status"], "age_seconds": t - r["created_at"],
                    "created_at": r["created_at"], "expires_at": r["expires_at"]}
            if r["status"] == "pending":
                base["expires_in_seconds"] = r["expires_at"] - t
                base["expiry_approaching"] = (r["expires_at"] - t) < 24 * 3600
                flags["unfilled"].append(base)
            elif r["status"] == "filled" and not r["last_pulled_at"]:
                base["filled_at"] = r["filled_at"]
                flags["filled_never_pulled"].append(base)
            elif r["status"] == "expired":
                flags["expired_unfilled"].append(base)
        flags["pull_refused_recent"] = [
            {"request_id": r["request_id"], "name": r["name"],
             "detail": r["detail"], "created_at": r["created_at"]} for r in refused]
        return self.send_json(200, {"ok": True, "flags": flags})
    def fill_page(self, rid, tok):
        with db() as c:
            row = c.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
            if not row: return self.send_html(404, page("vault", "<p>unknown request</p>"))
            row = expire_lazy(c, row)
        tok_ok = bool(tok and row["fill_token_hash"] and
                      hmac.compare_digest(token_hash(tok), row["fill_token_hash"]))
        if not tok_ok and not (self.scope_ok("vault:requests:read")
                               or self.scope_ok("vault:requests:accept")):
            if self.session():
                return self.send_html(403, page("vault",
                    "<p>vault:requests:read scope required</p>"))
            status, headers, body = oidc().begin_login(
                f"/fill/{rid}" + (f"?t={tok}" if tok else ""))
            return self.send_headers(status, headers, body.encode())
        if row["status"] != "pending":
            return self.send_html(200, page("vault",
                f"<h1>{html.escape(row['name'])}</h1><p>{html.escape(row['status'])}</p>"))
        csrf = self.session()["csrf"] if self.session() and not tok_ok else ""
        return self.send_html(200, fill_html(row, tok if tok_ok else "", csrf))

def page(title, inner):
    """wrap inner html in the page shell (inline css, favicon)."""
    return f"""<!doctype html><html lang=en><head><meta charset=utf-8>
<title>{html.escape(title)}</title>
<meta name=viewport content="width=device-width,initial-scale=1">
<link rel=icon href=/assets/favicon.svg>
<style>body{{font-family:system-ui;background:#0d1014;color:#eee;max-width:640px;
margin:2rem auto;padding:0 1rem;line-height:1.5}}input,textarea{{width:100%;
box-sizing:border-box;background:#161b22;color:#eee;border:1px solid #333;
border-radius:6px;padding:.6rem;margin:.25rem 0 1rem;font:inherit}}
button{{background:#1db954;border:0;border-radius:6px;padding:.7rem 1.4rem;
font:inherit;cursor:pointer}}code,pre{{background:#161b22;border-radius:6px;
padding:.1rem .35rem}}pre{{padding:.8rem;overflow-x:auto}}a{{color:#8cf}}
label{{display:block}}</style></head><body>{inner}</body></html>"""
def index_page(sess=None):
    """public landing page with og/twitter metadata."""
    base = public_base()
    who = (f"<p>logged in as {html.escape(str(sess.get('username') or sess['principal_id']))}</p>"
           f'<form method=post action=/logout><input type=hidden name=csrf '
           f'value="{html.escape(sess["csrf"], quote=True)}">'
           "<button>log out</button></form>") if sess else \
        '<p><a href=/login>log in</a></p>'
    inner = f"""<h1>vault</h1>
<p>sealed secret requests. an agent declares what it needs, oz fills it
in the browser, the store holds ciphertext only.</p>
{who}
<p><a href=/healthz>healthz</a></p>"""
    head = f"""<meta name=description content="sealed secret requests: fill in the browser, ciphertext only at rest.">
<meta property="og:title" content="vault">
<meta property="og:description" content="sealed secret requests: fill in the browser, ciphertext only at rest.">
<meta property="og:url" content="{base}/">
<meta property="og:image" content="{base}/assets/og.png">
<meta property="og:image:alt" content="vault wordmark, sealed envelope on dark grid">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:image" content="{base}/assets/og.png">
<meta name="theme-color" content="#0d1014">
"""
    return page("vault", inner).replace("<link rel=icon", head + "<link rel=icon")
def fill_html(row, tok, csrf=""):
    """fill page: verifies the signed manifest against the pinned identity pubkey in-page, then encrypts client-side (suite in SUITE) before posting ciphertext."""
    # fill page uses the same signed-manifest flow as the widget: fetch
    # manifest, verify ecdsa signature against the identity pubkey
    # pinned here at render (page is served by vault itself), refuse
    # mismatch / unknown suite, then encrypt client-side.
    scope = json.loads(row["scope"])
    inner = f"""<h1>{html.escape(row['name'])}</h1>
<p>{html.escape(row['purpose'])}</p>
<p>recipient: <code>{html.escape(row['recipient'])}</code></p>
<p>scope</p><pre>{html.escape(json.dumps(scope, indent=2, sort_keys=True))}</pre>
<form id=fill><div id=fields></div>
<button id=go disabled>seal + send</button></form>
<p id=status>checking request…</p>
<script>
const RID={json.dumps(row['id'])}, TOK={json.dumps(tok)}, CSRF={json.dumps(csrf)},
PIN={json.dumps(CFG.get("identity_pubkey_spki_b64", ""))},
SUITE={json.dumps(SUITE)};
const b64d=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const b64e=b=>{{let s='';const u=new Uint8Array(b);
for(let i=0;i<u.length;i+=8192)s+=String.fromCharCode(...u.subarray(i,i+8192));
return btoa(s);}};
const canon=o=>Array.isArray(o)?'['+o.map(canon).join(',')+']'
:(o&&typeof o==='object')?'{{'+Object.keys(o).sort().map(
k=>JSON.stringify(k)+':'+canon(o[k])).join(',')+'}}':JSON.stringify(o);
// openssl emits der ecdsa sigs; webcrypto wants raw r||s.
const der2raw=d=>{{let i=2;const rd=()=>{{const l=d[i+1];
let v=d.subarray(i+2,i+2+l);i+=2+l;
while(v.length>32&&v[0]===0)v=v.subarray(1);
const o=new Uint8Array(32);o.set(v,32-v.length);return o;}};
const r=rd(),s=rd(),o=new Uint8Array(64);o.set(r);o.set(s,32);return o;}};
let M=null;
(async()=>{{
 const st=document.getElementById('status');
 try{{
  const headers=TOK?{{'x-fill-token':TOK}}:{{}};
  const r=await fetch('/api/requests/'+RID+'/manifest',{{headers}});
  if(!r.ok)throw new Error((await r.json()).error||r.status);
  const d=await r.json(); M=d.manifest;
  if(M.request_id!==RID||M.suite!==SUITE)
   throw new Error('manifest mismatch');
  const pin=await crypto.subtle.importKey('spki',b64d(PIN),
   {{name:'ECDSA',namedCurve:'P-256'}},false,['verify']);
  const ok=await crypto.subtle.verify({{name:'ECDSA',hash:'SHA-256'}},pin,
   der2raw(b64d(d.signature_b64)),
   new TextEncoder().encode(canon(M)));
  if(!ok)throw new Error('manifest signature mismatch');
  const box=document.getElementById('fields');
  for(const f of M.fields){{
   const lab=document.createElement('label');
   lab.textContent=f.label||f.name;
   // secret fields: autocomplete=off, not current-password — these
   // are new secrets being handed over, not a login to recall.
   const el=document.createElement(f.kind==='multiline'?'textarea':'input');
   if(f.kind!=='multiline')el.type='password';
   el.dataset.field=f.name;el.autocomplete='off';
   if(f.required)el.required=true;
   lab.appendChild(el);box.appendChild(lab);
  }}
  document.getElementById('go').disabled=false;
  st.textContent='';
 }}catch(err){{st.textContent='refused: '+err.message;}}
}})();
document.getElementById('fill').onsubmit=async e=>{{
 e.preventDefault();
 const st=document.getElementById('status');
 if(!M)return;
 const els=[...document.querySelectorAll('[data-field]')];
 const fields={{}};
 for(const el of els)fields[el.dataset.field]=el.value;
 try{{
  const pub=await crypto.subtle.importKey('spki',
   b64d(M.recipient_pubkey_spki_b64),
   {{name:'RSA-OAEP',hash:'SHA-256'}},false,['encrypt']);
  const aes=await crypto.subtle.generateKey(
   {{name:'AES-GCM',length:256}},true,['encrypt']);
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const aad=new TextEncoder().encode(canon(M.scope));
  const ct=await crypto.subtle.encrypt({{name:'AES-GCM',iv,additionalData:aad}},
   aes,new TextEncoder().encode(JSON.stringify({{fields}})));
  const raw=await crypto.subtle.exportKey('raw',aes);
  const wrapped=await crypto.subtle.encrypt({{name:'RSA-OAEP'}},pub,raw);
  const headers={{'content-type':'application/json'}};
  if(CSRF)headers['x-csrf-token']=CSRF;
  if(TOK)headers['x-fill-token']=TOK;
  const r=await fetch(M.fill_endpoint,{{method:'POST',headers,
   body:JSON.stringify({{ciphertext_b64:b64e(ct),iv_b64:b64e(iv),
    wrapped_key_b64:b64e(wrapped),scope:M.scope}})}});
  if(!r.ok)throw new Error((await r.json()).error||r.status);
  for(const el of els)el.value='';
  st.textContent='sealed.';
 }}catch(err){{st.textContent='failed: '+err.message;}}
}};
</script>"""
    return page("vault — " + row["name"], inner)

def main():
    """parse args, load env file, init db + identity, serve on 127.0.0.1:--port forever."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8142)
    ap.add_argument("--db", default="vault.db")
    ap.add_argument("--env", default="")
    ap.add_argument("--root", default="")
    a = ap.parse_args()
    load_env(a.env)
    CFG.update(root=a.root, db=a.db, channel=env("CHANNEL") or "dev",
               public_base=env("PUBLIC_BASE") or "")
    init_db(); init_identity()
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), H)
    srv.daemon_threads = True; srv.request_queue_size = 128
    print("vault on", a.port, flush=True)
    srv.serve_forever()

if __name__ == "__main__": main()
