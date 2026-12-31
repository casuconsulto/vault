"""unified-auth oidc-lite client (spec: unified-auth slice 2).

shared-shape copy per python surface (ecosystem-forced python;
the estate client is deploy-budget router/modules/_shared/oidc.js
and this mirrors it): authorization code + PKCE S256 redirect to
the IdP at auth.casuconsulto.click, opaque server-side property
session (24h, then silent re-authorize), scope guards, csrf.
properties never see a passcode. fail closed: unconfigured client
secret or IdP unreachable = no new login; existing property
sessions keep working until expiry (introspection is cached and a
network failure never kills a live session, an active:false does).

stdlib only. id_token ES256 verification is pure-python p-256
math (no cryptography lib in these envs; wanderlust/auth.py is
the precedent) against the IdP jwks, plus userinfo for profile.
secret + issuer override come from the environment at call time:
AUTH_ISSUER (tests/stub) and the per-client secret var named in
the client registry (deploy-budget router/modules/auth/clients.js).
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ISSUER = "https://auth.casuconsulto.click"
SESSION_S = 24 * 3600
PENDING_S = 600
INTROSPECT_CACHE_S = 300
HTTP_TIMEOUT_S = 5


def _b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _sha(s):
    return hashlib.sha256(str(s).encode()).hexdigest()


def _rand(n=32):
    return _b64u(secrets.token_bytes(n))


def _now():
    return int(time.time())


def scope_allowed(granted, wanted):
    """segment-wise scope match; '*:*' and per-segment '*' wildcards."""
    w = wanted.split(":")
    for g in granted or []:
        if g == "*:*":
            return True
        gp = g.split(":")
        if len(gp) == len(w) and all(
                seg == "*" or seg == w[i] for i, seg in enumerate(gp)):
            return True
    return False


def parse_cookies(header):
    out = {}
    for part in (header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k:
            out[k] = v
    return out


# ---- es256 (p-256) verify, pure python ------------------------------
_P256 = (0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
         0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
         0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
         0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
         0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551)


def _ec_add(p, q, prime, a):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % prime == 0:
        return None
    if p == q:
        m = (3 * x1 * x1 + a) * pow(2 * y1, -1, prime) % prime
    else:
        m = (y2 - y1) * pow(x2 - x1, -1, prime) % prime
    x3 = (m * m - x1 - x2) % prime
    return x3, (m * (x1 - x3) - y1) % prime


def _ec_mul(k, point, prime, a):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _ec_add(result, addend, prime, a)
        addend = _ec_add(addend, addend, prime, a)
        k >>= 1
    return result


def verify_es256_raw(x_bytes, y_bytes, signed, sig_raw):
    """ecdsa p-256 sha256 verify; sig is raw r||s (jws form)."""
    prime, a, gx, gy, n = _P256
    if len(sig_raw) != 64:
        return False
    r = int.from_bytes(sig_raw[:32], "big")
    s = int.from_bytes(sig_raw[32:], "big")
    if not (1 <= r < n and 1 <= s < n):
        return False
    q = (int.from_bytes(x_bytes, "big"), int.from_bytes(y_bytes, "big"))
    # public point must be on the curve: y^2 = x^3 + a x + b (mod p)
    b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
    if (q[1] * q[1] - (q[0] ** 3 + a * q[0] + b)) % prime != 0:
        return False
    z = int.from_bytes(hashlib.sha256(signed).digest(), "big")
    w = pow(s, -1, n)
    point = _ec_add(_ec_mul(z * w % n, (gx, gy), prime, a),
                    _ec_mul(r * w % n, q, prime, a), prime, a)
    return point is not None and point[0] % n == r


class OIDCError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


class OIDCClient:
    """one registered IdP client bound to one property surface.

    env: mapping read at call time (default os.environ; pond passes
    its .env dict merged over os.environ). session_file: json store
    of hashed session ids, mode 600; session_file_var names an env
    override. old_cookies: pre-cutover cookie names cleared on
    callback/logout and never accepted.
    """

    def __init__(self, client_id, secret_var, redirect_uri, scopes,
                 cookie, session_file=None, session_file_var=None,
                 old_cookies=(), env=None):
        self.client_id = client_id
        self.secret_var = secret_var
        self.redirect_uri = redirect_uri
        self.scopes = list(scopes)
        self.cookie = cookie
        self._session_file = session_file
        self.session_file_var = session_file_var
        self.old_cookies = tuple(old_cookies)
        self._env = env
        self._lock = threading.Lock()
        self._jwks = None  # (issuer, keys, at)

    @property
    def env(self):
        return os.environ if self._env is None else self._env

    @property
    def issuer(self):
        return (self.env.get("AUTH_ISSUER") or ISSUER).rstrip("/")

    @property
    def secret(self):
        return self.env.get(self.secret_var) or None

    @property
    def configured(self):
        return bool(self.secret)

    @property
    def session_file(self):
        if self.session_file_var and self.env.get(self.session_file_var):
            return self.env[self.session_file_var]
        return self._session_file or os.path.join(
            "/tmp", f"oidc-sessions-{self.client_id}.json")

    # ---- server-side property sessions (json file, hashed ids) --
    def _load_sessions(self):
        try:
            with open(self.session_file) as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_sessions(self, sessions):
        path = self.session_file
        os.makedirs(os.path.dirname(os.path.abspath(path)),
                    exist_ok=True, mode=0o700)
        tmp = f"{path}.tmp-{os.getpid()}-{threading.get_ident()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as f:
                fd = None
                json.dump(sessions, f)
        finally:
            if fd is not None:
                os.close(fd)
        os.replace(tmp, path)

    @staticmethod
    def _prune(sessions):
        t = _now()
        return {k: v for k, v in sessions.items()
                if isinstance(v, dict) and v.get("expires_at", 0) > t}

    def session(self, cookie_header):
        """live property session dict for the cookie, or None.
        old pre-cutover cookies are never read."""
        token = parse_cookies(cookie_header).get(self.cookie)
        if not token:
            return None
        s = self._prune(self._load_sessions()).get(_sha(token))
        if not s:
            return None
        return {**s, "id_hash": _sha(token)}

    def live_session(self, cookie_header):
        """session() + cached introspection: definitive active:false
        kills it, IdP trouble leaves it standing until expiry."""
        s = self.session(cookie_header)
        if not s or not s.get("access_token") or not self.configured:
            return s
        if _now() - s.get("introspected_at", 0) < INTROSPECT_CACHE_S:
            return s
        try:
            data = self._post_form("/introspect", {
                "token": s["access_token"], "client_id": self.client_id,
                "client_secret": self.secret})
        except Exception:
            return s
        with self._lock:
            sessions = self._prune(self._load_sessions())
            if not data.get("active"):
                sessions.pop(s["id_hash"], None)
                self._save_sessions(sessions)
                return None
            if s["id_hash"] in sessions:
                sessions[s["id_hash"]]["introspected_at"] = _now()
                self._save_sessions(sessions)
        return s

    @staticmethod
    def require_scope(session, scope):
        return bool(session) and scope_allowed(
            session.get("scopes"), scope)

    @staticmethod
    def csrf_ok(session, given):
        want = (session or {}).get("csrf") or ""
        return bool(want and given) and hmac.compare_digest(
            str(given), want)

    # ---- idp http ------------------------------------------------
    def _post_form(self, path, fields):
        req = urllib.request.Request(
            self.issuer + path,
            data=urllib.parse.urlencode(fields).encode(),
            headers={"content-type":
                     "application/x-www-form-urlencoded"},
            method="POST")
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_S) as r:
            return json.load(r)

    def _get_json(self, path, token=None):
        headers = {"authorization": f"Bearer {token}"} if token else {}
        req = urllib.request.Request(self.issuer + path,
                                     headers=headers)
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_S) as r:
            return json.load(r)

    def _verify_id_token(self, id_token, nonce):
        parts = str(id_token or "").split(".")
        if len(parts) != 3:
            raise OIDCError("id_token malformed", 401)
        try:
            header = json.loads(_unb64u(parts[0]))
            claims = json.loads(_unb64u(parts[1]))
            sig = _unb64u(parts[2])
        except Exception:
            raise OIDCError("id_token malformed", 401)
        if header.get("alg") != "ES256":
            raise OIDCError("id_token alg", 401)
        if (not self._jwks or self._jwks[0] != self.issuer
                or _now() - self._jwks[2] > 3600):
            try:
                keys = self._get_json("/jwks.json").get("keys") or []
            except Exception:
                raise OIDCError("jwks fetch failed", 503)
            self._jwks = (self.issuer, keys, _now())
        jwk = next((k for k in self._jwks[1]
                    if k.get("kid") == header.get("kid")), None)
        if not jwk:
            # key rotation: one forced refresh, then refuse.
            try:
                keys = self._get_json("/jwks.json").get("keys") or []
            except Exception:
                raise OIDCError("jwks fetch failed", 503)
            self._jwks = (self.issuer, keys, _now())
            jwk = next((k for k in keys
                        if k.get("kid") == header.get("kid")), None)
            if not jwk:
                raise OIDCError("id_token kid unknown", 401)
        try:
            ok = verify_es256_raw(_unb64u(jwk["x"]), _unb64u(jwk["y"]),
                                  f"{parts[0]}.{parts[1]}".encode(),
                                  sig)
        except Exception:
            ok = False
        if not ok:
            raise OIDCError("id_token signature", 401)
        if (claims.get("iss") != self.issuer
                or claims.get("aud") != self.client_id
                or claims.get("exp", 0) < _now()
                or (nonce and claims.get("nonce") != nonce)
                or not claims.get("sub")):
            raise OIDCError("id_token claims", 401)
        return claims

    # ---- login redirect + callback -------------------------------
    def _sign_pending(self, payload):
        body = _b64u(json.dumps(payload).encode())
        mac = _b64u(hmac.new((self.secret or "unconfigured").encode(),
                             body.encode(), hashlib.sha256).digest())
        return f"{body}.{mac}"

    def _read_pending(self, value):
        if not value or "." not in value:
            return None
        body, mac = value.rsplit(".", 1)
        want = _b64u(hmac.new((self.secret or "unconfigured").encode(),
                              body.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(mac, want):
            return None
        try:
            payload = json.loads(_unb64u(body))
        except Exception:
            return None
        return payload if payload.get("exp", 0) > _now() else None

    @staticmethod
    def _safe_return(r, fallback="/"):
        if (isinstance(r, str) and r.startswith("/")
                and not r.startswith("//") and "\\" not in r):
            return r
        return fallback

    def _cookie(self, name, value, max_age):
        return (f"{name}={value}; Path=/; HttpOnly; Secure; "
                f"SameSite=Lax; Max-Age={max_age}")

    def _clear_old(self):
        return [("set-cookie", self._cookie(name, "", 0))
                for name in self.old_cookies]

    def begin_login(self, return_to="/"):
        """(status, headers, body): 303 to the IdP authorize, or
        503 fail-closed when the client secret is unconfigured."""
        if not self.configured:
            return 503, [("content-type", "text/plain")], \
                "auth client unconfigured"
        verifier = _rand(48)
        challenge = _b64u(hashlib.sha256(verifier.encode()).digest())
        state, nonce = _rand(24), _rand(24)
        pending = self._sign_pending({
            "state": state, "nonce": nonce, "verifier": verifier,
            "return_to": self._safe_return(return_to),
            "exp": _now() + PENDING_S})
        q = urllib.parse.urlencode({
            "client_id": self.client_id, "response_type": "code",
            "redirect_uri": self.redirect_uri,
            "scope": " ".join(["openid", "profile", *self.scopes]),
            "state": state, "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256"})
        return 303, [
            ("location", f"{self.issuer}/authorize?{q}"),
            ("set-cookie", self._cookie(
                f"{self.cookie}_pending", pending, PENDING_S)),
        ], ""

    def handle_callback(self, query, cookie_header):
        """(status, headers, body, session|None). query: parse_qs
        dict or flat dict. mints the 24h property session."""
        def q(name):
            v = query.get(name)
            return v[0] if isinstance(v, list) and v else v
        clear_pending = ("set-cookie", self._cookie(
            f"{self.cookie}_pending", "", 0))

        def fail(msg, status=400):
            return status, [clear_pending,
                            ("content-type", "text/plain")], \
                f"login failed: {msg}", None
        if not self.configured:
            return fail("auth client unconfigured", 503)
        if q("error"):
            return fail(str(q("error")), 401)
        pending = self._read_pending(
            parse_cookies(cookie_header).get(f"{self.cookie}_pending"))
        if not pending or q("state") != pending.get("state"):
            return fail("state mismatch")
        if not q("code"):
            return fail("no code")
        try:
            tok = self._post_form("/token", {
                "grant_type": "authorization_code", "code": q("code"),
                "client_id": self.client_id,
                "client_secret": self.secret,
                "redirect_uri": self.redirect_uri,
                "code_verifier": pending["verifier"]})
        except urllib.error.HTTPError:
            return fail("token exchange refused", 401)
        except Exception:
            return fail("identity provider unreachable", 503)
        try:
            claims = self._verify_id_token(tok.get("id_token"),
                                           pending.get("nonce"))
        except OIDCError as e:
            return fail(str(e), e.status)
        profile = {}
        try:
            profile = self._get_json("/userinfo",
                                     tok.get("access_token"))
            if profile.get("sub") not in (None, claims["sub"]):
                return fail("userinfo sub mismatch", 401)
        except OIDCError:
            raise
        except Exception:
            profile = {}  # claims suffice
        token = _rand(32)
        record = {
            "principal_id": claims["sub"],
            "username": claims.get("preferred_username")
            or profile.get("preferred_username"),
            "display": claims.get("name") or profile.get("name"),
            "scopes": (tok.get("scope") or "").split(),
            "roles": profile.get("roles") or [],
            "access_token": tok.get("access_token"),
            "csrf": _rand(24),
            "created_at": _now(), "expires_at": _now() + SESSION_S,
            "introspected_at": _now(),
        }
        with self._lock:
            sessions = self._prune(self._load_sessions())
            sessions[_sha(token)] = record
            self._save_sessions(sessions)
        headers = [("location", pending.get("return_to") or "/"),
                   ("set-cookie", self._cookie(
                       self.cookie, token, SESSION_S)),
                   clear_pending, *self._clear_old()]
        return 303, headers, "", {**record, "id_hash": _sha(token)}

    def end_session(self, cookie_header, redirect_to="/"):
        """(status, headers, body): drop the server-side session,
        clear cookies, 303 to redirect_to (local path only)."""
        token = parse_cookies(cookie_header).get(self.cookie)
        if token:
            with self._lock:
                sessions = self._prune(self._load_sessions())
                sessions.pop(_sha(token), None)
                self._save_sessions(sessions)
        return 303, [
            ("location", self._safe_return(redirect_to)),
            ("set-cookie", self._cookie(self.cookie, "", 0)),
            *self._clear_old()], ""
