"""Lab platform control plane (fictional, local-only teaching lab).

- Seeds the fictional site files into the site storage on startup.
- Serves a tiny admin API: POST /admin/api/login, GET /admin/api/sites.
- GET /ready returns this lab's health identifier.
"""
import hashlib
import hmac
import json
import os
import secrets
import shutil
import struct
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVICE = "jusnity-site-platform-lab"
VARIANT = "vulnerable-main"

SEED_DIR = "/opt/lab_seed"
SITES_ROOT = "/srv/sites"
SITE_IDS = ("site_a", "site_b", "site_c")

ADMIN_USER = "lab_admin"
ADMIN_PASSWORD = os.environ.get("LAB_ADMIN_PASSWORD", "demo_admin_pass_change_me")
# Demo TOTP key (RFC 6238, HMAC-SHA1, 30s, 6 digits). Teaching value only.
ADMIN_TOTP_KEY = os.environ.get("LAB_ADMIN_TOTP_KEY", "lab-demo-totp-key-change-me").encode()

SESSIONS: dict[str, dict] = {}
SESSION_TTL = 900


def log(msg: str) -> None:
    print(f"[platform] {msg}", flush=True)


def totp_at(key: bytes, counter: int) -> str:
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def totp_ok(otp: str) -> bool:
    if not isinstance(otp, str) or len(otp) != 6 or not otp.isdigit():
        return False
    now = int(time.time() // 30)
    return any(hmac.compare_digest(totp_at(ADMIN_TOTP_KEY, now + d), otp) for d in (-1, 0, 1))


def seed_sites() -> int:
    """Copy the fictional seed files into the shared site storage (first boot only)."""
    seeded = 0
    for site in SITE_IDS:
        dst = os.path.join(SITES_ROOT, site)
        flag = os.path.join(dst, ".lab_seeded")
        if not os.path.exists(flag):
            shutil.copytree(os.path.join(SEED_DIR, site), dst, dirs_exist_ok=True)
            with open(flag, "w", encoding="utf-8") as fh:
                fh.write("seeded\n")
        seeded += 1
    return seeded


def count_public_files(site: str) -> int:
    n = 0
    for _root, _dirs, files in os.walk(os.path.join(SITES_ROOT, site, "public")):
        n += len(files)
    return n


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-platform"
    sys_version = ""

    def log_message(self, fmt, *args):  # keep container logs short
        return

    def _send(self, status: int, obj: dict) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _session(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        s = SESSIONS.get(auth[7:].strip())
        if not s or s["exp"] < time.time():
            return None
        return s

    def do_GET(self):
        if self.path == "/ready":
            ok = all(os.path.exists(os.path.join(SITES_ROOT, s, ".lab_seeded")) for s in SITE_IDS)
            self._send(200 if ok else 503, {
                "service": SERVICE, "variant": VARIANT,
                "sites_seeded": sum(os.path.exists(os.path.join(SITES_ROOT, s, ".lab_seeded")) for s in SITE_IDS),
            })
            return
        if self.path == "/admin/api/sites":
            if not self._session():
                self._send(401, {"error": "unauthorized"})
                return
            self._send(200, {"sites": [{"site_id": s, "public_files": count_public_files(s)} for s in SITE_IDS]})
            return
        self._send(404, {"error": "not_found"})

    def do_POST(self):
        if self.path != "/admin/api/login":
            self._send(404, {"error": "not_found"})
            return
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if n <= 0 or n > 4096:
                raise ValueError("bad length")
            req = json.loads(self.rfile.read(n).decode("utf-8"))
            if not isinstance(req, dict):
                raise ValueError("bad body")
        except (ValueError, UnicodeDecodeError):
            self._send(400, {"error": "bad_request"})
            return

        user_ok = hmac.compare_digest(str(req.get("username", "")), ADMIN_USER)
        pass_ok = hmac.compare_digest(str(req.get("password", "")), ADMIN_PASSWORD)
        if not (user_ok and pass_ok):
            log("admin login denied reason=bad_credentials")
            self._send(401, {"error": "invalid_credentials"})
            return

        otp = req.get("otp")
        # 脆弱性（main）：MFA は登録済みだが「任意」扱い。otp を送らなければパスワードだけで管理画面に入れる。
        if otp not in (None, ""):
            if not totp_ok(str(otp)):
                log("admin login denied reason=bad_otp")
                self._send(401, {"error": "invalid_otp"})
                return

        token = secrets.token_urlsafe(24)
        SESSIONS[token] = {"user": ADMIN_USER, "exp": time.time() + SESSION_TTL, "mfa": bool(otp)}
        log(f"admin login allowed mfa={bool(otp)}")
        self._send(200, {"token": token, "expires_in": SESSION_TTL})


def main() -> None:
    n = seed_sites()
    log(f"seeded sites={n} variant={VARIANT}")
    srv = ThreadingHTTPServer(("0.0.0.0", 8000), Handler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    main()
