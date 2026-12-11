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
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVICE = "jusnity-site-platform-lab"
VARIANT = "hardened-solution"

SEED_DIR = "/opt/lab_seed"
SITES_ROOT = "/srv/sites"
SITE_IDS = ("site_a", "site_b", "site_c")
# 修正（権限層）：サイトごとの専用実行 UID を割り当て、root や他コンテナ（monitor 等）から private/ を分離する
SITE_RUNTIME_UID = {"site_a": 10001, "site_b": 10002, "site_c": 10003}

ADMIN_USER = "lab_admin"
ADMIN_PASSWORD = os.environ.get("LAB_ADMIN_PASSWORD", "demo_admin_pass_change_me")
# Demo TOTP key (RFC 6238, HMAC-SHA1, 30s, 6 digits). Teaching value only.
ADMIN_TOTP_KEY = os.environ.get("LAB_ADMIN_TOTP_KEY", "lab-demo-totp-key-change-me").encode()

STATE_LOCK = threading.Lock()
SESSIONS: dict[str, dict] = {}
AUTH_STATE = {"last_totp_step": -1}
SESSION_TTL = 900


def log(msg: str) -> None:
    print(f"[platform] {msg}", flush=True)


def totp_at(key: bytes, counter: int) -> str:
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def match_totp_step(otp) -> int | None:
    if not isinstance(otp, str) or len(otp) != 6 or not otp.isdigit():
        return None
    now = int(time.time() // 30)
    matched = None
    for d in (-1, 0, 1):
        step = now + d
        if hmac.compare_digest(totp_at(ADMIN_TOTP_KEY, step), otp):
            matched = step
    return matched


def apply_site_permissions(site: str) -> None:
    """修正（権限層）：公開ファイルは基盤（root）所有の読み取り専用、private/ はそのサイトの実行ユーザーだけ。"""
    base = os.path.join(SITES_ROOT, site)
    os.chown(base, 0, 0)
    os.chmod(base, 0o755)
    for root, dirs, files in os.walk(os.path.join(base, "public")):
        os.chown(root, 0, 0)
        os.chmod(root, 0o755)
        for f in files:
            fp = os.path.join(root, f)
            os.chown(fp, 0, 0)
            os.chmod(fp, 0o644)
    owner = SITE_RUNTIME_UID.get(site, 0)
    for root, dirs, files in os.walk(os.path.join(base, "private")):
        os.chown(root, owner, owner)
        os.chmod(root, 0o700)
        for f in files:
            fp = os.path.join(root, f)
            os.chown(fp, owner, owner)
            os.chmod(fp, 0o600)


def seed_sites() -> int:
    """Copy the fictional seed files into each site's own volume (first boot only)."""
    seeded = 0
    for site in SITE_IDS:
        dst = os.path.join(SITES_ROOT, site)
        flag = os.path.join(dst, ".lab_seeded")
        if not os.path.exists(flag):
            shutil.copytree(os.path.join(SEED_DIR, site), dst, dirs_exist_ok=True)
            apply_site_permissions(site)
            with open(flag, "w", encoding="utf-8") as fh:
                fh.write("seeded\n")
            os.chmod(flag, 0o644)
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
        with STATE_LOCK:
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

        username = req.get("username")
        password = req.get("password")
        otp = req.get("otp")
        user_ok = isinstance(username, str) and hmac.compare_digest(username, ADMIN_USER)
        pass_ok = isinstance(password, str) and hmac.compare_digest(password, ADMIN_PASSWORD)
        # 修正（認証層）：MFA（TOTP）を必須にし、エラー応答を統一してパスワード検証オラクルと同一 TOTP のリプレイを防ぐ
        step = match_totp_step(otp)
        allowed = False
        token = ""
        with STATE_LOCK:
            if user_ok and pass_ok and step is not None and step > AUTH_STATE["last_totp_step"]:
                AUTH_STATE["last_totp_step"] = step
                token = secrets.token_urlsafe(24)
                SESSIONS[token] = {"user": ADMIN_USER, "exp": time.time() + SESSION_TTL, "mfa": True}
                allowed = True

        if not allowed:
            log("admin login denied")
            self._send(401, {"error": "invalid_credentials"})
            return

        log(f"admin login allowed mfa=True step={step}")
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
