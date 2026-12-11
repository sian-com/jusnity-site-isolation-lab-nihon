"""Fictional faculty site CMS (site_a) for a local-only teaching lab.

- GET  /site_a/cms/health   : health identifier
- POST /site_a/cms/contact  : stores a contact-form submission in the site's private backup
"""
import datetime
import json
import os
import sys
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVICE = "jusnity-site-cms-lab"
SITE_ID = os.environ.get("LAB_SITE_ID", "site_a")
SITE_ROOT = os.path.join("/srv/sites", SITE_ID)
BACKUP = os.path.join(SITE_ROOT, "private", "form_backup.jsonl")
PREFIX = f"/{SITE_ID}/cms"


def log(msg: str) -> None:
    print(f"[{SITE_ID}-cms] {msg}", flush=True)


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-site-cms"
    sys_version = ""

    def log_message(self, fmt, *args):
        return

    def _send(self, status: int, obj: dict) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == f"{PREFIX}/health":
            self._send(200, {"service": SERVICE, "site": SITE_ID})
            return
        self._send(404, {"error": "not_found"})

    def do_POST(self):
        if self.path != f"{PREFIX}/contact":
            self._send(404, {"error": "not_found"})
            return
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if n <= 0 or n > 4096:
                raise ValueError("bad length")
            req = json.loads(self.rfile.read(n).decode("utf-8"))
            if not isinstance(req, dict):
                raise ValueError("bad body")
            name = str(req.get("name", "")).strip()
            email = str(req.get("email", "")).strip()
            message = str(req.get("message", "")).strip()
            if not (0 < len(name) <= 64 and 0 < len(email) <= 128 and "@" in email and 0 < len(message) <= 1000):
                raise ValueError("bad fields")
        except (ValueError, UnicodeDecodeError):
            self._send(400, {"error": "bad_request"})
            return
        receipt = uuid.uuid4().hex[:12]
        row = {
            "receipt": receipt,
            "received_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "name": name, "email": email, "message": message,
        }
        try:
            with open(BACKUP, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(row, ensure_ascii=False) + "\n")
        except OSError as e:
            log(f"contact store failed errno={e.errno}")
            self._send(500, {"error": "store_failed"})
            return
        log(f"contact stored receipt={receipt}")
        self._send(201, {"ok": True, "receipt": receipt})


def main() -> None:
    log(f"start site_root={SITE_ROOT}")
    srv = ThreadingHTTPServer(("0.0.0.0", 8000), Handler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    main()
