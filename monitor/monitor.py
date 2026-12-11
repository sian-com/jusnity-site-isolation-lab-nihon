"""Site monitor for a local-only teaching lab.

main: liveness only. It checks that each site answers HTTP 200 through the gateway,
but it never looks at file contents, so tampering or planted files go unnoticed.
"""
import os
import time
import urllib.error
import urllib.request

GATEWAY = os.environ.get("LAB_GATEWAY_URL", "http://gateway:8080")
SITE_IDS = ("site_a", "site_b", "site_c")
INTERVAL = 10


def log(msg: str) -> None:
    print(f"[monitor] {msg}", flush=True)


def main() -> None:
    log("start mode=liveness-only")
    while True:
        for site in SITE_IDS:
            try:
                with urllib.request.urlopen(f"{GATEWAY}/{site}/", timeout=3) as r:
                    status = r.status
            except urllib.error.HTTPError as e:
                status = e.code
            except Exception:
                status = "ERR"
            log(f"liveness site={site} status={status}")
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
