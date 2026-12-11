"""Site monitor for a local-only teaching lab.

solution: file integrity monitoring. At start it records the SHA-256 of every file under each
site's public/ directory, then compares every few seconds and logs one ALERT line per change
(modified / added / removed). Unchanged files never produce an alert.
"""
import hashlib
import os
import time

SITES_ROOT = "/srv/sites"
SITE_IDS = ("site_a", "site_b", "site_c")
INTERVAL = 2
HEARTBEAT_EVERY = 15  # loops


def log(msg: str) -> None:
    print(f"[monitor] {msg}", flush=True)


def sha256_of(path: str) -> str | None:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def snapshot() -> dict[str, str]:
    snap: dict[str, str] = {}
    for site in SITE_IDS:
        pub = os.path.join(SITES_ROOT, site, "public")
        for root, _dirs, files in os.walk(pub):
            for f in files:
                full = os.path.join(root, f)
                digest = sha256_of(full)
                if digest is not None:
                    snap[os.path.relpath(full, SITES_ROOT)] = digest
    return snap


def wait_for_seed() -> None:
    for _ in range(60):
        if all(os.path.exists(os.path.join(SITES_ROOT, s, ".lab_seeded")) for s in SITE_IDS):
            return
        time.sleep(1)
    log("WARN seed flag not found; starting anyway")


def main() -> None:
    wait_for_seed()
    baseline = snapshot()
    log(f"start mode=integrity baseline_files={len(baseline)}")
    loops = 0
    while True:
        time.sleep(INTERVAL)
        current = snapshot()
        for path in sorted(set(baseline) | set(current)):
            before, after = baseline.get(path), current.get(path)
            if before == after:
                continue
            if before is None:
                change = "added"
            elif after is None:
                change = "removed"
            else:
                change = "modified"
            log(f"ALERT integrity change={change} path={path} sha256={(after or '-')[:16]}")
        baseline = current
        loops += 1
        if loops % HEARTBEAT_EVERY == 0:
            log(f"heartbeat files={len(current)}")


if __name__ == "__main__":
    main()
