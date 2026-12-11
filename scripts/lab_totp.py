#!/usr/bin/env python3
"""Print the current 6-digit TOTP for the lab's demo admin account (teaching value only).

RFC 6238 / HMAC-SHA1 / 30 seconds / 6 digits. The key is the demo value in docker-compose.yml.
Usage: python3 scripts/lab_totp.py [--offset N]   (N = number of 30s steps to shift)
"""
import hashlib
import hmac
import os
import struct
import sys
import time

KEY = os.environ.get("LAB_ADMIN_TOTP_KEY", "lab-demo-totp-key-change-me").encode()


def totp_at(key: bytes, counter: int) -> str:
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def main() -> int:
    offset = 0
    if len(sys.argv) == 3 and sys.argv[1] == "--offset":
        offset = int(sys.argv[2])
    elif len(sys.argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    print(totp_at(KEY, int(time.time() // 30) + offset))
    return 0


if __name__ == "__main__":
    sys.exit(main())
