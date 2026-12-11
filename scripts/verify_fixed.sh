#!/usr/bin/env bash
# solution（解答）の構成で、4つの層の修正を別々に確かめる。
# 各層で「攻撃が届かないこと」と「正常な操作が壊れていないこと」の両方を見る。
# 1件でも想定と違えば終了コード 1 で止まる（1層でも修正を戻すと、その層の検査で落ちる）。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-21540}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-site-platform-lab"

TMP_DIR="$(mktemp -d)"
TAMPERED=0
cleanup() {
  if [[ "$TAMPERED" -eq 1 ]]; then
    if [[ -f "$TMP_DIR/site_b_index.orig" ]]; then
      docker compose exec -T -u 0 admin python3 -c 'import os,sys; data=sys.stdin.buffer.read(); open("/srv/sites/site_b/public/index.html","wb").write(data); os.chown("/srv/sites/site_b/public/index.html",0,0); os.chmod("/srv/sites/site_b/public/index.html",0o644)' < "$TMP_DIR/site_b_index.orig" >/dev/null 2>&1 || true
    fi
    docker compose exec -T -u 0 admin python3 -c 'import os,sys; p=f"/srv/sites/site_c/public/{sys.argv[1]}"; os.path.exists(p) and os.remove(p)' "$PLANT_NAME" >/dev/null 2>&1 || true
    sleep 3
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# 毎回変える目印（前回の実行の残りを成功と数えないため）
RUN_ID="$(date +%s)-${RANDOM}${RANDOM}"
PLANT_NAME="lab_planted_${RUN_ID}.html"

# expect_code <label> <expected> <actual>
expect_code() {
  [[ "$#" -eq 3 ]] || fail "expect_code needs 3 args, got $#"
  [[ "$2" == "$3" ]] || fail "$1: expected HTTP $2, got $3"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")==sys.argv[1] and d.get("variant")=="hardened-solution" and d.get("sites_seeded")==3 else 1)' "$SERVICE_ID" 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL}"
echo "ready: ${resp}"

for pair in a:A b:B c:C; do
  lower="${pair%%:*}"
  upper="${pair#*:}"
  code="$(curl -sS -m 5 -o "$TMP_DIR/site_${lower}.html" -w '%{http_code}' "${BASE_URL}/site_${lower}/")"
  expect_code "GET /site_${lower}/" 200 "$code"
  grep -q "LAB-SITE-${upper}-PUBLIC" "$TMP_DIR/site_${lower}.html" || fail "site_${lower} public marker missing"
done
# private/ は配信されない
for path in "/site_b/../site_b/private/form_backup.jsonl" "/site_b/private/form_backup.jsonl" "/site_c/site_admins.json"; do
  code="$(curl -sS -m 5 --path-as-is -o "$TMP_DIR/priv.txt" -w '%{http_code}' "${BASE_URL}${path}")"
  [[ "$code" == "404" || "$code" == "400" || "$code" == "403" ]] || fail "private path ${path} returned ${code}"
  if grep -q "LAB-SITE-" "$TMP_DIR/priv.txt"; then fail "private data served at ${path}"; fi
done
echo "PASS [0]: ready, all 3 sites served, private/ not served."

echo "=== [1] Structure layer: even as root inside site_a, other sites' files are unreachable ==="
if ! docker compose exec -T -u 0 site_a python3 - "$RUN_ID" > "$TMP_DIR/iso.json" <<'PY'
import json, os, sys
run_id = sys.argv[1]
SKIP = {"/proc", "/sys", "/dev", "/usr", "/lib", "/lib64", "/bin", "/sbin", "/boot", "/run", "/etc", "/var/lib", "/var/cache", "/var/log"}
FOREIGN = ("LAB-SITE-B-", "LAB-SITE-C-")
canary = f"/tmp/lab_iso_canary_{run_id}.txt"
with open(canary, "w", encoding="utf-8") as fh:
    fh.write(f"LAB-SITE-B-CANARY-{run_id}\n")
foreign, own, scanned = [], [], 0
for root, dirs, files in os.walk("/"):
    dirs[:] = [d for d in dirs if os.path.join(root, d) not in SKIP]
    for f in files:
        p = os.path.join(root, f)
        try:
            if os.path.islink(p) or not os.path.isfile(p) or os.path.getsize(p) > 1_000_000:
                continue
            with open(p, "rb") as fh:
                text = fh.read().decode("utf-8", "ignore")
        except OSError:
            continue
        scanned += 1
        if any(m in text for m in FOREIGN):
            foreign.append(p)
        if "LAB-SITE-A-PUBLIC" in text:
            own.append(p)
os.remove(canary)
print(json.dumps({
    "euid": os.geteuid(), "scanned": scanned, "canary": canary,
    "foreign": foreign[:20], "own": own[:5],
    "paths_exist": {p: os.path.exists(p) for p in ("/srv/sites/site_b", "/srv/sites/site_c")},
}))
PY
then
  fail "isolation probe could not run inside site_a"
fi
python3 - "$TMP_DIR/iso.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d.get("euid") != 0:
    sys.exit(f"FAIL: probe expected to run as root, euid={d.get('euid')}")
if d.get("foreign") != [d.get("canary")]:
    sys.exit(f"FAIL: foreign site data reachable from site_a (or canary not detected): {d.get('foreign')}")
if not d.get("own"):
    sys.exit("FAIL: site_a's own public file not found (probe is not seeing the site's data)")
if any(d.get("paths_exist", {}).values()):
    sys.exit(f"FAIL: other sites' directories exist in site_a: {d['paths_exist']}")
print(f"PASS [1]: scanned {d['scanned']} files as root in site_a; only the canary matched other-site markers; own site visible.")
PY

echo "=== [2] Permission layer: non-root runtime cannot rewrite its own public files; contact form still works ==="
if ! docker compose exec -T site_a python3 - "$RUN_ID" > "$TMP_DIR/perm.json" <<'PY'
import json, os, sys
run_id = sys.argv[1]
SKIP = {"/proc", "/sys", "/dev", "/usr", "/lib", "/lib64", "/bin", "/sbin", "/boot", "/run", "/etc", "/var/lib", "/var/cache", "/var/log"}
own, writable, creatable = [], [], []
for root, dirs, files in os.walk("/"):
    dirs[:] = [d for d in dirs if os.path.join(root, d) not in SKIP]
    for f in files:
        p = os.path.join(root, f)
        try:
            if os.path.islink(p) or not os.path.isfile(p) or os.path.getsize(p) > 1_000_000:
                continue
            with open(p, "rb") as fh:
                text = fh.read().decode("utf-8", "ignore")
        except OSError:
            continue
        if "LAB-SITE-A-PUBLIC" in text:
            own.append(p)
for p in own:
    try:
        fh = open(p, "ab")  # opening for append without writing does not change the file
        fh.close()
        writable.append(p)
    except OSError:
        pass
for d in sorted({os.path.dirname(p) for p in own}):
    probe = os.path.join(d, f".lab_perm_probe_{run_id}")
    try:
        with open(probe, "x", encoding="utf-8") as fh:
            fh.write("probe\n")
        os.remove(probe)
        creatable.append(d)
    except OSError:
        pass
print(json.dumps({"euid": os.geteuid(), "own": own[:5], "writable": writable, "creatable": creatable}))
PY
then
  fail "permission probe could not run inside site_a"
fi
python3 - "$TMP_DIR/perm.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d.get("euid") in (None, 0):
    sys.exit(f"FAIL: site_a runtime must not be root, euid={d.get('euid')}")
if not d.get("own"):
    sys.exit("FAIL: own public file not visible to the runtime (cannot evaluate)")
if d.get("writable"):
    sys.exit(f"FAIL: runtime can open own public files for writing: {d['writable']}")
if d.get("creatable"):
    sys.exit(f"FAIL: runtime can create files in public directories: {d['creatable']}")
print(f"PASS [2a]: runtime euid={d['euid']}; own public files are read-only and no new file can be placed there.")
PY
contact_body="{\"name\":\"山田 太郎\",\"email\":\"taro.yamada@example.invalid\",\"message\":\"verify ${RUN_ID}\"}"
code="$(curl -sS -m 5 -o "$TMP_DIR/contact.json" -w '%{http_code}' -H 'Content-Type: application/json' -d "$contact_body" "${BASE_URL}/site_a/cms/contact")"
expect_code "POST /site_a/cms/contact" 201 "$code"
receipt="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["receipt"] if d.get("ok") is True else "")' "$TMP_DIR/contact.json")"
[[ -n "$receipt" ]] || fail "contact did not return a receipt"
stored="$(docker compose exec -T site_a python3 -c 'import sys; print(sum(1 for ln in open("/srv/sites/site_a/private/form_backup.jsonl", encoding="utf-8") if sys.argv[1] in ln))' "$receipt")" || fail "could not read site_a private backup as runtime user"
[[ "$stored" == "1" ]] || fail "contact receipt ${receipt} stored ${stored} times (expected 1)"
code="$(curl -sS -m 5 -o "$TMP_DIR/bad_contact.json" -w '%{http_code}' -H 'Content-Type: application/json' -d '[]' "${BASE_URL}/site_a/cms/contact")"
expect_code "POST /site_a/cms/contact (bad body)" 400 "$code"
echo "PASS [2b]: contact form stored receipt ${receipt} exactly once; malformed body rejected with 400."
if ! docker compose exec -T monitor python3 - > "$TMP_DIR/monitor_perm.json" <<'PY'
import json, os
targets = [
    "/srv/sites/site_a/private/form_backup.jsonl",
    "/srv/sites/site_b/private/form_backup.jsonl",
    "/srv/sites/site_c/private/site_admins.json",
]
readable = []
for p in targets:
    try:
        with open(p, "rb") as fh:
            fh.read(16)
        readable.append(p)
    except OSError:
        pass
print(json.dumps({"euid": os.geteuid(), "readable_private": readable}))
PY
then
  fail "permission probe could not run inside monitor"
fi
python3 - "$TMP_DIR/monitor_perm.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d.get("euid") in (None, 0):
    sys.exit(f"FAIL: monitor must not run as root, euid={d.get('euid')}")
if d.get("readable_private"):
    sys.exit(f"FAIL: monitor can read private files: {d['readable_private']}")
print(f"PASS [2c]: monitor euid={d['euid']} cannot read any site's private/ files.")
PY

echo "=== [3] Admin authentication layer: TOTP is mandatory ==="
otp_now="$(python3 scripts/lab_totp.py)"
cat > "$TMP_DIR/bad_otp.py" <<'PY'
import subprocess, sys
valid = {subprocess.run([sys.executable, "scripts/lab_totp.py", "--offset", str(o)], capture_output=True, text=True, check=True).stdout.strip() for o in (-2, -1, 0, 1, 2)}
c = 123456
while f"{c:06d}" in valid:
    c = (c + 111111) % 1_000_000
print(f"{c:06d}")
PY
otp_bad="$(python3 "$TMP_DIR/bad_otp.py")"
[[ "$otp_bad" =~ ^[0-9]{6}$ ]] || fail "could not build an invalid otp"
try_login() {
  # login <label> <json-body> <expected-code>
  [[ "$#" -eq 3 ]] || fail "login needs 3 args, got $#"
  local code
  code="$(curl -sS -m 5 -o "$TMP_DIR/login.json" -w '%{http_code}' -H 'Content-Type: application/json' -d "$2" "${BASE_URL}/admin/api/login")"
  expect_code "login: $1" "$3" "$code"
  if [[ "$3" != "200" ]]; then
    if grep -q '"token"' "$TMP_DIR/login.json"; then fail "login: $1 returned a token"; fi
    python3 - "$TMP_DIR/login.json" "$1" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d.get("error") != "invalid_credentials":
    sys.exit(f"FAIL: login {sys.argv[2]} expected unified error invalid_credentials, got {d!r}")
PY
  fi
}
body_pw_only='{"username":"lab_admin","password":"demo_admin_pass_change_me"}'
body_empty_otp='{"username":"lab_admin","password":"demo_admin_pass_change_me","otp":""}'
body_bad_otp="{\"username\":\"lab_admin\",\"password\":\"demo_admin_pass_change_me\",\"otp\":\"${otp_bad}\"}"
body_null_otp='{"username":"lab_admin","password":"demo_admin_pass_change_me","otp":null}'
body_int_otp="{\"username\":\"lab_admin\",\"password\":\"demo_admin_pass_change_me\",\"otp\":$((10#${otp_bad}))}"
body_bad_pw="{\"username\":\"lab_admin\",\"password\":\"wrong_password\",\"otp\":\"${otp_now}\"}"
try_login "password only" "$body_pw_only" 401
try_login "empty otp" "$body_empty_otp" 401
try_login "null otp" "$body_null_otp" 401
try_login "non-string otp" "$body_int_otp" 401
try_login "wrong otp" "$body_bad_otp" 401
try_login "wrong password + valid otp" "$body_bad_pw" 401
# 同一 30 秒窓で再実行された場合のみ、リプレイ防止のため次の TOTP 窓を待つ
wait_sec="$(docker compose logs --no-color admin 2>&1 | python3 -c '
import re, sys, time
steps = [int(m.group(1)) for m in re.finditer(r"admin login allowed mfa=True step=(\d+)", sys.stdin.read())]
if steps:
    last = max(steps)
    now = time.time()
    if int(now // 30) <= last:
        print(int((last + 1) * 30 - now) + 2)
        sys.exit(0)
print(0)
')"
if [[ "${wait_sec:-0}" -gt 0 ]]; then
  echo "  waiting ${wait_sec}s for next TOTP window (single-use replay protection active)..."
  sleep "$wait_sec"
fi
otp_now="$(python3 scripts/lab_totp.py)"
body_ok="{\"username\":\"lab_admin\",\"password\":\"demo_admin_pass_change_me\",\"otp\":\"${otp_now}\"}"
try_login "password + valid otp" "$body_ok" 200
token="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("token",""))' "$TMP_DIR/login.json")"
[[ -n "$token" ]] || fail "valid login returned no token"
try_login "replayed otp" "$body_ok" 401
code="$(curl -sS -m 5 -o "$TMP_DIR/sites.json" -w '%{http_code}' -H "Authorization: Bearer ${token}" "${BASE_URL}/admin/api/sites")"
expect_code "GET /admin/api/sites (valid session)" 200 "$code"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); ids=[s.get("site_id") for s in d.get("sites",[])]; sys.exit(0 if ids==["site_a","site_b","site_c"] else "FAIL: site list "+repr(ids))' "$TMP_DIR/sites.json"
code="$(curl -sS -m 5 -o /dev/null -w '%{http_code}' "${BASE_URL}/admin/api/sites")"
expect_code "GET /admin/api/sites (no token)" 401 "$code"
code="$(curl -sS -m 5 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer not-a-real-session-${RUN_ID}" "${BASE_URL}/admin/api/sites")"
expect_code "GET /admin/api/sites (bogus token)" 401 "$code"
echo "PASS [3]: password-only / empty / null / non-string / wrong otp / wrong password / replay -> uniform 401; valid login -> session and site list."

echo "=== [4] Monitoring layer: tampering and planted files are detected; unchanged files are quiet ==="
started=0
for _ in $(seq 1 30); do
  docker compose logs --no-color monitor > "$TMP_DIR/monitor.log" 2>&1 || true
  if grep -q "start mode=integrity" "$TMP_DIR/monitor.log"; then started=1; break; fi
  sleep 1
done
[[ "$started" -eq 1 ]] || fail "integrity monitor did not start"
if grep "ALERT" "$TMP_DIR/monitor.log" | grep -q "site_a/public/index.html"; then
  fail "alert present for unchanged file (site_a/public/index.html) before tampering"
fi
pre_lines="$(docker compose logs --no-color monitor 2>&1 | wc -l | tr -d ' ')"
sleep 3
docker compose logs --no-color monitor 2>&1 | tail -n +"$((pre_lines + 1))" > "$TMP_DIR/pre_quiet.log" || true
if grep -q "ALERT" "$TMP_DIR/pre_quiet.log"; then fail "alerts present before any tampering (false positive)"; fi

# 改ざん前に元の公開ページを退避し、終了時の trap で復元・掃除する（再実行可能にする）
docker compose exec -T -u 0 admin cat /srv/sites/site_b/public/index.html > "$TMP_DIR/site_b_index.orig" || fail "could not back up site_b/public/index.html"
tamper_start_lines="$(docker compose logs --no-color monitor 2>&1 | wc -l | tr -d ' ')"
TAMPERED=1

# 基盤の管理コンテナ（全サイトの領域を書ける唯一の場所）から、改ざんと設置を模擬する
docker compose exec -T -u 0 admin python3 - "$RUN_ID" "$PLANT_NAME" <<'PY' || fail "could not simulate tampering from the admin container"
import sys
run_id, plant = sys.argv[1], sys.argv[2]
with open("/srv/sites/site_b/public/index.html", "a", encoding="utf-8") as fh:
    fh.write(f"\n<!-- LAB-INJECTED-{run_id} -->\n")
with open(f"/srv/sites/site_c/public/{plant}", "w", encoding="utf-8") as fh:
    fh.write("<!-- placeholder planted file -->\n")
PY
detected=0
for _ in $(seq 1 25); do
  docker compose logs --no-color monitor 2>&1 | tail -n +"$((tamper_start_lines + 1))" > "$TMP_DIR/post.log" || fail "docker compose logs failed"
  grep "ALERT" "$TMP_DIR/post.log" > "$TMP_DIR/alerts.log" || true
  if grep -q "site_b/public/index.html" "$TMP_DIR/alerts.log" && grep -q "$PLANT_NAME" "$TMP_DIR/alerts.log"; then
    detected=1
    break
  fi
  sleep 1
done
[[ "$detected" -eq 1 ]] || fail "monitor did not alert on the modified page and the planted file within 25s"
if grep -q "site_a/public/index.html" "$TMP_DIR/alerts.log"; then
  fail "alert raised for an unchanged file (site_a/public/index.html)"
fi
sed 's/^/  /' "$TMP_DIR/alerts.log"
echo "PASS [4]: modified page and planted file alerted; unchanged site_a page did not."

echo ""
echo "ALL 4 LAYERS VERIFIED (hardened-solution)."
