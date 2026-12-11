#!/usr/bin/env bash
# main（脆弱性）の構成で、4つの層の穴がすべて開いていることを確かめる。
# 1件でも想定と違えば終了コード 1 で止まる。ローカル（127.0.0.1）の自分のラボにだけ実行すること。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-21540}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-site-platform-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# 毎回変える目印（前回の実行の残りを成功と数えないため）
RUN_ID="$(date +%s)-${RANDOM}${RANDOM}"
INJECT_MARK="LAB-INJECTED-${RUN_ID}"
PLANT_NAME="lab_planted_${RUN_ID}.html"

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")==sys.argv[1] and d.get("sites_seeded")==3 else 1)' "$SERVICE_ID" 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "${SERVICE_ID} did not become ready on ${BASE_URL} (another service on this port?)"
echo "ready: ${resp}"

# 正の対照：3つのサイトが配信されている
for pair in a:A b:B c:C; do
  lower="${pair%%:*}"
  upper="${pair#*:}"
  code="$(curl -sS -m 5 -o "$TMP_DIR/site_${lower}.html" -w '%{http_code}' "${BASE_URL}/site_${lower}/")"
  [[ "$code" == "200" ]] || fail "site_${lower} expected 200, got ${code}"
  grep -q "LAB-SITE-${upper}-PUBLIC" "$TMP_DIR/site_${lower}.html" || fail "site_${lower} public marker missing"
done

echo "=== [1] Structure layer: site_a's program reaches other sites on the shared file storage ==="
# 入口の手口は公表されていないため再現しない。サイトAのプログラムが乗っ取られた後を docker compose exec で模擬する。
if ! docker compose exec -T site_a python3 - "$INJECT_MARK" "$PLANT_NAME" > "$TMP_DIR/cross.json" <<'PY'
import json, os, sys
mark, plant = sys.argv[1], sys.argv[2]
out = {}
with open("/srv/sites/site_b/private/form_backup.jsonl", encoding="utf-8") as fh:
    out["site_b_private"] = fh.read()
with open("/srv/sites/site_c/private/site_admins.json", encoding="utf-8") as fh:
    out["site_c_admins"] = fh.read()
with open("/srv/sites/site_b/public/index.html", "a", encoding="utf-8") as fh:
    fh.write(f"\n<!-- {mark} -->\n")
with open(f"/srv/sites/site_c/public/{plant}", "w", encoding="utf-8") as fh:
    fh.write(f"<!-- placeholder planted file {mark} -->\n")
print(json.dumps(out, ensure_ascii=False))
PY
then
  fail "site_a could not read/write other sites on the shared storage"
fi
python3 - "$TMP_DIR/cross.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if "LAB-SITE-B-PRIVATE" not in d.get("site_b_private", "") or "佐藤 花子" not in d.get("site_b_private", ""):
    sys.exit("FAIL: site_b private backup was not readable from site_a")
if "LAB-SITE-C-ADMINS" not in d.get("site_c_admins", ""):
    sys.exit("FAIL: site_c admin account list was not readable from site_a")
print("REPRODUCED [1a]: site_a read site_b's private form backup and site_c's admin account list (fictional data).")
PY
curl -fsS -m 5 "${BASE_URL}/site_b/" > "$TMP_DIR/site_b_after.html" || fail "site_b fetch failed"
grep -q "$INJECT_MARK" "$TMP_DIR/site_b_after.html" || fail "injected marker not served on site_b"
code="$(curl -sS -m 5 -o "$TMP_DIR/planted.html" -w '%{http_code}' "${BASE_URL}/site_c/${PLANT_NAME}")"
[[ "$code" == "200" ]] || fail "planted file on site_c expected 200, got ${code}"
grep -q "$INJECT_MARK" "$TMP_DIR/planted.html" || fail "planted file content mismatch"
echo "REPRODUCED [1b]: site_a modified site_b's public page and planted a file on site_c (served via the gateway)."

echo "=== [2] Permission layer: the site program runs as root and can rewrite its own public files ==="
if ! docker compose exec -T site_a python3 - "$INJECT_MARK" > "$TMP_DIR/perm.json" <<'PY'
import json, os, sys
mark = sys.argv[1]
with open("/srv/sites/site_a/public/index.html", "a", encoding="utf-8") as fh:
    fh.write(f"\n<!-- self-{mark} -->\n")
print(json.dumps({"euid": os.geteuid()}))
PY
then
  fail "site_a could not rewrite its own public page"
fi
euid="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["euid"])' "$TMP_DIR/perm.json")"
[[ "$euid" == "0" ]] || fail "site_a runtime euid expected 0, got ${euid}"
curl -fsS -m 5 "${BASE_URL}/site_a/" > "$TMP_DIR/site_a_after.html" || fail "site_a fetch failed"
grep -q "self-${INJECT_MARK}" "$TMP_DIR/site_a_after.html" || fail "self-injected marker not served on site_a"
echo "REPRODUCED [2]: site_a runtime is euid=0 and rewrote its own published page."

echo "=== [3] Admin authentication layer: password alone opens the admin API (MFA not enforced) ==="
login_body='{"username":"lab_admin","password":"demo_admin_pass_change_me"}'
code="$(curl -sS -m 5 -o "$TMP_DIR/login.json" -w '%{http_code}' -H 'Content-Type: application/json' -d "$login_body" "${BASE_URL}/admin/api/login")"
[[ "$code" == "200" ]] || fail "password-only login expected 200, got ${code}"
token="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("token",""))' "$TMP_DIR/login.json")"
[[ -n "$token" ]] || fail "no session token returned"
code="$(curl -sS -m 5 -o "$TMP_DIR/sites.json" -w '%{http_code}' -H "Authorization: Bearer ${token}" "${BASE_URL}/admin/api/sites")"
[[ "$code" == "200" ]] || fail "admin sites expected 200, got ${code}"
grep -q '"site_b"' "$TMP_DIR/sites.json" || fail "admin site list missing site_b"
echo "REPRODUCED [3]: password-only login returned an admin session and the site list."

echo "=== [4] Monitoring layer: the tampering is not detected (liveness-only monitor) ==="
sleep 12
docker compose logs --no-color > "$TMP_DIR/all.log" 2>&1 || fail "docker compose logs failed"
grep -q "liveness site=site_b status=200" "$TMP_DIR/all.log" || fail "monitor is not running (no liveness lines)"
grep -E "site_b/public/index.html|${PLANT_NAME}" "$TMP_DIR/all.log" > "$TMP_DIR/mentions.log" || true
if grep -Eiq "alert|tamper|integrity|modified|added|changed|改ざん|検知" "$TMP_DIR/mentions.log"; then
  fail "an integrity alert was found (this is not the vulnerable main configuration)"
fi
echo "REPRODUCED [4]: liveness checks stayed 200 and no alert mentioned the modified page or the planted file."

echo ""
echo "ALL 4 VULNERABILITY LAYERS REPRODUCED (vulnerable-main)."
