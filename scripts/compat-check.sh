#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${1:-${BASE_URL:-http://127.0.0.1:3000/api/v1/wol}}"
BASE_URL="${BASE_URL%/}"

for cmd in curl jq; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "missing required tool: $cmd" >&2
    exit 2
  fi
done

ORIGIN="$(printf '%s' "$BASE_URL" | sed -E 's#^(https?://[^/]+).*#\1#')"

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

req_idx=0
do_req() {
  local method="$1"
  local url="$2"
  local ct="${3:-}"
  local body="${4:-}"
  req_idx=$((req_idx + 1))
  local hdr_file="$tmp_dir/hdr_${req_idx}"
  local body_file="$tmp_dir/body_${req_idx}"

  local -a args=(-sS -X "$method" -D "$hdr_file" -o "$body_file" -w "%{http_code}")
  if [ -n "$ct" ]; then
    args+=(-H "Content-Type: $ct")
  fi
  if [ -n "$body" ]; then
    args+=(--data-raw "$body")
  fi

  local status
  status="$(curl "${args[@]}" "$url")"
  printf '%s|%s|%s\n' "$status" "$hdr_file" "$body_file"
}

assert_json() {
  local label="$1"
  local got_status="$2"
  local want_status="$3"
  local body_file="$4"
  local want_success="$5"
  local want_msg="$6"

  if [ "$got_status" != "$want_status" ]; then
    echo "[FAIL] $label: HTTP $got_status != $want_status (body: $(cat "$body_file"))" >&2
    exit 1
  fi
  local got_success got_msg
  got_success="$(jq -r '.success' "$body_file")"
  got_msg="$(jq -r '.message' "$body_file")"
  if [ "$got_success" != "$want_success" ] || [ "$got_msg" != "$want_msg" ]; then
    echo "[FAIL] $label: JSON mismatch got=(success=$got_success, message=$got_msg) want=($want_success, $want_msg)" >&2
    exit 1
  fi
  echo "[PASS] $label (HTTP $got_status)"
}

echo "Running WOL compatibility checks against: $BASE_URL"

# 1. Static asset exemption (404, should NOT consume rate limit)
IFS='|' read -r st hdr body <<<"$(do_req GET "${ORIGIN}/favicon.ico")"
if [ "$st" != "404" ]; then
  echo "[FAIL] favicon.ico: HTTP $st != 404" >&2
  exit 1
fi
echo "[PASS] /favicon.ico exempt (HTTP 404)"

# 2. Method checks (OPTIONS 204, HEAD 405, PUT 405)
IFS='|' read -r st hdr body <<<"$(do_req OPTIONS "$BASE_URL")"
if [ "$st" != "204" ] && [ "$st" != "200" ]; then
  echo "[FAIL] OPTIONS: HTTP $st" >&2
  exit 1
fi
echo "[PASS] OPTIONS (HTTP $st)"

IFS='|' read -r st hdr body <<<"$(do_req HEAD "$BASE_URL")"
if [ "$st" != "405" ]; then
  echo "[FAIL] HEAD: HTTP $st != 405" >&2
  exit 1
fi
echo "[PASS] HEAD rejected (HTTP 405)"

IFS='|' read -r st hdr body <<<"$(do_req PUT "$BASE_URL")"
assert_json "PUT rejected" "$st" "405" "$body" "false" "허용되지 않은 메서드입니다."

# 3. C-05: Missing fields
IFS='|' read -r st hdr body <<<"$(do_req POST "$BASE_URL" "application/json" "{}")"
assert_json "C-05 missing fields" "$st" "400" "$body" "false" "IP 또는 MAC 주소가 누락되었습니다."

# 4. C-07: Short rate limit (immediate 2nd request -> 429 + RateLimit headers)
IFS='|' read -r st hdr body <<<"$(do_req POST "$BASE_URL" "application/json" "{}")"
assert_json "C-07 short 429" "$st" "429" "$body" "false" "잠시 후 다시 시도해주세요."
for h in "ratelimit-policy:" "ratelimit-limit:" "ratelimit-remaining:" "ratelimit-reset:" "retry-after:"; do
  if ! grep -qi "^$h" "$hdr"; then
    echo "[FAIL] C-07 missing header $h in $(cat "$hdr")" >&2
    exit 1
  fi
done
echo "[PASS] C-07 RateLimit & Retry-After headers present"

sleep 1.1

# 5. C-06: Invalid MAC
IFS='|' read -r st hdr body <<<"$(do_req POST "$BASE_URL" "application/json" '{"targetIp":"203.0.113.10","macAddress":"zz"}')"
assert_json "C-06 invalid MAC" "$st" "400" "$body" "false" "유효하지 않은 MAC 주소 형식입니다."

sleep 1.1

# 6. C-11: text/plain treated as missing
IFS='|' read -r st hdr body <<<"$(do_req POST "$BASE_URL" "text/plain" "not json")"
assert_json "C-11 text/plain" "$st" "400" "$body" "false" "IP 또는 MAC 주소가 누락되었습니다."

sleep 1.1

# 7. C-13: Malformed JSON -> clean JSON 400 (no HTML stack trace)
IFS='|' read -r st hdr body <<<"$(do_req POST "$BASE_URL" "application/json" "{bad")"
assert_json "C-13 malformed JSON" "$st" "400" "$body" "false" "잘못된 JSON 형식입니다."

sleep 1.1

# 8. C-14: Forbidden private IP -> 403
IFS='|' read -r st hdr body <<<"$(do_req POST "$BASE_URL" "application/json" '{"targetIp":"192.168.0.1","macAddress":"AA:BB:CC:DD:EE:FF"}')"
assert_json "C-14 private IP 403" "$st" "403" "$body" "false" "허용되지 않은 대상 주소입니다."

# 9. Optional allowed target test (e.g. test server with ALLOWED_TARGETS=203.0.113.0/24)
if [ -n "${COMPAT_ALLOWED_TARGET:-}" ]; then
  sleep 1.1
  payload_str="$(jq -nc --arg ip "$COMPAT_ALLOWED_TARGET" '{targetIp:$ip,macAddress:"AA-BB-CC-DD-EE-FF",port:"9"}')"
  IFS='|' read -r st hdr body <<<"$(do_req POST "$BASE_URL" "application/json" "$payload_str")"
  assert_json "C-01 string port" "$st" "200" "$body" "true" "PC에 신호를 보냈습니다."

  sleep 1.1
  payload_num="$(jq -nc --arg ip "$COMPAT_ALLOWED_TARGET" '{targetIp:$ip,macAddress:"aabbccddeeff",port:9}')"
  IFS='|' read -r st hdr body <<<"$(do_req POST "$BASE_URL" "application/json" "$payload_num")"
  assert_json "C-02 numeric port" "$st" "200" "$body" "true" "PC에 신호를 보냈습니다."

  sleep 1.1
  IFS='|' read -r st hdr body <<<"$(do_req GET "${BASE_URL}?ip=${COMPAT_ALLOWED_TARGET}&mac=AA:BB:CC:DD:EE:FF")"
  if [ "$st" != "200" ] || ! grep -q "window.close();" "$body"; then
    echo "[FAIL] C-09 GET success: HTTP $st (body: $(cat "$body"))" >&2
    exit 1
  fi
  echo "[PASS] C-09 GET HTML success (HTTP 200)"
fi

echo "All compatibility checks passed."
