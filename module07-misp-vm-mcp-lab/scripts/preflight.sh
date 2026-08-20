#!/usr/bin/env bash
set -euo pipefail

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  exit 1
}

pass() {
  printf 'PASS: %s\n' "$1"
}

project_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
env_file="$project_root/.env"
[[ -f "$env_file" ]] || fail "Missing .env. Copy .env.example to .env and enter the MISP values first"

while IFS='=' read -r raw_name raw_value; do
  name="$(printf '%s' "$raw_name" | xargs)"
  [[ -z "$name" || "$name" == \#* ]] && continue
  [[ "$name" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || fail "Invalid environment variable name in .env: $name"
  value="$(printf '%s' "$raw_value" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//")"
  export "$name=$value"
done < "$env_file"
pass "loaded configuration from .env"

python_command=""
for candidate in python3.14 python3 python; do
  if command -v "$candidate" >/dev/null 2>&1 \
    && "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info[:2] == (3, 14) else 1)' 2>/dev/null; then
    python_command="$candidate"
    break
  fi
done
[[ -n "$python_command" ]] || fail "Python 3.14 was not found"
pass "compatible Python $($python_command -c 'import platform; print(platform.python_version())')"

"$python_command" -m uv --version >/dev/null 2>&1 \
  || fail "uv is not installed for Python 3.14. Run: python3.14 -m pip install --upgrade uv"
uv_version="$($python_command -m uv --version | awk '{print $2}')"
"$python_command" - "$uv_version" <<'PY' \
  || fail "uv 0.12.0 or newer is required"
import re
import sys

match = re.match(r"^(\d+)\.(\d+)\.(\d+)", sys.argv[1])
raise SystemExit(0 if match and tuple(map(int, match.groups())) >= (0, 12, 0) else 1)
PY
pass "compatible uv $uv_version through Python 3.14"

command -v node >/dev/null 2>&1 || fail "Node.js was not found"
node_version="$(node -p 'process.versions.node')"
"$python_command" - "$node_version" <<'PY' \
  || fail "Node.js 22.19.0 or newer is required"
import sys

parts = tuple(int(part) for part in sys.argv[1].split('.')[:3])
raise SystemExit(0 if parts >= (22, 19, 0) else 1)
PY
command -v npx >/dev/null 2>&1 || fail "npx was not found"
pass "compatible Node.js v$node_version and npx"

command -v curl >/dev/null 2>&1 || fail "curl was not found"
[[ -n "${MISP_URL:-}" ]] || fail "MISP_URL is empty in .env"
api_key="${MISP_API_KEY:-}"
[[ -n "$api_key" ]] || api_key="${MISP_SETUP_API_KEY:-}"
[[ -n "$api_key" ]] || fail "Set MISP_SETUP_API_KEY or MISP_API_KEY in .env"

response_file="$(mktemp)"
trap 'rm -f "$response_file"' EXIT
curl_args=(
  --silent
  --show-error
  --output "$response_file"
  --write-out '%{http_code}'
  --header "Authorization: $api_key"
  --header 'Accept: application/json'
  --header 'Content-Type: application/json'
)
if [[ "${MISP_VERIFY_TLS:-true}" =~ ^(false|0|no)$ ]]; then
  curl_args+=(--insecure)
  printf 'INFO: TLS certificate verification is disabled for the isolated self-signed VM\n'
fi
status="$(curl "${curl_args[@]}" "${MISP_URL%/}/servers/getVersion.json")" \
  || fail "could not reach the MISP version endpoint"
[[ "$status" == "200" ]] || fail "MISP returned HTTP $status from the version endpoint"

misp_version="$($python_command - "$response_file" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    payload = json.load(handle)
version = payload.get("version") if isinstance(payload, dict) else None
if not isinstance(version, str) or not version:
    raise SystemExit(1)
print(version)
PY
)" || fail "MISP returned JSON without a version field"
pass "authenticated MISP API response, version $misp_version"

printf 'Preflight complete.\n'
