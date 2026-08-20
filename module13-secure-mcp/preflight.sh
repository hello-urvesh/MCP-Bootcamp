#!/usr/bin/env bash
set -u

failures=0

check_command() {
  local name="$1"
  if command -v "$name" >/dev/null 2>&1; then
    printf '[OK] %s: %s\n' "$name" "$(command -v "$name")"
  else
    printf '[FAIL] %s is not installed or not on PATH\n' "$name"
    failures=$((failures + 1))
  fi
}

version_at_least() {
  local current="$1"
  local minimum="$2"
  "$3" - "$current" "$minimum" <<'PY'
import sys

def parse(value: str) -> tuple[int, ...]:
    parts = []
    for item in value.split('.'):
        digits = ''.join(ch for ch in item if ch.isdigit())
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)

raise SystemExit(0 if parse(sys.argv[1]) >= parse(sys.argv[2]) else 1)
PY
}

check_command python3
check_command uv
check_command node
check_command npm
check_command npx

if command -v python3 >/dev/null 2>&1; then
  python_version="$(python3 -c 'import platform; print(platform.python_version())')"
  if version_at_least "$python_version" "3.11.0" python3; then
    printf '[OK] Python %s satisfies Python 3.11+\n' "$python_version"
  else
    printf '[FAIL] Python %s is below 3.11\n' "$python_version"
    failures=$((failures + 1))
  fi
fi

if command -v node >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
  node_version="$(node --version | sed 's/^v//')"
  if version_at_least "$node_version" "22.19.0" python3; then
    printf '[OK] Node.js %s satisfies MCP Inspector 2.2.0\n' "$node_version"
  else
    printf '[FAIL] Node.js %s is below 22.19.0\n' "$node_version"
    failures=$((failures + 1))
  fi
fi

if [ "$failures" -ne 0 ]; then
  printf 'Preflight failed with %s problem(s). Stop here and fix them.\n' "$failures"
  exit 1
fi

printf 'Preflight passed.\n'
