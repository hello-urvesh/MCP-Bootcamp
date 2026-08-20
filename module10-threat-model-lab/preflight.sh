#!/usr/bin/env bash
set -u

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$project_dir" || exit 1
failures=0

pass() { printf 'PASS: %s\n' "$1"; }
fail() { printf 'FAIL: %s\n' "$1"; failures=$((failures + 1)); }
info() { printf 'INFO: %s\n' "$1"; }

version_at_least() {
  local actual="$1" required="$2"
  [ "$(printf '%s\n%s\n' "$required" "$actual" | sort -V | head -n 1)" = "$required" ]
}

if command -v python3 >/dev/null 2>&1; then
  python_version="$(python3 -c 'import platform; print(platform.python_version())')"
  if python3 -c 'import sys; raise SystemExit(0 if (3, 11) <= sys.version_info < (4, 0) else 1)'; then
    pass "Python $python_version is compatible"
  else
    fail "Python 3.11 or newer and lower than 4.0 is required, found $python_version"
  fi
else
  fail "python3 is not available"
fi

if command -v uv >/dev/null 2>&1; then
  uv_version="$(uv --version | awk '{print $2}')"
  if version_at_least "$uv_version" "0.6.0"; then
    pass "uv $uv_version is compatible"
  else
    fail "uv 0.6.0 or newer is required, found $uv_version"
  fi
else
  fail "uv is not available"
fi

if command -v node >/dev/null 2>&1; then
  node_version="$(node --version | sed 's/^v//')"
  if version_at_least "$node_version" "22.19.0"; then
    pass "Node.js $node_version is compatible with Inspector 2.2.0"
  else
    fail "Node.js 22.19.0 or newer is required, found $node_version"
  fi
else
  fail "node is not available"
fi

if command -v npm >/dev/null 2>&1 && command -v npx >/dev/null 2>&1; then
  pass "npm and npx are available"
else
  fail "npm and npx are required for MCP Inspector"
fi

required_files=(
  pyproject.toml uv.lock target_server.py fixture_api.py README.md SCENARIO.md
  workbook/01-surface-inventory.csv workbook/02-tool-review.md
  workbook/03-data-flow.mmd workbook/04-threat-register.csv
  workbook/05-final-threat-model.md
  answer-key/01-surface-inventory.csv answer-key/02-tool-review.md
  answer-key/03-data-flow.mmd answer-key/04-threat-register.csv
  answer-key/05-final-threat-model.md answer-key/06-validation-and-drift.md
)
for file in "${required_files[@]}"; do
  if [ -f "$file" ]; then
    pass "found $file"
  else
    fail "missing $file"
  fi
done

venv_python=".venv/bin/python"
if [ -x "$venv_python" ]; then
  if "$venv_python" -c 'import importlib.metadata as m; raise SystemExit(0 if m.version("fastmcp") == "3.4.7" and m.version("mcp") == "1.29.0" else 1)'; then
    pass "FastMCP 3.4.7 and MCP SDK 1.29.0 are installed"
  else
    fail "virtual environment package versions do not match the lock"
  fi
else
  info "virtual environment is not present yet; run uv sync --frozen after preflight passes"
fi

if [ "$failures" -ne 0 ]; then
  printf 'STOP: preflight found %s failure(s)\n' "$failures"
  exit 1
fi
printf 'PASS: preflight completed\n'
