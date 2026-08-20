#!/usr/bin/env bash
set -euo pipefail

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
cd "$script_dir"
export UV_CACHE_DIR="$script_dir/.uv-cache"

if [ ! -x .venv/bin/python ]; then
  uv venv .venv
fi
uv pip install --python .venv/bin/python --require-hashes --requirement requirements.lock
.venv/bin/python scripts/bootstrap_range.py

printf 'Bootstrap passed. The range and Python environment are ready.\n'
