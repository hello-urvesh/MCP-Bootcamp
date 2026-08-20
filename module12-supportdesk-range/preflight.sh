#!/usr/bin/env bash
# preflight.sh - validate the host before building the SupportDesk range.
set -euo pipefail

# 1. Docker Engine must be installed and its daemon reachable.
command -v docker >/dev/null 2>&1 || { echo "MISSING: docker"; exit 1; }
docker info >/dev/null 2>&1 || { echo "Docker daemon not reachable"; exit 1; }
echo "[ok] docker: $(docker --version)"

# 2. Compose v2 (the 'docker compose' subcommand, not the legacy docker-compose binary).
docker compose version >/dev/null 2>&1 || { echo "docker compose v2 not found"; exit 1; }
echo "[ok] compose: $(docker compose version --short)"

# 3. Warn when less than 8 GB RAM is visible; a 7B model is heavy.
if command -v free >/dev/null 2>&1; then
  gb=$(free -g | awk '/^Mem:/{print $2}')
  [ "${gb:-0}" -lt 8 ] && echo "WARN only ${gb} GB RAM visible; use OLLAMA_MODEL=llama3.2:3b"
fi
echo "Preflight complete."
