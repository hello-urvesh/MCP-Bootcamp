#!/usr/bin/env bash
# preflight.sh - validate the host before building the Nightjar range.
set -euo pipefail

# 1. Docker Engine must be installed and its daemon reachable.
command -v docker >/dev/null 2>&1 || { echo "MISSING: docker"; exit 1; }
docker info >/dev/null 2>&1 || { echo "Docker daemon not reachable"; exit 1; }
echo "[ok] docker: $(docker --version)"

# 2. Compose v2 (the 'docker compose' subcommand, not the legacy docker-compose binary).
docker compose version >/dev/null 2>&1 || { echo "docker compose v2 not found"; exit 1; }
echo "[ok] compose: $(docker compose version --short)"

# 3. Linux only: Elasticsearch needs vm.max_map_count at least 262144.
if [ "$(uname -s)" = "Linux" ]; then
  cur=$(cat /proc/sys/vm/max_map_count 2>/dev/null || echo 0)
  if [ "$cur" -lt 262144 ]; then
    echo "WARN vm.max_map_count is $cur; run: sudo sysctl -w vm.max_map_count=262144"
  else
    echo "[ok] vm.max_map_count=$cur"
  fi
fi

# 4. Warn when less than 8 GB RAM is visible; Elasticsearch, Kibana, and a 7B model are heavy.
if command -v free >/dev/null 2>&1; then
  gb=$(free -g | awk '/^Mem:/{print $2}')
  [ "${gb:-0}" -lt 8 ] && echo "WARN only ${gb} GB RAM visible; use OLLAMA_MODEL=llama3.2:3b and 'docker compose stop kibana'"
fi
echo "Preflight complete."
