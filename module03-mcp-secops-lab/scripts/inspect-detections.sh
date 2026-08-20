#!/usr/bin/env bash
# Module section 7.3: start Security Detections MCP under Inspector, local mode.
#
# SIGMA_PATHS must contain absolute directory paths, comma separated. Relative
# paths are the most common cause of an index containing zero rules.
#
# The first startup takes longer because the package is resolved and the
# detection index is built into ~/.cache/security-detections-mcp/detections.sqlite

set -euo pipefail

LAB_ROOT="${MCP_SECURITY_LAB:-$HOME/mcp-security-lab}"
DEFAULT_PATHS="$LAB_ROOT/detections/sigma/rules,$LAB_ROOT/detections/sigma/rules-threat-hunting"
SIGMA_PATHS="${SIGMA_PATHS:-$DEFAULT_PATHS}"

# Verify each path exists before launching, so a misconfiguration is reported
# here rather than appearing later as an empty index with no explanation.
IFS=',' read -ra PATH_LIST <<< "$SIGMA_PATHS"
for P in "${PATH_LIST[@]}"; do
  if [ ! -d "$P" ]; then
    echo "FAIL: not a directory: $P"
    echo "Run scripts/02-setup-workspace.sh first, or set SIGMA_PATHS explicitly."
    exit 1
  fi
done

echo "SIGMA_PATHS=$SIGMA_PATHS"
echo "After connecting, call get_stats with {} and confirm the count is above zero."
echo

npx -y @modelcontextprotocol/inspector@1.0.0 \
  -e SIGMA_PATHS="$SIGMA_PATHS" \
  -- npx -y security-detections-mcp@3.3.0
