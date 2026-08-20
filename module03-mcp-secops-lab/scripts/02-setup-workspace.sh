#!/usr/bin/env bash
# Module section 4: create the lab workspace and download the Sigma corpus.
#
# Each git flag is doing specific work, as set out in section 4.2:
#   --depth 1            latest history only, smaller download
#   --filter=blob:none   defer file content until needed
#   --sparse             allow selecting directories
#   sparse-checkout set  select only the rule directories the server indexes
#
# The script is safe to re-run. An existing clone is updated rather than
# removed, so a corpus that has already been reviewed is not silently replaced.

set -euo pipefail

LAB_ROOT="${MCP_SECURITY_LAB:-$HOME/mcp-security-lab}"
DETECTIONS="$LAB_ROOT/detections"

printf 'Lab root: %s\n\n' "$LAB_ROOT"
mkdir -p "$DETECTIONS"
cd "$DETECTIONS"

if [ -d sigma/.git ]; then
  echo "Sigma clone already present, refreshing sparse checkout."
  cd sigma
  git sparse-checkout set rules rules-threat-hunting
  cd ..
else
  git clone --depth 1 --filter=blob:none --sparse https://github.com/SigmaHQ/sigma.git
  cd sigma
  git sparse-checkout set rules rules-threat-hunting
  cd ..
fi

RULES_PATH="$DETECTIONS/sigma/rules"
HUNTING_PATH="$DETECTIONS/sigma/rules-threat-hunting"
RULE_COUNT="$(find "$RULES_PATH" -name '*.yml' 2>/dev/null | wc -l | tr -d ' ')"

printf '\nPASS: %s YAML rules under the Sigma rules directory\n' "$RULE_COUNT"
cat <<PATHS

=== Absolute paths for SIGMA_PATHS, module section 4.3 ===
$RULES_PATH
$HUNTING_PATH

Comma separated, for the SIGMA_PATHS environment variable:
$RULES_PATH,$HUNTING_PATH

Use these exact absolute paths. Relative paths often produce an empty index.
PATHS
