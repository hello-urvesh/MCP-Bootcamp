#!/usr/bin/env bash
# Module section 4.4: optional platform specific detection content.
#
# Add only the source relevant to the target environment. The module is explicit
# that a smaller relevant corpus produces clearer search results and a more
# meaningful access review than adding every repository to inflate rule counts.
#
# Usage:
#   bash scripts/03-optional-content.sh splunk
#   bash scripts/03-optional-content.sh elastic

set -euo pipefail

SOURCE="${1:-}"
LAB_ROOT="${MCP_SECURITY_LAB:-$HOME/mcp-security-lab}"
DETECTIONS="$LAB_ROOT/detections"
mkdir -p "$DETECTIONS"
cd "$DETECTIONS"

case "$SOURCE" in
  splunk)
    if [ ! -d security_content/.git ]; then
      git clone --depth 1 --filter=blob:none --sparse https://github.com/splunk/security_content.git
    fi
    cd security_content
    git sparse-checkout set detections stories
    cd ..
    printf '\nPASS: Splunk ESCU content at %s/security_content\n' "$DETECTIONS"
    printf 'Environment variable: ESCU_PATHS=%s/security_content/detections\n' "$DETECTIONS"
    ;;
  elastic)
    if [ ! -d detection-rules/.git ]; then
      git clone --depth 1 --filter=blob:none --sparse https://github.com/elastic/detection-rules.git
    fi
    cd detection-rules
    git sparse-checkout set rules
    cd ..
    printf '\nPASS: Elastic rules at %s/detection-rules\n' "$DETECTIONS"
    printf 'Environment variable: ELASTIC_PATHS=%s/detection-rules/rules\n' "$DETECTIONS"
    ;;
  *)
    echo "Usage: bash scripts/03-optional-content.sh [splunk|elastic]"
    echo
    echo "Confirm the exact environment variable name against the Security"
    echo "Detections MCP setup guide before relying on it. The module pins"
    echo "SIGMA_PATHS by name; other source variables should be read from the"
    echo "project SETUP.md linked in the module reference list."
    exit 1
    ;;
esac
