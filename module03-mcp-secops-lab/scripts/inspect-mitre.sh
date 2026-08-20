#!/usr/bin/env bash
# Module section 8.3: start MITRE ATT&CK MCP under Inspector.
#
# The first run downloads and indexes ATT&CK data, so allow it to finish before
# opening the Tools tab. Observe the first-run network connections and local
# writes rather than assuming later queries are local.

set -euo pipefail

echo "Starting Inspector with MITRE ATT&CK MCP 1.0.1."
echo "Allow the initial index to complete before opening the Tools tab."
echo

npx -y @modelcontextprotocol/inspector@1.0.0 \
  -- npx -y mitre-attack-mcp@1.0.1 --transport stdio
