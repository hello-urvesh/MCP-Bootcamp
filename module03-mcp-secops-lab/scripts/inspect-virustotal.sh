#!/usr/bin/env bash
# Module section 6.4: start VirusTotal MCP under Inspector.
#
# The -- separator ends Inspector's own options. Everything after it is the MCP
# server launch command.
#
# The key is read from the environment and is never written into this file. Do
# not paste a real API key into a screenshot or a shared transcript.

set -euo pipefail

if [ -z "${VIRUSTOTAL_API_KEY:-}" ]; then
  echo "FAIL: VIRUSTOTAL_API_KEY is not set in this shell."
  echo 'Set it first:  export VIRUSTOTAL_API_KEY="REPLACE_LOCALLY"'
  exit 1
fi

echo "Starting Inspector with VirusTotal MCP 1.0.25."
echo "Reminder: the lab does not call get_url_report, because the project"
echo "documents that a cache miss can submit the URL for scanning."
echo

npx -y @modelcontextprotocol/inspector@1.0.0 \
  -e VIRUSTOTAL_API_KEY="$VIRUSTOTAL_API_KEY" \
  -- npx -y @burtthecoder/mcp-virustotal@1.0.25
