#!/usr/bin/env bash
# Module 03 preflight for macOS, Linux, and WSL.
#
# Implements the checks in module section 2 and confirms the Node.js floor that
# each pinned package declares. Versions are compared numerically rather than as
# text, because "22.9.0" sorts before "22.10.0" as a string and would pass a
# naive comparison it should fail.
#
# Usage:  bash preflight/preflight.sh

set -uo pipefail

FAILURES=0
pass() { printf 'PASS: %s\n' "$1"; }
fail() { printf 'FAIL: %s\n' "$1"; FAILURES=$((FAILURES + 1)); }
warn() { printf 'WARN: %s\n' "$1"; }

version_at_least() {
  [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]
}

printf '=== Module 03 preflight ===\n\n'

# Node.js. MCP Inspector 1.0.0 declares node >=22.7.5, which is the highest
# floor of the four pinned packages, so it sets the requirement for the lab.
if command -v node >/dev/null 2>&1; then
  NODE_VERSION="$(node --version | tr -d 'v')"
  if version_at_least "$NODE_VERSION" "22.7.5"; then
    pass "Node.js $NODE_VERSION meets the Inspector floor of 22.7.5"
  elif version_at_least "$NODE_VERSION" "18.0.0"; then
    fail "Node.js $NODE_VERSION runs the three MCP servers but not Inspector 1.0.0, which needs 22.7.5 or newer. Node.js 22 LTS satisfies everything."
  else
    fail "Node.js $NODE_VERSION is below the 18.0.0 floor declared by the MCP servers."
  fi
else
  fail "node was not found on PATH."
fi

for TOOL in npm npx git; do
  if command -v "$TOOL" >/dev/null 2>&1; then
    # Only a leading v is stripped. Deleting every v would turn git's
    # "git version 2.43.0" into "git ersion 2.43.0".
    RAW="$("$TOOL" --version 2>/dev/null | head -n1)"
    CLEAN="$(printf '%s' "$RAW" | sed 's/^git version //; s/^v//')"
    pass "$TOOL $CLEAN"
  else
    fail "$TOOL was not found on PATH."
  fi
done

# Registry reachability. Package validation and every npx launch depend on it.
if command -v npm >/dev/null 2>&1; then
  if npm ping >/dev/null 2>&1; then
    pass "npm registry is reachable"
  else
    warn "npm registry did not respond to a ping. Package resolution may fail."
  fi
fi

# Detection corpus. The Security Detections server indexes these directories,
# and an empty index is the most common failure in this module.
LAB_ROOT="${MCP_SECURITY_LAB:-$HOME/mcp-security-lab}"
SIGMA_RULES="$LAB_ROOT/detections/sigma/rules"
SIGMA_HUNTING="$LAB_ROOT/detections/sigma/rules-threat-hunting"

if [ -d "$SIGMA_RULES" ]; then
  RULE_COUNT="$(find "$SIGMA_RULES" -name '*.yml' 2>/dev/null | wc -l | tr -d ' ')"
  if [ "$RULE_COUNT" -gt 0 ]; then
    pass "Sigma rules directory contains $RULE_COUNT YAML files"
  else
    fail "Sigma rules directory exists but contains no YAML files. Re-run the sparse checkout."
  fi
else
  warn "Sigma rules not found at $SIGMA_RULES. Run scripts/02-setup-workspace.sh first."
fi

[ -d "$SIGMA_HUNTING" ] && pass "Sigma threat hunting directory present" \
  || warn "Sigma threat hunting directory not found at $SIGMA_HUNTING"

# Credential presence only. The value is never printed.
if [ -n "${VIRUSTOTAL_API_KEY:-}" ]; then
  pass "VIRUSTOTAL_API_KEY is set in this shell. Its value was not displayed."
else
  warn "VIRUSTOTAL_API_KEY is not set. Only the VirusTotal exercises need it."
fi

printf '\n'
if [ "$FAILURES" -eq 0 ]; then
  printf 'PASS: preflight complete.\n'
  exit 0
fi
printf 'FAIL: %d check(s) failed. Resolve each one before starting the labs.\n' "$FAILURES"
exit 1
