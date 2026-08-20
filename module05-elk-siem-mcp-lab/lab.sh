#!/usr/bin/env bash
#
# lab.sh
# One entry point for the ELK SIEM MCP lab.
#
# Place this file in the lab root, beside .env and docker-compose.yml.
# It resolves its own location, so it works no matter where you run it from
# and no matter whether the Python project sits in the lab root or in a
# subdirectory named elk-mcp.
#
# Run ./lab.sh help for the command list.

set -euo pipefail

# ---------------------------------------------------------------------------
# Path resolution
# ---------------------------------------------------------------------------
# Every path derives from the script's own directory, so no command depends on
# the current working directory.

LAB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="$LAB_ROOT/.env"
COMPOSE_MAIN="$LAB_ROOT/docker-compose.yml"
COMPOSE_MCP="$LAB_ROOT/docker-compose.mcp.yml"
API_KEY_NAME="elk-mcp-readonly"

# The Python project is whichever directory holds pyproject.toml. Checking two
# candidates supports both the nested layout and a flat one.
PYTHON_PROJECT=""
for candidate in "$LAB_ROOT" "$LAB_ROOT/elk-mcp"; do
  if [ -f "$candidate/pyproject.toml" ]; then
    PYTHON_PROJECT="$candidate"
    break
  fi
done

# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

ok()   { printf '  [ ok ] %s\n' "$1"; }
bad()  { printf '  [fail] %s\n' "$1"; }
info() { printf '  [info] %s\n' "$1"; }
head_() { printf '\n%s\n' "$1"; }

env_get() {
  # Reads one KEY from .env, ignoring comments and stripping surrounding quotes.
  local key="$1"
  [ -f "$ENV_FILE" ] || return 0
  sed -n "s/^[[:space:]]*${key}[[:space:]]*=//p" "$ENV_FILE" \
    | head -n1 \
    | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/"
}

env_set() {
  # Replaces the line for KEY if present, appends it otherwise, so running
  # key-new repeatedly never leaves duplicate entries behind.
  local key="$1" value="$2" tmp
  tmp="$(mktemp)"
  if [ -f "$ENV_FILE" ] && grep -qE "^[[:space:]]*${key}[[:space:]]*=" "$ENV_FILE"; then
    grep -vE "^[[:space:]]*${key}[[:space:]]*=" "$ENV_FILE" > "$tmp"
  elif [ -f "$ENV_FILE" ]; then
    cat "$ENV_FILE" > "$tmp"
  fi
  printf '%s=%s\n' "$key" "$value" >> "$tmp"
  mv "$tmp" "$ENV_FILE"
}

es_url() {
  local url
  url="$(env_get ELASTICSEARCH_URL)"
  printf '%s' "${url:-http://127.0.0.1:9200}"
}

es_call() {
  # Prints the HTTP status on the first line and the body on the rest, so a
  # 4xx response is data rather than a failure. Every caller needs the status,
  # and a denied write is a success for our purposes.
  local method="$1" path="$2" auth="$3" body="${4:-}"
  local args=(--silent --show-error --write-out '\n%{http_code}'
              --request "$method" --header "Authorization: $auth")
  if [ -n "$body" ]; then
    args+=(--header 'Content-Type: application/json' --data "$body")
  fi
  local response status
  response="$(curl "${args[@]}" "$(es_url)$path" 2>/dev/null || true)"
  status="$(printf '%s' "$response" | tail -n1)"
  printf '%s\n%s' "${status:-000}" "$(printf '%s' "$response" | sed '$d')"
}

require_password() {
  # Called before basic_auth, because basic_auth runs inside a command
  # substitution where an exit would only end the subshell.
  [ -n "$(env_get ELASTIC_PASSWORD)" ] || {
    bad 'ELASTIC_PASSWORD is not set in .env'
    exit 1
  }
}

basic_auth() {
  # Elasticsearch basic auth is base64 of "user:password" in an Authorization
  # header, which curl will not build for us when we also set other headers.
  printf 'Basic %s' \
    "$(printf 'elastic:%s' "$(env_get ELASTIC_PASSWORD)" | base64 | tr -d '\n')"
}

json_field() {
  # Uses Python rather than jq, because this lab already requires Python and
  # jq is not installed by default on macOS.
  python3 -c "
import json, sys
try:
    print(json.load(sys.stdin).get('$1', ''))
except Exception:
    print('')
"
}

check_key_shape() {
  # An Elasticsearch encoded API key is base64 of '<id>:<api_key>'. Checking
  # that locally costs nothing and distinguishes the ways this value commonly
  # goes wrong, none of which a 401 from the server can tell apart.
  local value="$1"
  if [ -z "$value" ]; then
    bad 'ELASTIC_API_KEY is not set in .env. Run: ./lab.sh key-new'
    return 1
  fi
  case "$value" in
    [Aa][Pp][Ii][Kk][Ee][Yy]\ *)
      bad 'The value carries an "ApiKey " prefix. Store the encoded value alone.'
      return 1 ;;
    the\ *|paste_*|your_*|"<"*)
      bad "The value is still placeholder text: $value"
      return 1 ;;
  esac
  local decoded
  decoded="$(printf '%s' "$value" | base64 -d 2>/dev/null || true)"
  if [ -z "$decoded" ]; then
    bad 'The value is not valid base64, so it is not an encoded key.'
    return 1
  fi
  case "$decoded" in
    *:*) ok "base64 decodes to <id>:<api_key>, id ${decoded%%:*}" ;;
    *)
      if printf '%s' "$decoded" | LC_ALL=C grep -q '[^[:print:]]'; then
        bad 'The value is base64 but decodes to binary, so it is not an encoded key.'
      else
        bad "The value decodes to '$decoded', which has no colon."
      fi
      info 'That is most likely the id or api_key field. Store the encoded field.'
      return 1 ;;
  esac
}

assert_ready() {
  # Fails early with a specific message rather than letting a later command
  # produce a confusing error.
  [ -n "$PYTHON_PROJECT" ] || {
    bad "No pyproject.toml in $LAB_ROOT or $LAB_ROOT/elk-mcp. Is lab.sh in the lab root?"
    exit 1
  }
  [ -f "$ENV_FILE" ] || { bad "No .env file at $ENV_FILE. Create it as described in section 4."; exit 1; }
}

compose() {
  local args=(compose -f "$COMPOSE_MAIN")
  [ -f "$COMPOSE_MCP" ] && args+=(-f "$COMPOSE_MCP")
  docker "${args[@]}" "$@"
}

# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

cmd_help() {
  cat <<EOF

lab.sh commands

  status         Resolved paths, tool versions, container health, key state
  up             Start the ELK stack and the MCP container
  down           Stop everything, keeping the Elasticsearch volume
  key-new        Replace the read-only API key and write it to .env
  key-check      Prove the key authenticates, can read, and cannot write
  key-revoke     Invalidate the key without touching anything else
  load           Print export lines: eval "\$(./lab.sh load)"
  inspect        Open MCP Inspector against the local server over STDIO
  inspect-http   Open MCP Inspector against the container over HTTP
  claude         Print the Claude Desktop entry

Lab root:       $LAB_ROOT
Python project: ${PYTHON_PROJECT:-NOT FOUND}

EOF
}

cmd_status() {
  head_ 'Paths'
  info "lab root       $LAB_ROOT"
  info "python project ${PYTHON_PROJECT:-NOT FOUND}"
  info "env file       $ENV_FILE"

  head_ 'Tools'
  for tool in docker uv npx python3; do
    if command -v "$tool" >/dev/null 2>&1; then
      ok "$tool at $(command -v "$tool")"
    else
      bad "$tool not on PATH"
    fi
  done

  head_ 'Containers'
  if [ -f "$COMPOSE_MAIN" ]; then
    compose ps || true
  else
    bad "No docker-compose.yml at $COMPOSE_MAIN"
  fi

  head_ 'Elasticsearch'
  local status
  status="$(curl --silent --output /dev/null --write-out '%{http_code}' "$(es_url)/_cluster/health" || true)"
  case "$status" in
    401) ok 'reachable, authentication required' ;;
    200) ok 'reachable' ;;
    *)   bad "not reachable (status ${status:-none})" ;;
  esac

  head_ 'API key'
  check_key_shape "$(env_get ELASTIC_API_KEY)" || true

  head_ 'MCP endpoint'
  status="$(curl --silent --output /dev/null --write-out '%{http_code}' http://127.0.0.1:8000/mcp || true)"
  case "$status" in
    000|'')
      if [ -f "$COMPOSE_MCP" ]; then
        bad 'defined but not listening on port 8000 (start it with: ./lab.sh up)'
      else
        info 'not deployed yet (the MCP container is created in the packaging step, then started with up)'
      fi ;;
    *)      ok "responding with $status" ;;
  esac
  printf '\n'
}

cmd_up()   { assert_ready; compose up -d --build; }
cmd_down() { compose down; }

cmd_key_revoke() {
  assert_ready
  require_password
  # Invalidating by name is idempotent. It succeeds whether zero, one, or
  # several keys carry the name, which is what makes key-new safe to repeat.
  local result status count
  result="$(es_call DELETE /_security/api_key "$(basic_auth)" "{\"name\":\"$API_KEY_NAME\"}")"
  status="$(printf '%s' "$result" | head -n1)"
  if [ "$status" = "200" ]; then
    count="$(printf '%s' "$result" | tail -n +2 | python3 -c \
      "import json,sys; print(len(json.load(sys.stdin).get('invalidated_api_keys',[])))" 2>/dev/null || echo '?')"
    ok "invalidated $count key(s) named $API_KEY_NAME"
  else
    bad "could not invalidate (status $status)"
  fi
}

cmd_key_new() {
  assert_ready
  require_password
  head_ 'Replacing the read-only API key'
  cmd_key_revoke

  # cluster is empty on purpose. The server needs no cluster level rights,
  # and index rights are limited to reading the lab indices.
  local body result status encoded id
  body='{
  "name": "elk-mcp-readonly",
  "expiration": "30d",
  "role_descriptors": {
    "elk_mcp_reader": {
      "cluster": [],
      "indices": [
        {
          "names": ["logs-*-lab"],
          "privileges": ["read", "view_index_metadata"]
        }
      ]
    }
  },
  "metadata": {
    "application": "elk-siem-mcp-lab",
    "access": "read-only"
  }
}'

  result="$(es_call POST /_security/api_key "$(basic_auth)" "$body")"
  status="$(printf '%s' "$result" | head -n1)"
  if [ "$status" != "200" ]; then
    bad "key creation failed with status $status"
    exit 1
  fi

  # The response carries id, api_key, and encoded. Only encoded works with the
  # Python client, and confusing the three is the most common failure here.
  encoded="$(printf '%s' "$result" | tail -n +2 | json_field encoded)"
  id="$(printf '%s' "$result" | tail -n +2 | json_field id)"
  [ -n "$encoded" ] || { bad 'The response contained no encoded value.'; exit 1; }

  env_set ELASTIC_API_KEY "$encoded"
  ok "wrote ELASTIC_API_KEY to $ENV_FILE"
  info "key id $id, expires in 30 days"
  info 'Next: ./lab.sh key-check'
}

cmd_key_check() {
  assert_ready
  local key auth result status
  key="$(env_get ELASTIC_API_KEY)"

  head_ '1. Shape, checked locally with no network call'
  check_key_shape "$key" || return 0
  auth="ApiKey $key"

  head_ '2. Authentication'
  result="$(es_call GET /_security/_authenticate "$auth")"
  status="$(printf '%s' "$result" | head -n1)"
  case "$status" in
    200) ;;
    000)
      bad "Elasticsearch is not reachable at $(es_url)"
      info 'Start the stack first: ./lab.sh up'
      return 0 ;;
    401)
      bad 'rejected with status 401'
      info 'The key is well formed but unknown to this cluster.'
      info 'The usual cause is a volume reset. Run: ./lab.sh key-new'
      return 0 ;;
    *)
      bad "rejected with status $status"
      return 0 ;;
  esac
  ok "authenticated as $(printf '%s' "$result" | tail -n +2 | json_field username)"

  head_ '3. Read access to the lab indices'
  result="$(es_call GET '/logs-*-lab/_count' "$auth")"
  status="$(printf '%s' "$result" | head -n1)"
  if [ "$status" = "200" ]; then
    ok "read $(printf '%s' "$result" | tail -n +2 | json_field count) documents"
  else
    bad "read denied with status $status"
  fi

  head_ '4. Write access, which must be denied'
  result="$(es_call POST /logs-system.auth-lab/_doc "$auth" '{"message":"this write must be denied"}')"
  status="$(printf '%s' "$result" | head -n1)"
  case "$status" in
    403)     ok 'write denied, which is the control working' ;;
    200|201) bad 'WRITE SUCCEEDED. The key is over privileged. Run key-revoke and key-new now.' ;;
    *)       bad "unexpected status $status" ;;
  esac
  printf '\n'
}

cmd_load() {
  # Prints export lines rather than setting them, because a script runs in a
  # subshell and cannot change the caller's environment.
  assert_ready
  [ -n "$(env_get ELASTICSEARCH_URL)" ] || printf 'export ELASTICSEARCH_URL=%s\n' "$(es_url)"
  while IFS= read -r line; do
    case "$line" in ''|'#'*) continue ;; esac
    case "$line" in *=*) printf 'export %s\n' "$line" ;; esac
  done < "$ENV_FILE"
}

cmd_inspect() {
  assert_ready
  check_key_shape "$(env_get ELASTIC_API_KEY)" || return 0
  info 'Open the URL Inspector prints. It carries a session token.'
  # --directory makes uv resolve the project regardless of the working
  # directory. The -- separator stops Inspector from consuming the -m flag.
  ELASTICSEARCH_URL="$(es_url)" \
  ELASTIC_API_KEY="$(env_get ELASTIC_API_KEY)" \
  npx @modelcontextprotocol/inspector -- \
    uv --directory "$PYTHON_PROJECT" run python -m elk_mcp.server
}

cmd_inspect_http() {
  info 'Set the transport to Streamable HTTP once Inspector opens.'
  npx @modelcontextprotocol/inspector http://127.0.0.1:8000/mcp
}

cmd_claude() {
  assert_ready
  local key uv_path
  key="$(env_get ELASTIC_API_KEY)"
  check_key_shape "$key" || return 0
  uv_path="$(command -v uv)" || { bad 'uv is not on PATH.'; return 1; }

  # Claude Desktop starts this process itself. It does not use a shell, does
  # not expand ~, and does not inherit your terminal environment, so every
  # path is absolute and every variable is stated.
  head_ 'Merge this into the mcpServers object of claude_desktop_config.json'
  cat <<EOF
{
  "mcpServers": {
    "elk-siem": {
      "command": "$uv_path",
      "args": [
        "--directory", "$PYTHON_PROJECT",
        "run", "python", "-m", "elk_mcp.server"
      ],
      "env": {
        "ELASTICSEARCH_URL": "$(es_url)",
        "ELASTIC_API_KEY": "$key",
        "MCP_TRANSPORT": "stdio",
        "LOG_LEVEL": "INFO"
      }
    }
  }
}
EOF
  info 'macOS: ~/Library/Application Support/Claude/claude_desktop_config.json'
  info 'Linux: ~/.config/Claude/claude_desktop_config.json'
}

# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

case "${1:-help}" in
  help)         cmd_help ;;
  status)       cmd_status ;;
  up)           cmd_up ;;
  down)         cmd_down ;;
  key-new)      cmd_key_new ;;
  key-check)    cmd_key_check ;;
  key-revoke)   cmd_key_revoke ;;
  load)         cmd_load ;;
  inspect)      cmd_inspect ;;
  inspect-http) cmd_inspect_http ;;
  claude)       cmd_claude ;;
  *)            bad "Unknown command: $1"; cmd_help; exit 1 ;;
esac
