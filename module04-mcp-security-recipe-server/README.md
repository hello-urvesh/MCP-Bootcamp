# Module 04: From a Simple MCP Tool to a Security Recipe Server

Three progressively more capable local MCP servers built with FastMCP:

1. **Analyst Time MCP** (`analyst_time_server.py`) — stateless Unix epoch / ISO 8601 timestamp conversion.
2. **Expense Tracker MCP** (`expense_tracker/`) — stateful server backed by SQLite, with resources, read/write/destructive tools.
3. **SecOps Recipe MCP** (`secops_recipe/`) — bounded security transformation server: inspect, decode, run allowlisted transformation recipes, and extract IOCs from suspicious text without ever executing decoded content.

## Setup

```bash
uv sync
```

## Run a server

```bash
uv run python analyst_time_server.py
uv run python -m expense_tracker.server
uv run python -m secops_recipe.server
```

## Inspect a server

```bash
npx @modelcontextprotocol/inspector uv run python -m secops_recipe.server
```

## Run tests

```bash
uv run pytest -q
```

## Register in Claude Desktop

```bash
uv run fastmcp install claude-desktop secops_recipe/server.py:mcp --server-name "SecOps Recipe MCP"
```
