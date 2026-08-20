from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client

from module14_monitoring.audit import record_call
from module14_monitoring.telemetry import configure_observability


_env_pattern = re.compile(r"\$\{([A-Z][A-Z0-9_]*)\}")


def _expand(value: str) -> str:
    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name == "PYTHON_EXECUTABLE":
            return sys.executable
        result = os.getenv(name)
        if result is None:
            raise ValueError(f"Required environment variable is not set: {name}")
        return result

    return _env_pattern.sub(replace, value)


def _load_config(path: Path, server_name: str) -> dict[str, Any]:
    document = json.loads(path.read_text(encoding="utf-8"))
    servers = document.get("servers")
    if not isinstance(servers, dict) or server_name not in servers:
        raise ValueError(f"Server {server_name!r} is not defined in {path}")
    server = servers[server_name]
    if not isinstance(server, dict):
        raise ValueError(f"Server {server_name!r} must be a JSON object")
    return server


def _expand_mapping(mapping: dict[str, str]) -> dict[str, str]:
    return {key: _expand(value) for key, value in mapping.items()}


@asynccontextmanager
async def _session(server: dict[str, Any]) -> AsyncIterator[ClientSession]:
    transport = server.get("transport")
    if transport == "stdio":
        command = _expand(str(server["command"]))
        args = [_expand(str(item)) for item in server.get("args", [])]
        safe_cache_environment = {
            name: os.environ[name]
            for name in ("NPM_CONFIG_CACHE", "UV_CACHE_DIR")
            if name in os.environ
        }
        env = {**safe_cache_environment, **_expand_mapping(server.get("env", {}))}
        parameters = StdioServerParameters(command=command, args=args, env=env or None)
        async with stdio_client(parameters) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                yield session
        return

    if transport == "http":
        url = _expand(str(server["url"]))
        headers = _expand_mapping(server.get("headers", {}))
        async with httpx.AsyncClient(headers=headers, follow_redirects=True, timeout=60.0) as client:
            async with streamable_http_client(url, http_client=client) as (read_stream, write_stream, _):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    yield session
        return

    raise ValueError("transport must be stdio or http")


def _dump(model: Any) -> str:
    if hasattr(model, "model_dump"):
        value = model.model_dump(mode="json", exclude_none=True)
    else:
        value = model
    return json.dumps(value, indent=2, ensure_ascii=False)


async def _run(args: argparse.Namespace) -> int:
    config_path = Path(args.config).expanduser().resolve()
    server = _load_config(config_path, args.server)
    configure_observability(f"mcp-observer-{args.server}")

    async with _session(server) as session:
        tools = await session.list_tools()
        available = {tool.name for tool in tools.tools}
        if args.operation == "list-tools":
            print(_dump(tools))
            return 0

        if args.tool not in available:
            choices = ", ".join(sorted(available))
            raise ValueError(f"Tool {args.tool!r} is not exposed by {args.server!r}. Available tools: {choices}")

        arguments_path = Path(args.arguments_file).expanduser().resolve()
        arguments = json.loads(arguments_path.read_text(encoding="utf-8"))
        if not isinstance(arguments, dict):
            raise ValueError("The arguments file must contain one JSON object")

        started = time.perf_counter()
        try:
            result = await session.call_tool(args.tool, arguments)
        except Exception as exc:
            record_call(
                server_name=args.server,
                tool_name=args.tool,
                arguments=arguments,
                capture_keys=set(server.get("capture_keys", [])),
                outcome="error",
                duration_ms=(time.perf_counter() - started) * 1000,
                error_type=type(exc).__name__,
            )
            raise

        is_error = bool(getattr(result, "isError", False))
        record_call(
            server_name=args.server,
            tool_name=args.tool,
            arguments=arguments,
            capture_keys=set(server.get("capture_keys", [])),
            outcome="error" if is_error else "success",
            duration_ms=(time.perf_counter() - started) * 1000,
            error_type="MCPToolError" if is_error else None,
        )
        print(_dump(result))
        return 2 if is_error else 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Observe a configured MCP server and emit Logfire plus NDJSON audit records")
    parser.add_argument("--config", default="config/servers.json", help="Path to the server configuration file")
    parser.add_argument("--server", required=True, help="Server name from the configuration file")
    subparsers = parser.add_subparsers(dest="operation", required=True)
    subparsers.add_parser("list-tools", help="Perform the MCP handshake and list the live tool inventory")
    call = subparsers.add_parser("call", help="Call one live tool with arguments from a JSON file")
    call.add_argument("--tool", required=True)
    call.add_argument("--arguments-file", required=True)
    return parser


def main() -> None:
    try:
        code = asyncio.run(_run(_parser().parse_args()))
    except (FileNotFoundError, json.JSONDecodeError, KeyError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    raise SystemExit(code)


if __name__ == "__main__":
    main()
