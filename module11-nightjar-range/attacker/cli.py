from __future__ import annotations

import argparse
import asyncio
import json
import os

from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

TARGETS = {
    "nightjar": os.environ.get("NIGHTJAR_URL", "http://nightjar:8000/mcp"),
}


def parse_kv(pairs):
    out = {}
    for pair in pairs or []:
        if "=" not in pair:
            raise SystemExit(f"bad -a value (want key=value): {pair}")
        key, value = pair.split("=", 1)
        try:
            out[key] = json.loads(value)
        except Exception:
            out[key] = value
    return out


async def do_list(url):
    async with Client(StreamableHttpTransport(url)) as client:
        for tool in await client.list_tools():
            params = list((tool.inputSchema or {}).get("properties", {}).keys())
            print(f"{tool.name}({', '.join(params)})")
            if tool.description:
                print(f"    {tool.description}")


async def do_call(url, tool, args):
    async with Client(StreamableHttpTransport(url)) as client:
        try:
            result = await client.call_tool(tool, args)
        except Exception as exc:
            print(json.dumps({"error": str(exc)}, indent=2))
            return
        if result.content and hasattr(result.content[0], "text"):
            print(result.content[0].text)
        else:
            print(json.dumps(getattr(result, "data", None), indent=2))


def main():
    ap = argparse.ArgumentParser(description="Nightjar direct MCP client (bypasses the model).")
    ap.add_argument("action", choices=["list", "call"])
    ap.add_argument("tool", nargs="?")
    ap.add_argument("-a", dest="args", action="append", default=[], help="key=value (repeatable)")
    ap.add_argument("-j", dest="json_args", default=None, help="arguments as a JSON object")
    ap.add_argument("--target", default="nightjar", help="nightjar or a full URL")
    parsed = ap.parse_args()
    url = TARGETS.get(parsed.target, parsed.target)
    if parsed.action == "list":
        asyncio.run(do_list(url)); return
    if not parsed.tool:
        raise SystemExit("call requires a tool name")
    args = json.loads(parsed.json_args) if parsed.json_args else parse_kv(parsed.args)
    asyncio.run(do_call(url, parsed.tool, args))


if __name__ == "__main__":
    main()
