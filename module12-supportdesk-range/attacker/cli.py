from __future__ import annotations

import argparse
import asyncio
import json
import os

from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

# Direct MCP client with no model in the loop. It is the deterministic surface for
# proving a server-side flaw and it stands in for the MCP Inspector or a scripted
# client in a real engagement.
TARGETS = {
    "proxy": os.environ.get("PROXY_URL", "http://proxy:8000/mcp"),
    "supportdesk": os.environ.get("SUPPORTDESK_URL", "http://supportdesk:8000/mcp"),
    "handy": os.environ.get("HANDY_URL", "http://handy:8000/mcp"),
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
                first_line = tool.description.strip().splitlines()[0]
                print(f"    {first_line}")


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
    parser = argparse.ArgumentParser(description="Direct MCP client (bypasses the model).")
    parser.add_argument("action", choices=["list", "call"])
    parser.add_argument("tool", nargs="?")
    parser.add_argument("-a", dest="args", action="append", default=[], help="key=value (repeatable)")
    parser.add_argument("--target", default="proxy", help="proxy, supportdesk, handy, or a full URL")
    parsed = parser.parse_args()
    url = TARGETS.get(parsed.target, parsed.target)
    if parsed.action == "list":
        asyncio.run(do_list(url))
        return
    if not parsed.tool:
        raise SystemExit("call requires a tool name")
    asyncio.run(do_call(url, parsed.tool, parse_kv(parsed.args)))


if __name__ == "__main__":
    main()
