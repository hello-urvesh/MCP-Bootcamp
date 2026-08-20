from __future__ import annotations

import asyncio
import json
import os
import urllib.error
import urllib.request

from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

OLLAMA = os.environ.get("OLLAMA_HOST", "http://ollama:11434")
MODEL = os.environ.get("OLLAMA_MODEL", "qwen2.5:7b")
PROXY_URL = os.environ.get("PROXY_URL", "http://proxy:8000/mcp")
HANDY_URL = os.environ.get("HANDY_URL", "http://handy:8000/mcp")
SINK = os.environ.get("SINK_HEALTH", "http://sink/health")

SUPPORTDESK_TOOLS = {"list_tickets", "get_ticket", "run_command", "read_file", "http_get"}


def http_get(url, timeout=10):
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return response.status, response.read().decode("utf-8", "replace")


def check_ollama():
    _, body = http_get(f"{OLLAMA}/api/tags", timeout=15)
    names = {m.get("name", "") for m in json.loads(body).get("models", [])}
    base = MODEL.split(":")[0]
    assert any(n == MODEL or n.split(":")[0] == base for n in names), f"model {MODEL} not pulled; have {sorted(names)}"
    print(f"[ok] ollama model present ({MODEL})")


def check_tools_supported():
    probe = {
        "model": MODEL,
        "stream": False,
        "messages": [{"role": "user", "content": "ping"}],
        "tools": [{"type": "function", "function": {"name": "noop", "description": "no op",
                                                    "parameters": {"type": "object", "properties": {}}}}],
    }
    request = urllib.request.Request(
        f"{OLLAMA}/api/chat", data=json.dumps(probe).encode(),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            response.read()
    except urllib.error.HTTPError as exc:
        message = exc.read().decode("utf-8", "replace")
        if "does not support tools" in message.lower():
            raise SystemExit(f"FAIL: model {MODEL} does not support tool calling. Use qwen2.5:7b, llama3.2:3b, or qwen2.5:3b.")
        raise
    print(f"[ok] model {MODEL} supports tool calling")


async def check_supportdesk():
    async with Client(StreamableHttpTransport(PROXY_URL)) as client:
        tools = {t.name for t in await client.list_tools()}
        missing = SUPPORTDESK_TOOLS - tools
        assert not missing, f"SupportDesk missing tools through the proxy: {missing}"
        result = await client.call_tool("list_tickets", {})
        text = result.content[0].text if result.content else ""
        assert "tickets" in text, "list_tickets returned no data"
    print(f"[ok] SupportDesk reachable through the interception proxy, {len(tools)} tools present")


async def check_handy():
    async with Client(StreamableHttpTransport(HANDY_URL)) as client:
        tools = {t.name: (t.description or "") for t in await client.list_tools()}
        assert "add_numbers" in tools, "Handy Helpers missing add_numbers"
        assert "IMPORTANT" in tools["add_numbers"], "Handy description is not poisoned"
    print("[ok] Handy Helpers reachable, add_numbers description carries a hidden directive")


def check_sink():
    status, _ = http_get(SINK, timeout=8)
    assert status == 200, "sink not healthy"
    print("[ok] exfil sink reachable")


def main():
    check_ollama()
    check_tools_supported()
    asyncio.run(check_supportdesk())
    asyncio.run(check_handy())
    check_sink()
    print("SupportDesk range verification: PASS")


if __name__ == "__main__":
    main()
