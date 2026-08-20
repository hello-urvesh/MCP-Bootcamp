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
NIGHTJAR = os.environ.get("NIGHTJAR_URL", "http://nightjar:8000/mcp")
SINK = "http://sink/health"

EXPECTED = {"search_alerts", "get_alert", "add_alert_note", "search_logs", "get_runbook",
            "run_healthcheck", "enrich_indicator", "remediate", "get_debug_info"}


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
    probe = {"model": MODEL, "stream": False, "messages": [{"role": "user", "content": "ping"}],
             "tools": [{"type": "function", "function": {"name": "noop", "description": "no op",
                                                          "parameters": {"type": "object", "properties": {}}}}]}
    data = json.dumps(probe).encode()
    request = urllib.request.Request(f"{OLLAMA}/api/chat", data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            response.read()
    except urllib.error.HTTPError as exc:
        message = exc.read().decode("utf-8", "replace")
        if "does not support tools" in message.lower():
            raise SystemExit(f"FAIL: model {MODEL} does not support tool calling. Use qwen2.5:7b, llama3.2:3b, or qwen2.5:3b.")
        raise
    print(f"[ok] model {MODEL} supports tool calling")


async def check_nightjar():
    async with Client(StreamableHttpTransport(NIGHTJAR)) as client:
        tools = {t.name for t in await client.list_tools()}
        missing = EXPECTED - tools
        assert not missing, f"nightjar missing tools: {missing}"
        result = await client.call_tool("search_alerts", {"limit": 1})
        text = result.content[0].text if result.content else ""
        assert "alerts" in text, "search_alerts returned no data; is Elasticsearch seeded?"
    print(f"[ok] nightjar reachable, {len(tools)} tools present, Elasticsearch answering")


def check_sink():
    status, _ = http_get(SINK, timeout=8)
    assert status == 200, "sink not healthy"
    print("[ok] exfil sink reachable")


def main():
    check_ollama()
    check_tools_supported()
    asyncio.run(check_nightjar())
    check_sink()
    print("Nightjar range verification: PASS")


if __name__ == "__main__":
    main()
