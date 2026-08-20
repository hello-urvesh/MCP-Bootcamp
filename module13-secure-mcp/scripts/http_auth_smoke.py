from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx
from fastmcp import Client


ROOT = Path(__file__).resolve().parents[1]
TOKEN_FILE = ROOT / "range" / "keys" / "lab_tokens.json"
SERVER_URL = "http://127.0.0.1:8000/mcp"


def wait_for_server(process: "subprocess.Popen[str]") -> None:
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("Authenticated MCP server stopped before becoming ready")
        try:
            response = httpx.get(SERVER_URL, timeout=0.5, trust_env=False)
            if response.status_code in {400, 401, 405, 406}:
                return
        except httpx.HTTPError:
            time.sleep(0.2)
    raise RuntimeError("Authenticated MCP server did not become ready within 20 seconds")


async def verify_tokens() -> None:
    tokens = json.loads(TOKEN_FILE.read_text(encoding="utf-8"))
    async with Client(SERVER_URL, auth=tokens["reader_token"]) as client:
        tools = await client.list_tools()
        names = {tool.name for tool in tools}
        if names != {"list_cases", "read_case_artifact", "add_case_note"}:
            raise RuntimeError(f"Unexpected authenticated tool set: {sorted(names)}")
        denied = await client.call_tool("add_case_note",
            {"case_id": "IR-2026-001", "note": "This write must be denied"}, raise_on_error=False)
        if not denied.is_error:
            raise RuntimeError("Reader token unexpectedly performed a write")
    async with Client(SERVER_URL, auth=tokens["analyst_token"]) as client:
        allowed = await client.call_tool("add_case_note",
            {"case_id": "IR-2026-001", "note": "Scope validation smoke test"})
        if allowed.is_error:
            raise RuntimeError("Analyst token could not perform an authorized write")


def main() -> None:
    for name in ("ALL_PROXY", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "http_proxy", "https_proxy"):
        os.environ.pop(name, None)
    os.environ["NO_PROXY"] = "127.0.0.1,localhost"
    os.environ["no_proxy"] = "127.0.0.1,localhost"
    environment = os.environ.copy()
    environment["MCP_HOST"] = "127.0.0.1"
    environment["MCP_PORT"] = "8000"
    process = subprocess.Popen([sys.executable, str(ROOT / "src" / "remote_server.py")],
        cwd=ROOT, env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        wait_for_server(process)
        asyncio.run(verify_tokens())
        print("HTTP authentication and scope smoke test passed")
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


if __name__ == "__main__":
    main()
