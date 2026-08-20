from __future__ import annotations

import asyncio
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_port(port: int, process: subprocess.Popen[bytes]) -> None:
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"HTTP server exited with code {process.returncode}")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.2)
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise TimeoutError("HTTP server did not open its port")


def test_streamable_http_handshake(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    port = _free_port()
    environment = {
        **os.environ,
        "PYTHONPATH": str(root / "src"),
        "EXPENSE_DATA_FILE": str(tmp_path / "expenses.json"),
        "MCP_AUDIT_FILE": str(tmp_path / "audit.ndjson"),
        "MCP_TRACE_CONTENT": "false",
        "LOGFIRE_SEND_TO_LOGFIRE": "false",
        "MCP_TRANSPORT": "streamable-http",
        "MCP_PORT": str(port),
    }
    process = subprocess.Popen(
        [sys.executable, "-m", "module14_monitoring.expense_server"],
        cwd=root,
        env=environment,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        _wait_for_port(port, process)

        async def scenario() -> None:
            async with httpx.AsyncClient(trust_env=False) as client:
                async with streamable_http_client(
                    f"http://127.0.0.1:{port}/mcp", http_client=client
                ) as (read_stream, write_stream, _):
                    async with ClientSession(read_stream, write_stream) as session:
                        initialized = await session.initialize()
                        assert initialized.serverInfo.name == "Expense Monitor"
                        result = await session.call_tool("health", {})
                        assert result.isError is False

        asyncio.run(scenario())
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
