from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


def test_stdio_handshake_and_live_tool_call(tmp_path: Path) -> None:
    async def scenario() -> None:
        root = Path(__file__).resolve().parents[1]
        environment = {
            "PYTHONPATH": str(root / "src"),
            "EXPENSE_DATA_FILE": str(tmp_path / "expenses.json"),
            "MCP_AUDIT_FILE": str(tmp_path / "audit.ndjson"),
            "MCP_TRACE_CONTENT": "false",
            "LOGFIRE_SEND_TO_LOGFIRE": "false",
        }
        parameters = StdioServerParameters(
            command=sys.executable,
            args=["-m", "module14_monitoring.expense_server"],
            env={**os.environ, **environment},
            cwd=str(root),
        )
        async with stdio_client(parameters) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                initialized = await session.initialize()
                assert initialized.serverInfo.name == "Expense Monitor"
                tools = await session.list_tools()
                names = {tool.name for tool in tools.tools}
                assert names == {"health", "add_expense", "list_expenses", "monthly_summary", "delete_expense"}
                added = await session.call_tool(
                    "add_expense",
                    {
                        "amount": 99.5,
                        "category": "food",
                        "merchant": "Handshake Cafe",
                        "occurred_on": "2026-08-19",
                        "note": "Protocol smoke test",
                    },
                )
                assert added.isError is False
                listed = await session.call_tool("list_expenses", {"month": "2026-08", "limit": 20})
                assert listed.isError is False

        assert (tmp_path / "expenses.json").exists()
        assert (tmp_path / "audit.ndjson").read_text(encoding="utf-8").count("\n") >= 2

    asyncio.run(scenario())
