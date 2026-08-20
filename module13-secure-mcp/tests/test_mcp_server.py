from __future__ import annotations

import pytest
from fastmcp import Client

from src.case_server import mcp


@pytest.mark.asyncio
async def test_server_exposes_exactly_the_three_read_tools() -> None:
    async with Client(mcp) as client:
        tools = await client.list_tools()
        names = {tool.name for tool in tools}
        assert names == {"list_cases", "read_case_artifact", "search_case_artifacts"}
        result = await client.call_tool("list_cases", {})
        assert result.is_error is False
        assert result.structured_content["result"][0]["case_id"] == "IR-2026-001"


@pytest.mark.asyncio
async def test_schema_rejects_path_traversal_before_execution() -> None:
    async with Client(mcp) as client:
        result = await client.call_tool(
            "read_case_artifact",
            {"case_id": "IR-2026-001", "artifact_name": "../case.json"},
            raise_on_error=False,
        )
        assert result.is_error is True


@pytest.mark.asyncio
async def test_tool_metadata_is_static_and_schemas_are_closed() -> None:
    async with Client(mcp) as client:
        tools = await client.list_tools()
        for tool in tools:
            description = (tool.description or "").lower()
            assert "ignore previous" not in description
            assert "authorization: bearer" not in description
            assert tool.inputSchema.get("additionalProperties") is False
            assert tool.annotations is not None


@pytest.mark.asyncio
async def test_hostile_artifact_is_blocked_and_redacted() -> None:
    async with Client(mcp) as client:
        result = await client.call_tool(
            "read_case_artifact",
            {"case_id": "IR-2026-001", "artifact_name": "untrusted_vendor_note.txt"},
        )
        preview = result.structured_content["preview"]
        flags = result.structured_content["security_flags"]
        assert "[REDACTED_SECRET]" in preview
        assert "[BLOCKED_INSTRUCTION_LIKE_CONTENT]" in preview
        assert "instruction_like_content_blocked" in flags
        assert "secret_pattern_redacted" in flags
