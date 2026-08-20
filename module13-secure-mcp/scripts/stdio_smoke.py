from __future__ import annotations

import asyncio
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


ROOT = Path(__file__).resolve().parents[1]


async def main() -> None:
    server = StdioServerParameters(command=sys.executable, args=[str(ROOT / "src" / "case_server.py")], cwd=ROOT)
    async with stdio_client(server) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            tools = await session.list_tools()
            names = {tool.name for tool in tools.tools}
            expected = {"list_cases", "read_case_artifact", "search_case_artifacts"}
            if names != expected:
                raise RuntimeError(f"Unexpected tool set: {sorted(names)}")
            result = await session.call_tool("list_cases", {})
            if result.isError:
                raise RuntimeError("list_cases returned an MCP tool error")
    print("stdio smoke test passed")


if __name__ == "__main__":
    asyncio.run(main())
