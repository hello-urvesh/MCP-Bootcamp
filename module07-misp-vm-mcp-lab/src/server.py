"""Guarded MISP MCP server for a SOC investigation workflow."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from mcp.server import MCPServer

from misp_api import MispApi, MispSettings


PROJECT_ROOT = Path(__file__).resolve().parents[1]
ENV_FILE = Path(os.getenv("MISP_ENV_FILE", str(PROJECT_ROOT / ".env")))
load_dotenv(ENV_FILE)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
mcp = MCPServer("misp-soc-workbench")


def _api() -> MispApi:
    return MispApi(MispSettings.from_environment())


@mcp.tool()
def misp_status() -> dict[str, Any]:
    """Check MISP API reachability, version, TLS mode, and local write policy."""
    return _api().status()


@mcp.tool()
def search_ioc(indicator: str, limit: int = 10) -> dict[str, Any]:
    """Search an exact supported indicator and return a bounded, normalized result."""
    return _api().search(indicator, limit)


@mcp.tool()
def get_event_summary(event_identifier: str) -> dict[str, Any]:
    """Return a bounded event summary by MISP numeric ID or UUID."""
    return _api().event_summary(event_identifier)


@mcp.tool()
def build_investigation_context(indicator: str, limit: int = 20) -> dict[str, Any]:
    """Search an indicator and assemble up to five related MISP event summaries."""
    return _api().investigation_context(indicator, limit)


@mcp.tool()
def record_sighting(attribute_id: str, source: str, confirmed: bool = False) -> dict[str, Any]:
    """Record a positive sighting after explicit confirmation when writes are enabled."""
    return _api().add_sighting(attribute_id, source, confirmed)


if __name__ == "__main__":
    mcp.run()
