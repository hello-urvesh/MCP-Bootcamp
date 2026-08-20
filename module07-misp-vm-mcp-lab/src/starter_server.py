"""One-tool MCP server that exposes a transparent MISP REST search."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv
from mcp.server import MCPServer


PROJECT_ROOT = Path(__file__).resolve().parents[1]
ENV_FILE = Path(os.getenv("MISP_ENV_FILE", str(PROJECT_ROOT / ".env")))
load_dotenv(ENV_FILE)

mcp = MCPServer("misp-starter")


def _required(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise RuntimeError(f"{name} is required")
    return value


def _verify_tls() -> bool:
    return os.getenv("MISP_VERIFY_TLS", "true").lower() not in {"0", "false", "no"}


@mcp.tool()
def search_misp_ioc(value: str) -> dict[str, Any]:
    """Search MISP for one exact indicator value and return at most five matches."""
    indicator = value.strip()
    if not indicator or len(indicator) > 2048:
        raise ValueError("value must contain 1 to 2048 characters")

    url = f"{_required('MISP_URL').rstrip('/')}/attributes/restSearch"
    headers = {
        "Authorization": _required("MISP_API_KEY"),
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    body = {
        "returnFormat": "json",
        "value": indicator,
        "limit": 5,
        "page": 1,
        "includeEventUuid": True,
    }

    with httpx.Client(verify=_verify_tls(), timeout=15.0, trust_env=False) as client:
        response = client.post(url, headers=headers, json=body)
        response.raise_for_status()
        return response.json()


if __name__ == "__main__":
    mcp.run()
