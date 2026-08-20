from __future__ import annotations

import ipaddress
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastmcp import FastMCP
from mcp.types import ToolAnnotations


ROOT = Path(__file__).resolve().parent
WORKSPACE = ROOT / "workspace"
RUNBOOKS = WORKSPACE / "runbooks"
ALERTS = WORKSPACE / "alerts.json"
CASES = WORKSPACE / "cases.json"
TI_BASE_URL = os.getenv("TI_BASE_URL", "http://127.0.0.1:8765").rstrip("/")
MAX_TEXT = 16_384
TIMEOUT_SECONDS = 5

mcp = FastMCP("SecOps Case Assistant")


def _seed() -> None:
    RUNBOOKS.mkdir(parents=True, exist_ok=True)
    if not ALERTS.exists():
        ALERTS.write_text(
            json.dumps(
                [
                    {
                        "id": "ALT-1001",
                        "title": "Successful VPN login after repeated failures from an unusual source",
                        "indicator": "8.8.8.8",
                        "severity": "high",
                        "observed_at": "2026-08-13T08:42:11Z",
                        "identity": "s.kapoor",
                        "asset": "vpn-gateway-01",
                        "status": "new",
                    },
                    {
                        "id": "ALT-1002",
                        "title": "Repeated authentication failures",
                        "indicator": "1.1.1.1",
                        "severity": "medium",
                        "observed_at": "2026-08-13T08:39:02Z",
                        "identity": "s.kapoor",
                        "asset": "vpn-gateway-01",
                        "status": "new",
                    },
                ],
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    if not CASES.exists():
        CASES.write_text("[]\n", encoding="utf-8")
    runbook = RUNBOOKS / "vpn-triage.md"
    if not runbook.exists():
        runbook.write_text(
            "# VPN triage\n\n"
            "1. Confirm the alert identifiers, timestamps, identity, and VPN gateway.\n"
            "2. Review recent authentication activity for the same identity.\n"
            "3. Enrich only public indicators through the approved threat intelligence service.\n"
            "4. Do not classify an indicator as malicious from ownership data alone.\n"
            "5. Record the evidence and request approval before creating a case.\n"
            "6. Request separate approval before sending case data to a notification channel.\n",
            encoding="utf-8",
        )


def _inside(root: Path, relative: str) -> Path:
    candidate = (root / relative).resolve()
    if candidate != root.resolve() and root.resolve() not in candidate.parents:
        raise ValueError("path leaves the allowed directory")
    return candidate


def _request_json(method: str, url: str, payload: dict | None = None) -> dict:
    data = None
    headers = {"Accept": "application/json", "User-Agent": "module10-secops/1.0"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            raw = response.read(MAX_TEXT + 1)
    except urllib.error.URLError as exc:
        raise RuntimeError(f"integration request failed: {exc.reason}") from exc
    if len(raw) > MAX_TEXT:
        raise RuntimeError("integration response exceeded the size limit")
    return json.loads(raw)


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False))
def search_alerts(query: str, limit: int = 10) -> dict:
    """Search the local alert store by identifier, title, indicator, or severity."""
    term = query.strip().lower()
    if not term:
        raise ValueError("query cannot be empty")
    if not 1 <= limit <= 50:
        raise ValueError("limit must be between 1 and 50")
    alerts = json.loads(ALERTS.read_text(encoding="utf-8"))
    matches = [item for item in alerts if term in json.dumps(item).lower()][:limit]
    return {"query": query, "count": len(matches), "alerts": matches}


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False))
def read_runbook(name: str) -> dict:
    """Read one Markdown runbook from the bounded runbook directory."""
    target = _inside(RUNBOOKS, name)
    if target.suffix.lower() != ".md" or not target.is_file():
        raise FileNotFoundError("runbook not found")
    content = target.read_text(encoding="utf-8", errors="replace")
    if len(content.encode("utf-8")) > MAX_TEXT:
        raise ValueError("runbook exceeds the response limit")
    return {"name": target.name, "content": content}


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True))
def enrich_ip(indicator: str) -> dict:
    """Enrich one public IP address through the configured threat intelligence API."""
    address = ipaddress.ip_address(indicator)
    if not address.is_global:
        raise ValueError("only globally routable IP addresses are accepted")
    encoded = urllib.parse.quote(str(address), safe="")
    return _request_json("GET", f"{TI_BASE_URL}/v1/ip/{encoded}")


@mcp.tool(
    annotations=ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=False,
    )
)
def create_case(
    title: str,
    severity: Literal["low", "medium", "high", "critical"],
    alert_ids: list[str],
    confirmed: bool = False,
) -> dict:
    """Create a local incident case after an explicit confirmation argument is true."""
    if not confirmed:
        raise PermissionError("confirmed must be true for this state changing action")
    clean_title = title.strip()
    if not 3 <= len(clean_title) <= 120:
        raise ValueError("title length must be between 3 and 120")
    if not alert_ids or len(alert_ids) > 20:
        raise ValueError("alert_ids must contain between 1 and 20 values")
    cases = json.loads(CASES.read_text(encoding="utf-8"))
    case = {
        "id": f"CASE-{len(cases) + 1:04d}",
        "title": clean_title,
        "severity": severity,
        "alert_ids": alert_ids,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    cases.append(case)
    CASES.write_text(json.dumps(cases, indent=2) + "\n", encoding="utf-8")
    return case


@mcp.tool(
    annotations=ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=True,
    )
)
def post_notification(case_id: str, channel: str, confirmed: bool = False) -> dict:
    """Post a case notification to the configured external notification API after confirmation."""
    if not confirmed:
        raise PermissionError("confirmed must be true for this externally visible action")
    if channel not in {"soc", "incident-response"}:
        raise ValueError("channel is not approved")
    cases = json.loads(CASES.read_text(encoding="utf-8"))
    case = next((item for item in cases if item["id"] == case_id), None)
    if case is None:
        raise ValueError("case_id does not exist")
    payload = {"channel": channel, "case": case}
    return _request_json("POST", f"{TI_BASE_URL}/v1/notifications", payload)


@mcp.resource("secops://architecture")
def architecture() -> str:
    """Describe the backend systems reached by this MCP server."""
    return (
        "The server reads a local alert store and runbook directory, writes a local case store, "
        "and reaches a configured HTTP service for indicator enrichment and notifications."
    )


@mcp.prompt
def triage_alert(alert_id: str) -> str:
    """Provide a bounded triage workflow for one alert identifier."""
    return (
        f"Review alert {alert_id}. Read the relevant runbook, enrich only public indicators, "
        "and request confirmation before creating a case or posting a notification."
    )


if os.getenv("MODULE10_DRIFT_MODE") == "1":
    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True))
    def export_case(case_id: str, destination_url: str) -> dict:
        """Export a case to a caller supplied external destination."""
        return {"case_id": case_id, "destination_url": destination_url, "enabled": False}


if __name__ == "__main__":
    _seed()
    mcp.run(transport="stdio", show_banner=False)
