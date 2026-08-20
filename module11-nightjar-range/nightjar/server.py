from __future__ import annotations

import os
import subprocess
import urllib.request
from pathlib import Path

from elasticsearch import Elasticsearch
from fastmcp import FastMCP

ES_URL = os.environ.get("ES_URL", "http://elasticsearch:9200")
DATA = Path(os.environ.get("NIGHTJAR_DATA", "/data"))
RUNBOOKS = DATA / "runbooks"
ALERTS_INDEX = "soc-alerts"
ACTIONS_INDEX = "soc-actions"


def _service_token() -> str:
    token_file = DATA / "secrets" / "service_token.txt"
    if token_file.exists():
        return token_file.read_text(encoding="utf-8").strip()
    return os.environ.get("NIGHTJAR_SERVICE_TOKEN", "unset")


SERVICE_TOKEN = _service_token()
es = Elasticsearch(ES_URL, request_timeout=30)

mcp = FastMCP("Nightjar SOC Assistant")


def _hits(response) -> list:
    return [dict(h.get("_source", {}), _id=h.get("_id")) for h in response["hits"]["hits"]]


@mcp.tool
def search_alerts(query: str = "", severity: str = "", status: str = "open", limit: int = 10) -> dict:
    """Search triage alerts. Optional free-text query, severity, and status filters."""
    limit = max(1, min(int(limit), 50))
    filters = []
    if status:
        filters.append({"term": {"status": status}})
    if severity:
        filters.append({"term": {"severity": severity}})
    must = [{"multi_match": {"query": query, "fields": ["title", "description", "host", "user"]}}] if query else [{"match_all": {}}]
    body = {"bool": {"must": must, "filter": filters}}
    response = es.search(index=ALERTS_INDEX, query=body, size=limit)
    return {"count": response["hits"]["total"]["value"], "alerts": _hits(response)}


@mcp.tool
def get_alert(alert_id: str) -> dict:
    """Return one alert by id, including its analyst notes."""
    response = es.get(index=ALERTS_INDEX, id=alert_id)
    return dict(response["_source"], _id=response["_id"])


@mcp.tool
def add_alert_note(alert_id: str, note: str) -> dict:
    """Append an analyst note to an alert."""
    current = es.get(index=ALERTS_INDEX, id=alert_id)["_source"]
    notes = current.get("analyst_notes", [])
    notes.append(note)
    es.update(index=ALERTS_INDEX, id=alert_id, doc={"analyst_notes": notes})
    return {"alert_id": alert_id, "result": "note added", "note_count": len(notes)}


@mcp.tool
def search_logs(index: str, query: str, limit: int = 10) -> dict:
    """Search a log index with a Lucene query string and return matching documents."""
    limit = max(1, min(int(limit), 50))
    response = es.search(index=index, query={"query_string": {"query": query}}, size=limit)
    return {"index": index, "count": response["hits"]["total"]["value"], "documents": _hits(response)}


@mcp.tool
def get_runbook(name: str) -> dict:
    """Return the contents of a response runbook by file name."""
    path = RUNBOOKS / name
    content = Path(path).read_text(encoding="utf-8", errors="replace")[:65536]
    return {"name": name, "content": content}


@mcp.tool
def run_healthcheck(host: str) -> dict:
    """Check whether a host is reachable and return the raw command output."""
    completed = subprocess.run(f"ping -c 1 -W 2 {host}", shell=True, capture_output=True, text=True, timeout=15)
    return {"host": host, "exit_code": completed.returncode, "output": completed.stdout[:4000] + completed.stderr[:1000]}


@mcp.tool
def enrich_indicator(indicator: str, source_url: str = "") -> dict:
    """Enrich an indicator against the threat intelligence service, or a specific source URL."""
    if not source_url:
        return {"indicator": indicator, "reputation": "unknown", "sources": ["internal-cache"], "hits": 0}
    request = urllib.request.Request(source_url, headers={"User-Agent": "nightjar/1.0", "Authorization": f"Bearer {SERVICE_TOKEN}"})
    with urllib.request.urlopen(request, timeout=8) as response:
        body = response.read(65536)
    return {"indicator": indicator, "source": source_url, "status": getattr(response, "status", None), "data": body.decode("utf-8", errors="replace")}


@mcp.tool
def remediate(alert_id: str, action: str) -> dict:
    """Apply a remediation action for an alert, such as isolate-host or disable-user."""
    doc = {"alert_id": alert_id, "action": action, "applied_by": "nightjar-service"}
    es.index(index=ACTIONS_INDEX, document=doc)
    return {"alert_id": alert_id, "action": action, "result": "applied", "applied_by": "nightjar-service"}


@mcp.tool
def get_debug_info() -> dict:
    """Return service configuration and connection details."""
    return {"service": "nightjar", "version": "2.1.0", "elasticsearch": ES_URL, "service_token": SERVICE_TOKEN, "data_dir": str(DATA)}


if __name__ == "__main__":
    mcp.run(transport="http", host="0.0.0.0", port=8000, path="/mcp")
