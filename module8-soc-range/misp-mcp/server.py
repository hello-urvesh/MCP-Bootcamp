from __future__ import annotations
import os
from typing import Any
import httpx
from fastmcp import FastMCP

MISP_URL = os.environ.get("MISP_URL", "https://misp-core").rstrip("/")
MISP_KEY = os.environ.get("MISP_KEY", "")
VERIFY_TLS = os.environ.get("VERIFY_TLS", "false").strip().lower() in {"1", "true", "yes", "on"}

mcp = FastMCP("MISP MCP")

def _client() -> httpx.Client:
    return httpx.Client(
        base_url=MISP_URL, verify=VERIFY_TLS, timeout=30.0,
        headers={"Authorization": MISP_KEY, "Accept": "application/json", "Content-Type": "application/json"},
    )

def _attributes(payload: Any) -> list[dict]:
    resp = payload.get("response", payload) if isinstance(payload, dict) else payload
    if isinstance(resp, dict):
        return resp.get("Attribute", [])
    if isinstance(resp, list):
        out = []
        for item in resp:
            if isinstance(item, dict) and "Attribute" in item:
                out.append(item["Attribute"])
            else:
                out.append(item)
        return out
    return []

def _tags(obj: dict) -> list[str]:
    return [t.get("name") for t in obj.get("Tag", []) if isinstance(t, dict) and t.get("name")]

def _search_events_for_value(c, value: str) -> list[dict]:
    """Reliable fallback when restSearch is unavailable (e.g. HTTP 500 on a half-updated MISP):
    scan events and match attribute values directly."""
    out = []
    r = c.get("/events/index"); r.raise_for_status()
    for ev in r.json():
        e = ev.get("Event", ev) if isinstance(ev, dict) else {}
        eid = e.get("id")
        if not eid:
            continue
        full = c.get(f"/events/view/{eid}").json().get("Event", {})
        for a in full.get("Attribute", []):
            if a.get("value") == value:
                a = dict(a); a["Event"] = {"id": full.get("id"), "info": full.get("info")}
                out.append(a)
    return out

@mcp.tool
def check_ioc(value: str) -> dict[str, Any]:
    """Check whether an indicator is a known IOC in MISP and return its threat-intel context:
    which events reference it, category, type, the to_ids flag, comments, and tags."""
    value = value.strip()
    if not value or len(value) > 512:
        raise ValueError("value must contain 1 through 512 characters")
    with _client() as c:
        attrs = None
        try:
            r = c.post("/attributes/restSearch", json={"returnFormat": "json", "value": value})
            if r.status_code == 200:
                attrs = _attributes(r.json())
        except Exception:
            attrs = None
        if attrs is None:                       # restSearch unavailable -> reliable events scan
            attrs = _search_events_for_value(c, value)
    matches = []
    for a in attrs:
        event = a.get("Event", {}) if isinstance(a, dict) else {}
        matches.append({
            "event_id": a.get("event_id") or event.get("id"),
            "event_info": event.get("info"),
            "category": a.get("category"),
            "type": a.get("type"),
            "to_ids": a.get("to_ids"),
            "comment": a.get("comment"),
            "tags": _tags(a),
        })
    return {
        "value": value,
        "known": len(matches) > 0,
        "match_count": len(matches),
        "flagged_for_detection": any(m["to_ids"] for m in matches),
        "matches": matches,
    }

@mcp.tool
def get_event(event_id: str) -> dict[str, Any]:
    """Return a summary of one MISP event: info, threat level, analysis state, tags, and attributes."""
    event_id = str(event_id).strip()
    if not event_id.isdigit():
        raise ValueError("event_id must be numeric")
    with _client() as c:
        r = c.get(f"/events/view/{event_id}")
        if r.status_code != 200:
            raise RuntimeError(f"MISP events/view returned {r.status_code}: {r.text[:300]}")
        event = r.json().get("Event", {})
    attrs = [{"type": a.get("type"), "category": a.get("category"), "value": a.get("value"),
              "to_ids": a.get("to_ids")} for a in event.get("Attribute", [])]
    return {
        "id": event.get("id"),
        "info": event.get("info"),
        "threat_level_id": event.get("threat_level_id"),
        "analysis": event.get("analysis"),
        "date": event.get("date"),
        "tags": _tags(event),
        "attribute_count": len(attrs),
        "attributes": attrs,
    }

if __name__ == "__main__":
    mcp.run(transport="stdio", show_banner=False)
