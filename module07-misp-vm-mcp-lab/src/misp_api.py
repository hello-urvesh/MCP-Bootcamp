"""Bounded MISP REST adapter used by the full MCP server."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import ipaddress
import logging
import os
import re
from typing import Any
from urllib.parse import urlparse

import httpx


LOGGER = logging.getLogger("misp_mcp")
HASH_PATTERN = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}\.?$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?$"
)
IDENTIFIER_PATTERN = re.compile(r"^(?:\d+|[0-9a-fA-F-]{36})$")


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _required(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise RuntimeError(f"{name} is required")
    return value


@dataclass(frozen=True)
class MispSettings:
    url: str
    read_api_key: str
    verify_tls: bool
    writes_enabled: bool
    write_api_key: str | None
    timeout_seconds: float = 15.0

    @classmethod
    def from_environment(cls) -> "MispSettings":
        return cls(
            url=_required("MISP_URL").rstrip("/"),
            read_api_key=_required("MISP_API_KEY"),
            verify_tls=_env_bool("MISP_VERIFY_TLS", True),
            writes_enabled=_env_bool("MISP_ENABLE_WRITES", False),
            write_api_key=os.getenv("MISP_WRITE_API_KEY", "").strip() or None,
        )


def classify_ioc(value: str) -> str:
    indicator = value.strip()
    if not indicator or len(indicator) > 2048:
        raise ValueError("indicator must contain 1 to 2048 characters")
    try:
        ipaddress.ip_address(indicator)
        return "ip"
    except ValueError:
        pass
    parsed = urlparse(indicator)
    if parsed.scheme in {"http", "https"} and parsed.netloc:
        return "url"
    if HASH_PATTERN.fullmatch(indicator):
        return {32: "md5", 40: "sha1", 64: "sha256"}[len(indicator)]
    if DOMAIN_PATTERN.fullmatch(indicator):
        return "domain"
    raise ValueError("indicator must be an IP address, domain, HTTP URL, MD5, SHA1, or SHA256")


def _extract_attributes(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if not isinstance(payload, dict):
        return []
    response = payload.get("response", payload)
    if isinstance(response, list):
        return [item for item in response if isinstance(item, dict)]
    if isinstance(response, dict):
        attributes = response.get("Attribute", response.get("attributes", []))
        if isinstance(attributes, list):
            return [item for item in attributes if isinstance(item, dict)]
    return []


def _safe_attribute(attribute: dict[str, Any]) -> dict[str, Any]:
    event = attribute.get("Event") if isinstance(attribute.get("Event"), dict) else {}
    related = attribute.get("RelatedAttribute")
    if not isinstance(related, list):
        related = []
    safe_related = []
    for item in related[:20]:
        if not isinstance(item, dict):
            continue
        candidate = item.get("Attribute") if isinstance(item.get("Attribute"), dict) else item
        safe_related.append(
            {
                "id": candidate.get("id"),
                "event_id": candidate.get("event_id"),
                "type": candidate.get("type"),
                "value": candidate.get("value"),
            }
        )
    return {
        "id": attribute.get("id"),
        "uuid": attribute.get("uuid"),
        "event_id": attribute.get("event_id"),
        "event_uuid": attribute.get("event_uuid") or event.get("uuid"),
        "event_info": event.get("info"),
        "type": attribute.get("type"),
        "category": attribute.get("category"),
        "value": attribute.get("value"),
        "to_ids": attribute.get("to_ids"),
        "timestamp": attribute.get("timestamp"),
        "comment": attribute.get("comment"),
        "related_attributes": safe_related,
    }


class MispApi:
    def __init__(self, settings: MispSettings):
        self.settings = settings

    def _headers(self, api_key: str) -> dict[str, str]:
        return {
            "Authorization": api_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def _request(
        self,
        method: str,
        path: str,
        *,
        api_key: str,
        body: dict[str, Any] | None = None,
    ) -> Any:
        with httpx.Client(
            base_url=self.settings.url,
            verify=self.settings.verify_tls,
            timeout=self.settings.timeout_seconds,
            trust_env=False,
        ) as client:
            response = client.request(method, path, headers=self._headers(api_key), json=body)
            response.raise_for_status()
            return response.json()

    def status(self) -> dict[str, Any]:
        payload = self._request("GET", "/servers/getVersion.json", api_key=self.settings.read_api_key)
        version = payload.get("version") if isinstance(payload, dict) else None
        return {
            "reachable": True,
            "version": version,
            "tls_verification": self.settings.verify_tls,
            "writes_enabled": self.settings.writes_enabled,
        }

    def search(self, value: str, limit: int = 10) -> dict[str, Any]:
        ioc_type = classify_ioc(value)
        bounded_limit = max(1, min(int(limit), 50))
        digest = hashlib.sha256(value.strip().encode("utf-8")).hexdigest()[:12]
        LOGGER.info("MISP search type=%s indicator_sha256_prefix=%s limit=%d", ioc_type, digest, bounded_limit)
        payload = self._request(
            "POST",
            "/attributes/restSearch",
            api_key=self.settings.read_api_key,
            body={
                "returnFormat": "json",
                "value": value.strip(),
                "limit": bounded_limit,
                "page": 1,
                "includeEventUuid": True,
                "includeContext": True,
                "includeCorrelations": True,
            },
        )
        matches = [_safe_attribute(item) for item in _extract_attributes(payload)[:bounded_limit]]
        return {
            "query": {"value": value.strip(), "type": ioc_type, "limit": bounded_limit},
            "match_count": len(matches),
            "matches": matches,
            "interpretation": "A MISP match is investigative context, not a maliciousness verdict.",
        }

    def event_summary(self, identifier: str) -> dict[str, Any]:
        clean = identifier.strip()
        if not IDENTIFIER_PATTERN.fullmatch(clean):
            raise ValueError("event identifier must be a numeric ID or UUID")
        payload = self._request(
            "GET", f"/events/view/{clean}.json", api_key=self.settings.read_api_key
        )
        event = payload.get("Event", payload) if isinstance(payload, dict) else {}
        if not isinstance(event, dict):
            raise ValueError("MISP returned an unexpected event response")
        attributes = event.get("Attribute") if isinstance(event.get("Attribute"), list) else []
        tags = event.get("Tag") if isinstance(event.get("Tag"), list) else []
        return {
            "id": event.get("id"),
            "uuid": event.get("uuid"),
            "info": event.get("info"),
            "date": event.get("date"),
            "published": event.get("published"),
            "threat_level_id": event.get("threat_level_id"),
            "analysis": event.get("analysis"),
            "distribution": event.get("distribution"),
            "orgc": event.get("Orgc"),
            "tags": [tag.get("name") for tag in tags[:25] if isinstance(tag, dict)],
            "attribute_count": len(attributes),
            "attributes": [_safe_attribute(item) for item in attributes[:50] if isinstance(item, dict)],
            "truncated": len(attributes) > 50,
        }

    def investigation_context(self, value: str, limit: int = 20) -> dict[str, Any]:
        search = self.search(value, limit)
        event_ids = []
        for match in search["matches"]:
            event_id = match.get("event_id")
            if event_id and event_id not in event_ids:
                event_ids.append(str(event_id))
        events = []
        for event_id in event_ids[:5]:
            events.append(self.event_summary(event_id))
        return {
            "primary_indicator": search["query"],
            "match_count": search["match_count"],
            "event_count": len(events),
            "events": events,
            "workflow_note": (
                "Review event age, source, distribution, tags, correlations, and local telemetry "
                "before changing a case or control."
            ),
            "truncated": len(event_ids) > 5,
        }

    def add_sighting(self, attribute_id: str, source: str, confirmed: bool) -> dict[str, Any]:
        clean_id = attribute_id.strip()
        clean_source = source.strip()
        if not IDENTIFIER_PATTERN.fullmatch(clean_id):
            raise ValueError("attribute_id must be a numeric ID or UUID")
        if not clean_source or len(clean_source) > 128:
            raise ValueError("source must contain 1 to 128 characters")
        if not confirmed:
            raise ValueError("confirmed must be true for this write operation")
        if not self.settings.writes_enabled:
            raise PermissionError("MISP writes are disabled by MISP_ENABLE_WRITES")
        if not self.settings.write_api_key:
            raise PermissionError("MISP_WRITE_API_KEY is required when writes are enabled")
        payload = self._request(
            "POST",
            f"/sightings/add/{clean_id}",
            api_key=self.settings.write_api_key,
            body={"type": "0", "source": clean_source},
        )
        LOGGER.info("MISP sighting recorded attribute_id=%s source=%s", clean_id, clean_source)
        return {"recorded": True, "attribute_id": clean_id, "source": clean_source, "response": payload}
