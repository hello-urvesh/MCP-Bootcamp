from __future__ import annotations

import ipaddress
import json
import logging
import os
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Annotated, Any, Literal

from elasticsearch import (
    ApiError,
    AuthenticationException,
    AuthorizationException,
    Elasticsearch,
    NotFoundError,
    TransportError,
)
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from pydantic import BaseModel, Field, field_validator


DatasetName = Literal[
    "system.auth",
    "windows.sysmon",
    "network.firewall",
    "aws.cloudtrail",
    "nginx.access",
]
IndicatorType = Literal["ip", "username", "hostname", "sha256"]
IntervalName = Literal["1m", "5m", "15m", "1h", "6h", "1d"]

DATASETS: dict[str, dict[str, Any]] = {
    "system.auth": {
        "index": "logs-system.auth-lab",
        "description": "Linux SSH authentication and privileged command activity",
        "fields": [
            "@timestamp", "event.id", "event.action", "event.outcome",
            "host.name", "user.name", "source.ip", "source.port",
            "destination.ip", "destination.port", "process.name",
            "process.command_line", "message",
        ],
    },
    "windows.sysmon": {
        "index": "logs-windows.sysmon-lab",
        "description": "Windows process creation telemetry shaped like Sysmon",
        "fields": [
            "@timestamp", "event.id", "event.action", "host.name",
            "user.name", "process.parent.name", "process.name",
            "process.command_line", "file.hash.sha256", "message",
        ],
    },
    "network.firewall": {
        "index": "logs-network.firewall-lab",
        "description": "Firewall connection, allow, and deny activity",
        "fields": [
            "@timestamp", "event.id", "event.action", "event.outcome",
            "source.ip", "source.port", "destination.ip", "destination.port",
            "network.transport", "network.bytes", "rule.name", "message",
        ],
    },
    "aws.cloudtrail": {
        "index": "logs-aws.cloudtrail-lab",
        "description": "AWS control-plane and IAM activity shaped like CloudTrail",
        "fields": [
            "@timestamp", "event.id", "event.action", "event.outcome",
            "user.name", "source.ip", "cloud.account.id", "cloud.region",
            "aws.cloudtrail.event_name",
            "aws.cloudtrail.user_identity.type", "message",
        ],
    },
    "nginx.access": {
        "index": "logs-nginx.access-lab",
        "description": "Nginx-style web access activity",
        "fields": [
            "@timestamp", "event.id", "event.action", "event.outcome",
            "host.name", "source.ip", "client.ip", "destination.ip",
            "destination.port", "http.request.method",
            "http.response.status_code", "url.path", "url.original",
            "user_agent.original", "message",
        ],
    },
}

EXACT_FILTER_FIELDS = {
    "event.action", "event.outcome", "event.category", "event.dataset",
    "host.name", "user.name", "source.ip", "source.port", "client.ip",
    "destination.ip", "destination.port", "process.name",
    "process.parent.name", "file.hash.sha256", "http.request.method",
    "http.response.status_code", "url.path",
    "aws.cloudtrail.event_name", "aws.cloudtrail.user_identity.type",
}
CONTAINS_FILTER_FIELDS = {
    "message", "process.command_line", "url.original",
}
GROUP_BY_FIELDS = {
    "event.action", "event.outcome", "event.dataset", "host.name",
    "user.name", "source.ip", "destination.ip", "destination.port",
    "process.name", "process.parent.name", "http.response.status_code",
    "aws.cloudtrail.event_name",
}
INDICATOR_FIELDS: dict[str, list[str]] = {
    "ip": ["source.ip", "destination.ip", "client.ip"],
    "username": ["user.name"],
    "hostname": ["host.name"],
    "sha256": ["file.hash.sha256"],
}

INTERVAL_MINUTES: dict[str, int] = {
    "1m": 1,
    "5m": 5,
    "15m": 15,
    "1h": 60,
    "6h": 360,
    "1d": 1440,
}

MAX_FILTERS = 10
MAX_LOOKBACK_HOURS = 720
MAX_TIMELINE_BUCKETS = 240
MAX_SOURCE_CHARACTERS = 12_000

logger = logging.getLogger("elk_mcp")
logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logging.getLogger("elastic_transport.transport").setLevel(logging.ERROR)


@contextmanager
def elasticsearch_errors(operation: str) -> Iterator[None]:
    """Turn backend failures into actionable errors that reveal nothing."""
    try:
        yield
    except NotFoundError as error:
        logger.warning("backend_not_found operation=%s", operation)
        raise ToolError(
            "The requested index does not exist. Confirm the stack is "
            "running and seeded."
        ) from error
    except AuthenticationException as error:
        logger.error("backend_auth_failed operation=%s", operation)
        raise ToolError(
            "Elasticsearch rejected the credential. The API key is missing, "
            "malformed, or expired."
        ) from error
    except AuthorizationException as error:
        logger.error("backend_forbidden operation=%s", operation)
        raise ToolError(
            "The credential is valid but lacks the privileges this query "
            "requires."
        ) from error
    except ApiError as error:
        logger.warning(
            "backend_api_error operation=%s status=%s",
            operation,
            getattr(error, "status_code", "unknown"),
        )
        raise ToolError(
            "Elasticsearch rejected the query. Review the server log for the "
            "status code."
        ) from error
    except TransportError as error:
        logger.warning("backend_transport_error operation=%s", operation)
        raise ToolError("Elasticsearch is not reachable.") from error


class GuardedClient:
    """Routes every Elasticsearch call through the error guard."""

    def __init__(self, client: Elasticsearch) -> None:
        self._client = client

    def __getattr__(self, name: str) -> Any:
        attribute = getattr(self._client, name)
        if not callable(attribute):
            return attribute

        def guarded(*args: Any, **kwargs: Any) -> Any:
            with elasticsearch_errors(name):
                return attribute(*args, **kwargs)

        return guarded


def build_client() -> Elasticsearch:
    url = os.getenv("ELASTICSEARCH_URL", "http://127.0.0.1:9200")
    api_key = os.getenv("ELASTIC_API_KEY", "").strip()
    if not api_key:
        raise SystemExit("ELASTIC_API_KEY is required")
    if api_key.lower().startswith("apikey "):
        raise SystemExit(
            "ELASTIC_API_KEY must contain only the encoded value, "
            "without an ApiKey prefix"
        )
    return Elasticsearch(
        url,
        api_key=api_key,
        request_timeout=15,
        max_retries=1,
        retry_on_timeout=False,
    )


class _LazyElasticsearch:
    """Build the guarded client on first real use, so importing the module and
    listing tools never require a credential or a running cluster. The client is
    created the first time a tool actually queries Elasticsearch."""

    _client: Any = None

    def __getattr__(self, name: str) -> Any:
        if _LazyElasticsearch._client is None:
            _LazyElasticsearch._client = GuardedClient(build_client())
        return getattr(_LazyElasticsearch._client, name)


es: Any = _LazyElasticsearch()
mcp = FastMCP(
    name="ELK SIEM MCP",
    instructions=(
        "Read-only security analytics over five approved synthetic datasets. "
        "Prefer summaries before event retrieval and keep every conclusion "
        "tied to returned evidence."
    ),
    mask_error_details=True,
)
READ_ONLY = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": True,
}


class EventFilter(BaseModel):
    field: str = Field(description="Approved ECS-style field name")
    operator: Literal["equals", "contains", "exists"] = "equals"
    value: str | int | bool | None = None

    @field_validator("field")
    @classmethod
    def validate_field(cls, value: str) -> str:
        if value not in EXACT_FILTER_FIELDS | CONTAINS_FILTER_FIELDS:
            raise ValueError(f"field is not allowed: {value}")
        return value

    @field_validator("value")
    @classmethod
    def validate_value_size(
        cls,
        value: str | int | bool | None,
    ) -> str | int | bool | None:
        if isinstance(value, str) and len(value) > 256:
            raise ValueError("filter values are limited to 256 characters")
        return value


def index_for(dataset: str) -> str:
    return str(DATASETS[dataset]["index"])


def time_filter(lookback_hours: int) -> dict[str, Any]:
    if not 1 <= lookback_hours <= MAX_LOOKBACK_HOURS:
        raise ToolError(
            f"lookback_hours must be between 1 and {MAX_LOOKBACK_HOURS}"
        )
    return {
        "range": {
            "@timestamp": {
                "gte": f"now-{lookback_hours}h",
                "lte": "now",
            }
        }
    }


def compile_filters(filters: list[EventFilter]) -> list[dict[str, Any]]:
    if len(filters) > MAX_FILTERS:
        raise ToolError(f"a maximum of {MAX_FILTERS} filters is allowed")
    clauses: list[dict[str, Any]] = []
    for item in filters:
        if item.operator == "exists":
            clauses.append({"exists": {"field": item.field}})
        elif item.operator == "equals":
            if item.value is None or item.field not in EXACT_FILTER_FIELDS:
                raise ToolError(
                    f"invalid equals filter for {item.field}"
                )
            clauses.append({"term": {item.field: item.value}})
        else:
            if item.value is None or item.field not in CONTAINS_FILTER_FIELDS:
                raise ToolError(
                    f"invalid contains filter for {item.field}"
                )
            escaped = (
                str(item.value)
                .replace("\\", "\\\\")
                .replace("*", "\\*")
                .replace("?", "\\?")
            )
            clauses.append(
                {
                    "wildcard": {
                        item.field: {
                            "value": f"*{escaped}*",
                            "case_insensitive": True,
                        }
                    }
                }
            )
    return clauses


def compact_source(source: dict[str, Any]) -> dict[str, Any]:
    serialized = json.dumps(source, default=str)
    if len(serialized) <= MAX_SOURCE_CHARACTERS:
        return source
    return {
        "truncated": True,
        "reason": (
            f"event source exceeded the {MAX_SOURCE_CHARACTERS} "
            "character output limit"
        ),
        "preview": serialized[:MAX_SOURCE_CHARACTERS],
    }


@mcp.tool(annotations=READ_ONLY)
def list_datasets() -> dict[str, Any]:
    """List approved security datasets, descriptions, and document counts."""
    datasets: list[dict[str, Any]] = []
    for name, config in DATASETS.items():
        response = es.count(index=config["index"])
        datasets.append(
            {
                "dataset": name,
                "index": config["index"],
                "description": config["description"],
                "document_count": response["count"],
            }
        )
    logger.info("tool=list_datasets dataset_count=%s", len(datasets))
    return {"datasets": datasets}


@mcp.tool(annotations=READ_ONLY)
def describe_dataset(
    dataset: Annotated[
        DatasetName,
        Field(description="Approved dataset to describe."),
    ] = "system.auth",
) -> dict[str, Any]:
    """Describe approved fields and Elasticsearch types for one dataset."""
    config = DATASETS[dataset]
    fields = list(config["fields"])
    response = es.field_caps(
        index=config["index"],
        fields=",".join(fields),
    )
    resolved: list[dict[str, Any]] = []
    for field in fields:
        type_info = response.get("fields", {}).get(field, {})
        resolved.append(
            {
                "field": field,
                "types": sorted(type_info.keys()),
                "searchable": any(
                    details.get("searchable", False)
                    for details in type_info.values()
                ),
                "aggregatable": any(
                    details.get("aggregatable", False)
                    for details in type_info.values()
                ),
            }
        )
    logger.info("tool=describe_dataset dataset=%s", dataset)
    return {
        "dataset": dataset,
        "index": config["index"],
        "description": config["description"],
        "fields": resolved,
    }


@mcp.tool(annotations=READ_ONLY)
def search_events(
    dataset: Annotated[
        DatasetName,
        Field(description="Approved dataset to search."),
    ] = "system.auth",
    lookback_hours: Annotated[int, Field(ge=1, le=720)] = 24,
    filters: list[EventFilter] | None = None,
    size: Annotated[int, Field(ge=1, le=50)] = 20,
) -> dict[str, Any]:
    """Search a bounded recent timeline using approved structured filters."""
    active_filters = filters or []
    config = DATASETS[dataset]
    response = es.search(
        index=config["index"],
        size=size,
        query={
            "bool": {
                "filter": [
                    time_filter(lookback_hours),
                    *compile_filters(active_filters),
                ]
            }
        },
        source_includes=config["fields"],
        sort=[{"@timestamp": {"order": "desc"}}],
        timeout="5s",
        track_total_hits=True,
    )
    events = [
        {
            "_id": hit["_id"],
            "_source": compact_source(hit.get("_source", {})),
        }
        for hit in response["hits"]["hits"]
    ]
    logger.info(
        "tool=search_events dataset=%s lookback_hours=%s filters=%s size=%s",
        dataset, lookback_hours, len(active_filters), size,
    )
    return {
        "dataset": dataset,
        "lookback_hours": lookback_hours,
        "filters": [item.model_dump() for item in active_filters],
        "total_matches": response["hits"]["total"]["value"],
        "returned": len(events),
        "events": events,
    }


@mcp.tool(annotations=READ_ONLY)
def summarize_events(
    dataset: Annotated[
        DatasetName,
        Field(description="Approved dataset to summarize."),
    ] = "system.auth",
    group_by: Annotated[
        str,
        Field(description="Approved field used to group matching events."),
    ] = "source.ip",
    lookback_hours: Annotated[int, Field(ge=1, le=720)] = 24,
    filters: list[EventFilter] | None = None,
    bucket_limit: Annotated[int, Field(ge=1, le=25)] = 10,
) -> dict[str, Any]:
    """Group recent events by one approved aggregatable field."""
    if group_by not in GROUP_BY_FIELDS:
        raise ToolError(f"group_by field is not allowed: {group_by}")
    active_filters = filters or []
    response = es.search(
        index=index_for(dataset),
        size=0,
        query={
            "bool": {
                "filter": [
                    time_filter(lookback_hours),
                    *compile_filters(active_filters),
                ]
            }
        },
        aggs={
            "groups": {
                "terms": {
                    "field": group_by,
                    "size": bucket_limit,
                    "shard_size": min(bucket_limit * 2, 50),
                }
            }
        },
        timeout="5s",
        track_total_hits=True,
    )
    buckets = [
        {"key": bucket["key"], "count": bucket["doc_count"]}
        for bucket in response["aggregations"]["groups"]["buckets"]
    ]
    logger.info(
        "tool=summarize_events dataset=%s group_by=%s lookback_hours=%s",
        dataset, group_by, lookback_hours,
    )
    return {
        "dataset": dataset,
        "lookback_hours": lookback_hours,
        "group_by": group_by,
        "total_matches": response["hits"]["total"]["value"],
        "buckets": buckets,
    }


@mcp.tool(annotations=READ_ONLY)
def get_event_by_id(
    event_id: Annotated[str, Field(min_length=1, max_length=128)],
    dataset: Annotated[
        DatasetName,
        Field(description="Approved dataset containing the event."),
    ] = "system.auth",
) -> dict[str, Any]:
    """Retrieve one exact event by its ECS event.id value."""
    config = DATASETS[dataset]
    response = es.search(
        index=config["index"],
        size=1,
        query={"term": {"event.id": event_id}},
        source_includes=config["fields"],
        timeout="5s",
    )
    hits = response["hits"]["hits"]
    logger.info(
        "tool=get_event_by_id dataset=%s found=%s",
        dataset, bool(hits),
    )
    if not hits:
        return {
            "dataset": dataset,
            "event_id": event_id,
            "found": False,
        }
    return {
        "dataset": dataset,
        "event_id": event_id,
        "found": True,
        "event": compact_source(hits[0].get("_source", {})),
    }


@mcp.tool(annotations=READ_ONLY)
def correlate_indicator(
    value: Annotated[str, Field(min_length=1, max_length=256)],
    indicator_type: Annotated[
        IndicatorType,
        Field(description="Type of indicator supplied in value."),
    ] = "ip",
    lookback_hours: Annotated[int, Field(ge=1, le=720)] = 24,
    datasets: list[DatasetName] | None = None,
    sample_size_per_dataset: Annotated[int, Field(ge=1, le=10)] = 3,
) -> dict[str, Any]:
    """Pivot one approved indicator type across approved datasets."""
    if indicator_type == "ip":
        try:
            ipaddress.ip_address(value)
        except ValueError as error:
            raise ToolError(
                "value must be a valid IPv4 or IPv6 address"
            ) from error
    if indicator_type == "sha256":
        value = value.lower()
        if len(value) != 64 or any(
            character not in "0123456789abcdef"
            for character in value
        ):
            raise ToolError(
                "sha256 must contain exactly 64 hexadecimal characters"
            )

    selected = list(dict.fromkeys(datasets or list(DATASETS.keys())))
    if len(selected) > len(DATASETS):
        raise ToolError("too many datasets requested")

    should_clauses = [
        {"term": {field: value}}
        for field in INDICATOR_FIELDS[indicator_type]
    ]
    results: list[dict[str, Any]] = []
    for dataset in selected:
        config = DATASETS[dataset]
        response = es.search(
            index=config["index"],
            size=sample_size_per_dataset,
            query={
                "bool": {
                    "filter": [time_filter(lookback_hours)],
                    "should": should_clauses,
                    "minimum_should_match": 1,
                }
            },
            source_includes=config["fields"],
            sort=[{"@timestamp": {"order": "desc"}}],
            timeout="5s",
            track_total_hits=True,
        )
        hits = response["hits"]["hits"]
        results.append(
            {
                "dataset": dataset,
                "match_count": response["hits"]["total"]["value"],
                "samples": [
                    compact_source(hit.get("_source", {}))
                    for hit in hits
                ],
            }
        )

    logger.info(
        "tool=correlate_indicator type=%s datasets=%s lookback_hours=%s",
        indicator_type, len(selected), lookback_hours,
    )
    return {
        "indicator_type": indicator_type,
        "value": value,
        "lookback_hours": lookback_hours,
        "results": results,
    }


@mcp.tool(annotations=READ_ONLY)
def timeline_histogram(
    dataset: Annotated[
        DatasetName,
        Field(description="Approved dataset to bucket over time."),
    ] = "network.firewall",
    interval: Annotated[
        IntervalName,
        Field(description="Fixed bucket width for the histogram."),
    ] = "15m",
    lookback_hours: Annotated[int, Field(ge=1, le=720)] = 24,
    filters: list[EventFilter] | None = None,
) -> dict[str, Any]:
    """Bucket matching events over time to expose bursts and periodicity."""
    projected_buckets = (lookback_hours * 60) // INTERVAL_MINUTES[interval]
    if projected_buckets > MAX_TIMELINE_BUCKETS:
        raise ToolError(
            f"{interval} buckets across {lookback_hours}h would exceed "
            f"{MAX_TIMELINE_BUCKETS} buckets, widen the interval or "
            "shorten the lookback"
        )
    active_filters = filters or []
    response = es.search(
        index=index_for(dataset),
        size=0,
        query={
            "bool": {
                "filter": [
                    time_filter(lookback_hours),
                    *compile_filters(active_filters),
                ]
            }
        },
        aggs={
            "timeline": {
                "date_histogram": {
                    "field": "@timestamp",
                    "fixed_interval": interval,
                    "min_doc_count": 1,
                }
            }
        },
        timeout="5s",
        track_total_hits=True,
    )
    buckets = [
        {"start": bucket["key_as_string"], "count": bucket["doc_count"]}
        for bucket in response["aggregations"]["timeline"]["buckets"]
    ]
    logger.info(
        "tool=timeline_histogram dataset=%s interval=%s lookback_hours=%s",
        dataset, interval, lookback_hours,
    )
    return {
        "dataset": dataset,
        "interval": interval,
        "lookback_hours": lookback_hours,
        "total_matches": response["hits"]["total"]["value"],
        "buckets": buckets,
    }


def run() -> None:
    transport = os.getenv("MCP_TRANSPORT", "stdio").lower()
    if transport in {"http", "streamable-http"}:
        mcp.run(
            transport="http",
            host=os.getenv("MCP_HOST", "127.0.0.1"),
            port=int(os.getenv("MCP_PORT", "8000")),
            path="/mcp",
            show_banner=False,
        )
    else:
        mcp.run(show_banner=False)


if __name__ == "__main__":
    run()
