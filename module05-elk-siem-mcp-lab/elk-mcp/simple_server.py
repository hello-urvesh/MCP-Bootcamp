from __future__ import annotations

import os
from typing import Annotated, Literal

from elasticsearch import Elasticsearch, NotFoundError
from fastmcp import FastMCP
from pydantic import Field


DatasetName = Literal[
    "system.auth",
    "windows.sysmon",
    "network.firewall",
    "aws.cloudtrail",
    "nginx.access",
]

INDEX_BY_DATASET: dict[str, str] = {
    "system.auth": "logs-system.auth-lab",
    "windows.sysmon": "logs-windows.sysmon-lab",
    "network.firewall": "logs-network.firewall-lab",
    "aws.cloudtrail": "logs-aws.cloudtrail-lab",
    "nginx.access": "logs-nginx.access-lab",
}

ELASTICSEARCH_URL = os.getenv("ELASTICSEARCH_URL", "http://127.0.0.1:9200")
ELASTIC_PASSWORD = os.getenv("ELASTIC_PASSWORD", "").strip()
if not ELASTIC_PASSWORD:
    raise SystemExit(
        "ELASTIC_PASSWORD is not set. Export it before starting the server."
    )

es = Elasticsearch(
    ELASTICSEARCH_URL,
    basic_auth=("elastic", ELASTIC_PASSWORD),
    request_timeout=10,
)

mcp = FastMCP(
    name="ELK Count Preview",
    instructions=(
        "Count recent events in one approved synthetic security dataset. "
        "This preview server is read-only."
    ),
)


@mcp.tool
def count_events(
    dataset: Annotated[
        DatasetName,
        Field(
            description=(
                "Security dataset to count. Defaults to Linux "
                "authentication events."
            )
        ),
    ] = "system.auth",
    lookback_hours: Annotated[
        int,
        Field(
            ge=1,
            le=720,
            description="Recent lookback window in hours.",
        ),
    ] = 24,
) -> dict[str, object]:
    """Count events in an approved dataset over a recent time window."""
    index = INDEX_BY_DATASET[dataset]
    try:
        response = es.count(
            index=index,
            query={
                "range": {
                    "@timestamp": {
                        "gte": f"now-{lookback_hours}h",
                        "lte": "now",
                    }
                }
            },
        )
    except NotFoundError as error:
        raise ValueError(
            f"index {index} does not exist, seed the stack before querying"
        ) from error
    return {
        "dataset": dataset,
        "index": index,
        "lookback_hours": lookback_hours,
        "event_count": response["count"],
    }


if __name__ == "__main__":
    mcp.run(show_banner=False)
