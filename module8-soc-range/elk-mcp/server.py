from __future__ import annotations
import ipaddress, os
from typing import Any
from elasticsearch import Elasticsearch
from fastmcp import FastMCP

ES_URL = os.environ.get("ES_URL", "http://elasticsearch:9200")
SIEM_PATTERN = os.environ.get("SIEM_PATTERN", "siem-*")
es = Elasticsearch(ES_URL, request_timeout=30)
mcp = FastMCP("ELK SIEM MCP")

def _hits(resp):
    return [dict(h["_source"], _index=h["_index"]) for h in resp["hits"]["hits"]]

@mcp.tool
def list_indices() -> list[dict[str, Any]]:
    """List the SIEM log indices and their document counts. Read only."""
    out = []
    for name in sorted(es.indices.get(index=SIEM_PATTERN).keys()):
        c = es.count(index=name)["count"]
        out.append({"index": name, "documents": c})
    return out

@mcp.tool
def search_logs(index: str, query: str = "*", size: int = 20) -> dict[str, Any]:
    """Search one SIEM index with a Lucene query string. Read only, capped result size."""
    size = max(1, min(int(size), 100))
    resp = es.search(index=index, query={"query_string": {"query": query}}, size=size,
                     sort=[{"ts": {"order": "desc"}}])
    return {"index": index, "count": resp["hits"]["total"]["value"], "events": _hits(resp)}

@mcp.tool
def correlate_ioc(ioc: str, samples: int = 5) -> dict[str, Any]:
    """Correlate one indicator (IP, domain, or hash) across every SIEM index. Returns a hit
    verdict with per-index counts, affected hosts and users, first and last seen, and samples."""
    value = ioc.strip()
    if not value or len(value) > 512:
        raise ValueError("ioc must contain 1 through 512 characters")
    is_ip = True
    try:
        ipaddress.ip_address(value)
    except ValueError:
        is_ip = False
    field = "all_ips" if is_ip else None
    if field:
        query = {"term": {"all_ips": value}}
    else:
        query = {"multi_match": {"query": value, "fields": ["query", "url", "message", "process"]}}
    samples = max(0, min(int(samples), 20))
    resp = es.search(
        index=SIEM_PATTERN, query=query, size=samples,
        sort=[{"ts": {"order": "desc"}}],
        aggs={
            "by_index": {"terms": {"field": "_index", "size": 20}},
            "hosts": {"terms": {"field": "host", "size": 20}},
            "users": {"terms": {"field": "user", "size": 20}},
            "first_seen": {"min": {"field": "ts"}},
            "last_seen": {"max": {"field": "ts"}},
        },
    )
    total = resp["hits"]["total"]["value"]
    aggs = resp.get("aggregations", {})
    fmt = lambda a: a.get("value_as_string") or a.get("value")
    return {
        "ioc": value,
        "ioc_type": "ip" if is_ip else "term",
        "hit": total > 0,
        "total_hits": total,
        "per_index": {b["key"]: b["doc_count"] for b in aggs.get("by_index", {}).get("buckets", [])},
        "affected_hosts": [b["key"] for b in aggs.get("hosts", {}).get("buckets", [])],
        "affected_users": [b["key"] for b in aggs.get("users", {}).get("buckets", [])],
        "first_seen": fmt(aggs.get("first_seen", {})),
        "last_seen": fmt(aggs.get("last_seen", {})),
        "samples": _hits(resp),
    }

if __name__ == "__main__":
    mcp.run(transport="stdio", show_banner=False)
