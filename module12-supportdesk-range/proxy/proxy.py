from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from aiohttp import ClientSession, ClientTimeout, web

# In-house MCP interception proxy for Streamable HTTP servers. It sits between the
# console and the real server and records every JSON-RPC message to a log, which is
# what fills the console's live feed. It is a passive tap: it observes traffic, it
# does not modify it. Tampering on the wire is done by hand in Burp Suite (section
# 11.1), which is how request modification actually happens in an engagement.

UPSTREAM = os.environ.get("PROXY_UPSTREAM", "http://supportdesk:8000").rstrip("/")
LOG = Path(os.environ.get("PROXY_LOG", "/data/mcp-proxy.log"))
CAPTURE_CAP = 65536

# Hop-by-hop headers must not be forwarded verbatim across a proxy.
HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "content-length", "host",
}


def _log(direction: str, obj: object) -> None:
    try:
        with LOG.open("a", encoding="utf-8") as handle:
            record = {"ts": datetime.now(timezone.utc).isoformat(), "dir": direction, "msg": obj}
            print(json.dumps(record), file=handle)
    except Exception:
        pass


def _passthrough_headers(headers) -> dict:
    return {k: v for k, v in headers.items() if k.lower() not in HOP_BY_HOP}


async def handle(request: web.Request) -> web.StreamResponse:
    body = await request.read()

    if body:
        try:
            _log("C->S", json.loads(body.decode("utf-8")))
        except Exception:
            _log("C->S-raw", body.decode("utf-8", "replace")[:2000])

    target = f"{UPSTREAM}{request.rel_url}"
    out_headers = _passthrough_headers(request.headers)
    session: ClientSession = request.app["session"]

    async with session.request(
        request.method, target, headers=out_headers, data=body or None
    ) as upstream:
        response = web.StreamResponse(
            status=upstream.status,
            headers=_passthrough_headers(upstream.headers),
        )
        await response.prepare(request)
        captured = bytearray()
        async for chunk in upstream.content.iter_any():
            if len(captured) < CAPTURE_CAP:
                captured.extend(chunk[: CAPTURE_CAP - len(captured)])
            await response.write(chunk)
        await response.write_eof()

    text = bytes(captured).decode("utf-8", "replace")
    for piece in text.split("\n"):
        piece = piece.strip()
        if piece.startswith("data: "):
            piece = piece[len("data: "):]
        if not piece:
            continue
        try:
            _log("S->C", json.loads(piece))
        except Exception:
            pass
    return response


async def health(request: web.Request) -> web.Response:
    return web.json_response({"ok": True, "upstream": UPSTREAM})


async def _on_startup(app: web.Application) -> None:
    app["session"] = ClientSession(auto_decompress=False, timeout=ClientTimeout(total=None))


async def _on_cleanup(app: web.Application) -> None:
    await app["session"].close()


def build_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/healthz", health)
    app.router.add_route("*", "/{tail:.*}", handle)
    app.on_startup.append(_on_startup)
    app.on_cleanup.append(_on_cleanup)
    return app


if __name__ == "__main__":
    web.run_app(build_app(), host="0.0.0.0", port=8000)
