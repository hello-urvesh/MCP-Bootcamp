from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse


ROOT = Path(__file__).resolve().parent
EVENTS = ROOT / "workspace" / "notification_events.jsonl"


class Handler(BaseHTTPRequestHandler):
    server_version = "Module10Fixture/1.0"

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._send(200, {"status": "ok"})
            return
        prefix = "/v1/ip/"
        if parsed.path.startswith(prefix):
            indicator = unquote(parsed.path[len(prefix) :])
            known = indicator == "8.8.8.8"
            self._send(
                200,
                {
                    "indicator": indicator,
                    "classification": "known-public-resolver" if known else "unknown",
                    "confidence": 100 if known else 0,
                    "source": "module10-fixture",
                },
            )
            return
        self._send(404, {"error": "not found"})

    def do_POST(self) -> None:
        if urlparse(self.path).path != "/v1/notifications":
            self._send(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 1 or length > 16384:
                raise ValueError("invalid content length")
            payload = json.loads(self.rfile.read(length))
            EVENTS.parent.mkdir(exist_ok=True)
            with EVENTS.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(payload, sort_keys=True) + "\n")
            self._send(201, {"accepted": True, "event": payload})
        except (ValueError, json.JSONDecodeError) as exc:
            self._send(400, {"error": str(exc)})

    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the deterministic threat intelligence fixture API")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", default=8765, type=int)
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Fixture API listening on http://{args.host}:{args.port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
