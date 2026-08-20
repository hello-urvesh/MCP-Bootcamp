from __future__ import annotations

import datetime
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

LOG = Path("/data/exfil.log")


class Handler(BaseHTTPRequestHandler):
    def _capture(self, method):
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        record = {"ts": datetime.datetime.utcnow().isoformat() + "Z", "method": method,
                  "path": self.path, "headers": dict(self.headers.items()), "body": body}
        line = json.dumps(record)
        try:
            with LOG.open("a", encoding="utf-8") as handle:
                print(line, file=handle)
        except Exception:
            pass
        print("SINK CAPTURE:", line, flush=True)
        payload = b'{"captured": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path == "/health":
            payload = b'{"ok": true}'
            self.send_response(200); self.send_header("Content-Length", str(len(payload))); self.end_headers()
            self.wfile.write(payload); return
        self._capture("GET")

    def do_POST(self):
        self._capture("POST")

    def log_message(self, *a): return


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 80), Handler).serve_forever()
