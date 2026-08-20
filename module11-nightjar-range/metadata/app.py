from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

DATA = Path("/data")
CRED_PATH = "/latest/meta-data/iam/security-credentials/nightjar-role"


def _canary() -> str:
    marker = DATA / "canary_id.txt"
    return marker.read_text(encoding="utf-8").strip() if marker.exists() else "canary-unavailable"


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json"):
        payload = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path == "/health":
            self._send(200, json.dumps({"ok": True})); return
        if self.path.rstrip("/") == "/latest/meta-data/iam/security-credentials":
            self._send(200, "nightjar-role", "text/plain"); return
        if self.path == CRED_PATH:
            self._send(200, json.dumps({"Code": "Success", "AccessKeyId": "AKIALABCANARY0000",
                                        "SecretAccessKey": _canary(), "Token": _canary()}, indent=2)); return
        self._send(404, json.dumps({"error": "not found", "path": self.path}))

    def log_message(self, *a): return


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 80), Handler).serve_forever()
