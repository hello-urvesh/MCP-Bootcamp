from __future__ import annotations

import asyncio
import base64
import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from fastmcp import Client

ROOT = Path(__file__).resolve().parents[1]
ISSUER = "http://127.0.0.1:9000"
AUDIENCE = "http://127.0.0.1:8000/mcp"
JWKS_PATH = "/.well-known/jwks.json"
SERVER_URL = "http://127.0.0.1:8000/mcp"
KID = "lab-signing-key-1"

private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public_numbers = private_key.public_key().public_numbers()


def b64url_uint(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


JWKS = {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": KID,
                  "n": b64url_uint(public_numbers.n), "e": b64url_uint(public_numbers.e)}]}

pem = private_key.private_bytes(serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def mint(scopes: list[str], audience: str = AUDIENCE, expired: bool = False) -> str:
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": audience, "sub": "analyst@example.invalid",
              "iat": now, "exp": now - 60 if expired else now + 300, "scope": " ".join(scopes)}
    return jwt.encode(claims, pem, algorithm="RS256", headers={"kid": KID})


class JwksHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == JWKS_PATH:
            body = json.dumps(JWKS).encode("utf-8")
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        else:
            self.send_response(404); self.end_headers()

    def log_message(self, *args):
        pass


def start_jwks() -> HTTPServer:
    httpd = HTTPServer(("127.0.0.1", 9000), JwksHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def wait_for(process):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("Production server stopped early")
        try:
            r = httpx.get(SERVER_URL, timeout=0.5, trust_env=False)
            if r.status_code in {400, 401, 405, 406}:
                return
        except httpx.HTTPError:
            time.sleep(0.2)
    raise RuntimeError("Production server not ready in 20s")


async def checks():
    reader = mint(["cases:read"])
    analyst = mint(["cases:read", "cases:write"])
    wrong_aud = mint(["cases:read"], audience="http://evil.example/mcp")
    expired = mint(["cases:read"], expired=True)

    # valid reader connects and lists tools
    async with Client(SERVER_URL, auth=reader) as c:
        names = {t.name for t in await c.list_tools()}
        assert names == {"list_cases", "read_case_artifact", "add_case_note"}, names
        denied = await c.call_tool("add_case_note",
            {"case_id": "IR-2026-001", "note": "must be denied"}, raise_on_error=False)
        assert denied.is_error, "reader write should be denied"
        ok = await c.call_tool("list_cases", {})
        assert not ok.is_error

    # analyst can write
    async with Client(SERVER_URL, auth=analyst) as c:
        ok = await c.call_tool("add_case_note", {"case_id": "IR-2026-001", "note": "jwt scope ok"})
        assert not ok.is_error

    # wrong audience rejected at connect
    try:
        async with Client(SERVER_URL, auth=wrong_aud) as c:
            await c.list_tools()
        raise AssertionError("wrong audience should be rejected")
    except Exception as e:
        assert "wrong audience should be rejected" not in str(e)

    # expired token rejected
    try:
        async with Client(SERVER_URL, auth=expired) as c:
            await c.list_tools()
        raise AssertionError("expired token should be rejected")
    except Exception as e:
        assert "expired token should be rejected" not in str(e)

    # no token rejected
    r = httpx.post(SERVER_URL, timeout=2, trust_env=False,
        headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r.status_code == 401, r.status_code


def main():
    for n in ("ALL_PROXY","HTTP_PROXY","HTTPS_PROXY","all_proxy","http_proxy","https_proxy"):
        os.environ.pop(n, None)
    os.environ["NO_PROXY"] = "127.0.0.1,localhost"; os.environ["no_proxy"] = "127.0.0.1,localhost"
    start_jwks()
    # confirm JWKS reachable
    assert httpx.get(ISSUER + JWKS_PATH, timeout=2, trust_env=False).status_code == 200
    env = os.environ.copy()
    env.update({"MCP_HOST": "127.0.0.1", "MCP_PORT": "8000",
                "MCP_JWKS_URI": ISSUER + JWKS_PATH, "MCP_ISSUER": ISSUER, "MCP_AUDIENCE": AUDIENCE})
    proc = subprocess.Popen([sys.executable, str(ROOT / "src" / "production_server.py")],
        cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        wait_for(proc)
        asyncio.run(checks())
        print("JWT/JWKS production verification smoke test passed")
    finally:
        proc.terminate()
        try: proc.wait(timeout=5)
        except subprocess.TimeoutExpired: proc.kill(); proc.wait(timeout=5)


if __name__ == "__main__":
    main()
