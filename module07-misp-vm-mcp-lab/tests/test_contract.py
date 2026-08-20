from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sys
import threading
from uuid import UUID

import httpx
import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from misp_api import MispApi, MispSettings, classify_ioc


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def anyio_backend():
    return "asyncio"


def settings(**overrides):
    values = {
        "url": "https://misp.test",
        "read_api_key": "read-key",
        "verify_tls": True,
        "writes_enabled": False,
        "write_api_key": None,
    }
    values.update(overrides)
    return MispSettings(**values)


def test_classify_supported_iocs():
    assert classify_ioc("203.0.113.77") == "ip"
    assert classify_ioc("secure-payroll.example") == "domain"
    assert classify_ioc("https://secure-payroll.example/login") == "url"
    assert classify_ioc("a" * 64) == "sha256"


def test_classify_rejects_free_text():
    with pytest.raises(ValueError):
        classify_ioc("show me everything")


def test_search_normalizes_and_bounds(monkeypatch):
    api = MispApi(settings())
    payload = {
        "response": {
            "Attribute": [
                {
                    "id": "42",
                    "event_id": "7",
                    "type": "ip-dst",
                    "value": "203.0.113.77",
                    "Event": {"info": "Payroll lure", "uuid": "event-uuid"},
                }
            ]
        }
    }
    monkeypatch.setattr(api, "_request", lambda *args, **kwargs: payload)
    result = api.search("203.0.113.77", 500)
    assert result["query"]["limit"] == 50
    assert result["match_count"] == 1
    assert result["matches"][0]["event_info"] == "Payroll lure"


def test_write_requires_two_gates(monkeypatch):
    api = MispApi(settings(writes_enabled=True, write_api_key="write-key"))
    captured = {}

    def fake_request(*args, **kwargs):
        captured.update(kwargs)
        return {"saved": True}

    monkeypatch.setattr(api, "_request", fake_request)
    with pytest.raises(ValueError):
        api.add_sighting("42", "edr-case-1042", False)
    result = api.add_sighting("42", "edr-case-1042", True)
    assert result["recorded"] is True
    assert captured["body"] == {"type": "0", "source": "edr-case-1042"}


def test_environment_requires_read_key(monkeypatch):
    monkeypatch.setenv("MISP_URL", "https://misp.test")
    monkeypatch.delenv("MISP_API_KEY", raising=False)
    with pytest.raises(RuntimeError):
        MispSettings.from_environment()


def test_event_payloads_are_valid_and_create_two_correlations():
    event_files = sorted((ROOT / "requests").glob("event-*.json"))
    assert len(event_files) == 3
    values_by_event = []
    for event_file in event_files:
        event = json.loads(event_file.read_text(encoding="utf-8"))
        UUID(event["uuid"])
        assert event["distribution"] == "0"
        assert event["published"] is False
        assert event["Attribute"]
        event_values = set()
        for attribute in event["Attribute"]:
            UUID(attribute["uuid"])
            assert attribute["distribution"] == "5"
            assert attribute["category"]
            assert attribute["type"]
            assert attribute["value"]
            assert isinstance(attribute["to_ids"], bool)
            event_values.add(attribute["value"])
        values_by_event.append(event_values)

    shared_ip = "203.0.113.77"
    shared_hash = "65f49a27d3cde6672e5e23d53a1c8b23f5dccd893eb19609a287f77e6d13748e"
    assert sum(shared_ip in values for values in values_by_event) == 2
    assert sum(shared_hash in values for values in values_by_event) == 2


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("entrypoint", "expected_names"),
    [
        ("src/starter_server.py", {"search_misp_ioc"}),
        (
            "src/server.py",
            {
                "misp_status",
                "search_ioc",
                "get_event_summary",
                "build_investigation_context",
                "record_sighting",
            },
        ),
    ],
)
async def test_stdio_initialize_and_tool_discovery(entrypoint, expected_names):
    environment = os.environ.copy()
    environment.update(
        {
            "MISP_URL": "https://misp.test",
            "MISP_API_KEY": "test-read-key",
            "MISP_VERIFY_TLS": "true",
            "MISP_ENABLE_WRITES": "false",
        }
    )
    parameters = StdioServerParameters(
        command=sys.executable,
        args=[entrypoint],
        cwd=ROOT,
        env=environment,
    )
    async with stdio_client(parameters) as (reader, writer):
        async with ClientSession(reader, writer) as session:
            initialized = await session.initialize()
            tools = await session.list_tools()
    assert initialized.server_info.name in {"misp-starter", "misp-soc-workbench"}
    assert {tool.name for tool in tools.tools} == expected_names


class FakeMispHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length))
        assert self.path == "/attributes/restSearch"
        assert self.headers["Authorization"] == "key-loaded-from-dotenv"
        assert body["value"] == "203.0.113.77"
        payload = json.dumps({"response": {"Attribute": []}}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):
        return


@pytest.mark.anyio
async def test_starter_loads_dotenv_without_shell_variables(tmp_path):
    http_server = ThreadingHTTPServer(("127.0.0.1", 0), FakeMispHandler)
    thread = threading.Thread(target=http_server.serve_forever, daemon=True)
    thread.start()
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                f"MISP_URL=http://127.0.0.1:{http_server.server_port}",
                "MISP_API_KEY=key-loaded-from-dotenv",
                "MISP_VERIFY_TLS=true",
            ]
        ),
        encoding="utf-8",
    )
    environment = os.environ.copy()
    for name in ("MISP_URL", "MISP_API_KEY", "MISP_VERIFY_TLS"):
        environment.pop(name, None)
    environment["MISP_ENV_FILE"] = str(env_file)
    parameters = StdioServerParameters(
        command=sys.executable,
        args=["src/starter_server.py"],
        cwd=ROOT,
        env=environment,
    )
    try:
        async with stdio_client(parameters) as (reader, writer):
            async with ClientSession(reader, writer) as session:
                await session.initialize()
                result = await session.call_tool("search_misp_ioc", {"value": "203.0.113.77"})
        assert result.is_error is False
    finally:
        http_server.shutdown()
        http_server.server_close()
        thread.join(timeout=2)
