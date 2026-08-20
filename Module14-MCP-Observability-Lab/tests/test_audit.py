from __future__ import annotations

import json
from pathlib import Path

from module14_monitoring.audit import detect_signals, record_call, summarize_arguments


def test_capture_policy_keeps_allowed_keys_only() -> None:
    captured, signals = summarize_arguments(
        {"path": ".ssh/id_rsa", "content": "private document", "limit": 10},
        {"path", "limit"},
    )
    assert captured == {"limit": 10, "path": ".ssh/id_rsa"}
    assert signals == []


def test_secret_is_redacted_and_flagged() -> None:
    captured, signals = summarize_arguments(
        {"query": "token=ghp_123456789012345678901234567890"},
        {"query"},
    )
    assert "ghp_" not in captured["query"]
    assert "credential_in_argument" in signals


def test_sensitive_path_and_script_write_signals() -> None:
    assert "sensitive_path_access" in detect_signals("read_text_file", {"path": ".ssh/id_rsa"})
    write_signals = detect_signals("write_file", {"path": "scripts/run.ps1"})
    assert "script_or_executable_write" in write_signals
    assert "write_capability_used" in write_signals


def test_record_is_written_as_ndjson(tmp_path: Path, monkeypatch) -> None:
    audit_file = tmp_path / "audit.ndjson"
    monkeypatch.setenv("MCP_AUDIT_FILE", str(audit_file))
    monkeypatch.setenv("LOGFIRE_SEND_TO_LOGFIRE", "false")
    record = record_call(
        server_name="filesystem",
        tool_name="read_text_file",
        arguments={"path": "report.txt"},
        capture_keys={"path"},
        outcome="success",
        duration_ms=12.5,
    )
    line = json.loads(audit_file.read_text(encoding="utf-8"))
    assert line["event_id"] == record["event_id"]
    assert line["captured_arguments"] == {"path": "report.txt"}
