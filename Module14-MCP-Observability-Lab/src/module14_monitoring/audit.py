from __future__ import annotations

import functools
import getpass
import hashlib
import json
import os
import re
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, ParamSpec, TypeVar

import logfire


P = ParamSpec("P")
R = TypeVar("R")

_write_lock = threading.Lock()
_max_value_chars = 256

_secret_patterns = [
    re.compile(r"\bgh[oprsu]_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{12,}\b", re.IGNORECASE),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"(?i)(?:token|password|secret|api[_-]?key)\s*[=:]\s*[^\s,;]+"),
]

_sensitive_path_patterns = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"(?:^|[/\\\"])\.ssh(?:[/\\]|$)",
        r"(?:^|[/\\\"])\.env(?:\.|\"|$)",
        r"(?:^|[/\\\"])id_rsa(?:\.|\"|$)",
        r"(?:^|[/\\\"])credentials?(?:\.|\"|$)",
        r"(?:^|[/\\\"])[^/\\\"]+\.pem(?:\"|$)",
    )
]

_script_extensions = {".bat", ".cmd", ".js", ".ps1", ".py", ".sh", ".vbs"}
_write_prefixes = ("add_", "append_", "create_", "delete_", "edit_", "merge_", "move_", "push_", "update_", "write_")


def _audit_path() -> Path:
    return Path(os.getenv("MCP_AUDIT_FILE", "logs/mcp-audit.ndjson")).expanduser().resolve()


def _scrub_string(value: str) -> tuple[str, bool]:
    scrubbed = value[:_max_value_chars]
    matched = False
    for pattern in _secret_patterns:
        if pattern.search(scrubbed):
            matched = True
            scrubbed = pattern.sub("[REDACTED_SECRET]", scrubbed)
    if len(value) > _max_value_chars:
        scrubbed += "[TRUNCATED]"
    return scrubbed, matched


def _safe_value(value: Any) -> tuple[Any, bool]:
    if value is None or isinstance(value, (bool, int, float)):
        return value, False
    if isinstance(value, str):
        return _scrub_string(value)
    if isinstance(value, list):
        safe_items = []
        matched = False
        for item in value[:20]:
            safe_item, item_matched = _safe_value(item)
            safe_items.append(safe_item)
            matched = matched or item_matched
        return safe_items, matched
    return "[NOT_CAPTURED]", False


def summarize_arguments(arguments: dict[str, Any], capture_keys: set[str]) -> tuple[dict[str, Any], list[str]]:
    captured: dict[str, Any] = {}
    signals: list[str] = []
    for key in sorted(set(arguments) & capture_keys):
        safe_value, secret_found = _safe_value(arguments[key])
        captured[key] = safe_value
        if secret_found and "credential_in_argument" not in signals:
            signals.append("credential_in_argument")
    return captured, signals


def detect_signals(tool_name: str, captured: dict[str, Any], existing: list[str] | None = None) -> list[str]:
    signals = list(existing or [])
    captured_text = json.dumps(captured, ensure_ascii=False)
    if any(pattern.search(captured_text) for pattern in _sensitive_path_patterns):
        signals.append("sensitive_path_access")

    lowered_tool = tool_name.lower()
    if lowered_tool.startswith(_write_prefixes):
        for key in ("path", "destination", "file_path"):
            candidate = captured.get(key)
            if isinstance(candidate, str) and Path(candidate).suffix.lower() in _script_extensions:
                signals.append("script_or_executable_write")
                break

    if lowered_tool.startswith(_write_prefixes):
        signals.append("write_capability_used")

    return sorted(set(signals))


def record_call(
    *,
    server_name: str,
    tool_name: str,
    arguments: dict[str, Any],
    capture_keys: set[str],
    outcome: str,
    duration_ms: float,
    error_type: str | None = None,
) -> dict[str, Any]:
    captured, signals = summarize_arguments(arguments, capture_keys)
    signals = detect_signals(tool_name, captured, signals)
    principal = os.getenv("MCP_PRINCIPAL") or getpass.getuser()
    record = {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(UTC).isoformat(),
        "event_dataset": "mcp.audit",
        "principal": principal,
        "server_name": server_name,
        "tool_name": tool_name,
        "argument_keys": sorted(arguments),
        "captured_arguments": captured,
        "outcome": outcome,
        "duration_ms": round(duration_ms, 3),
        "error_type": error_type,
        "security_signals": signals,
    }

    audit_path = _audit_path()
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    with _write_lock:
        with audit_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")

    logfire.info(
        "mcp.audit",
        event_dataset=record["event_dataset"],
        principal=principal,
        mcp_server_name=server_name,
        mcp_tool_name=tool_name,
        mcp_argument_keys=record["argument_keys"],
        mcp_captured_arguments=captured,
        outcome=outcome,
        duration_ms=record["duration_ms"],
        error_type=error_type,
        security_signals=signals,
    )
    return record


def monitored_tool(
    *, server_name: str, tool_name: str, capture_keys: set[str]
) -> Callable[[Callable[P, R]], Callable[P, R]]:
    """Record success or failure for a synchronous MCP tool function."""

    def decorate(function: Callable[P, R]) -> Callable[P, R]:
        @functools.wraps(function)
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            started = time.perf_counter()
            try:
                result = function(*args, **kwargs)
            except Exception as exc:
                record_call(
                    server_name=server_name,
                    tool_name=tool_name,
                    arguments=dict(kwargs),
                    capture_keys=capture_keys,
                    outcome="error",
                    duration_ms=(time.perf_counter() - started) * 1000,
                    error_type=type(exc).__name__,
                )
                raise
            record_call(
                server_name=server_name,
                tool_name=tool_name,
                arguments=dict(kwargs),
                capture_keys=capture_keys,
                outcome="success",
                duration_ms=(time.perf_counter() - started) * 1000,
            )
            return result

        return wrapper

    return decorate


def argument_digest(arguments: dict[str, Any]) -> str:
    """Return a non-secret digest for regression tests, never as an audit substitute."""
    canonical = json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
