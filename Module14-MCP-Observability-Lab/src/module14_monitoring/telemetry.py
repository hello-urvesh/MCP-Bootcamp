from __future__ import annotations

import os
import sys

import logfire


_configured = False


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def configure_observability(service_name: str) -> None:
    """Configure Logfire once and keep console output away from MCP stdout."""
    global _configured
    if _configured:
        return

    send_setting: bool | str
    if _env_bool("LOGFIRE_SEND_TO_LOGFIRE", True):
        send_setting = "if-token-present"
    else:
        send_setting = False

    capture_content = _env_bool("MCP_TRACE_CONTENT", False)
    extra_patterns = None if capture_content else [r"^request$", r"^response$"]

    logfire.configure(
        service_name=service_name,
        send_to_logfire=send_setting,
        console=logfire.ConsoleOptions(
            output=sys.stderr,
            show_project_link=False,
            span_style="simple",
        ),
        scrubbing=logfire.ScrubbingOptions(extra_patterns=extra_patterns),
    )
    logfire.instrument_mcp()
    _configured = True
