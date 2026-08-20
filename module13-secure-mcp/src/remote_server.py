"""Remote profile: the same secured core over authenticated HTTP.

This file does not re-implement any security logic. It imports the functions
already built and tested in case_server.py and adds two things a remote server
needs that a local stdio server does not: a check that the caller presented a
recognized bearer token, and a fourth tool that writes, gated behind a scope.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from fastmcp import FastMCP
from fastmcp.dependencies import CurrentAccessToken
from fastmcp.server.auth import AccessToken
from fastmcp.server.auth.providers.jwt import StaticTokenVerifier
from fastmcp.server.middleware.rate_limiting import RateLimitingMiddleware
from fastmcp.server.middleware.response_limiting import ResponseLimitingMiddleware
from mcp.types import ToolAnnotations

try:
    from .case_server import (
        ArtifactName, CaseId, CaseNote,
        append_case_note, collect_cases, load_settings,
        read_artifact_preview, require_scope,
    )
except ImportError:
    from case_server import (
        ArtifactName, CaseId, CaseNote,
        append_case_note, collect_cases, load_settings,
        read_artifact_preview, require_scope,
    )


project_root = Path(__file__).resolve().parents[1]
token_file = Path(os.getenv("MCP_LAB_TOKEN_FILE", project_root / "range" / "keys" / "lab_tokens.json"))
tokens = json.loads(token_file.read_text(encoding="utf-8"))

# StaticTokenVerifier accepts only these exact random tokens. The reader holds
# one scope, the analyst holds two. required_scopes is the minimum to connect.
verifier = StaticTokenVerifier(
    tokens={
        tokens["reader_token"]: {"client_id": "reader", "scopes": ["cases:read"],
                                 "sub": "reader@example.invalid"},
        tokens["analyst_token"]: {"client_id": "analyst", "scopes": ["cases:read", "cases:write"],
                                  "sub": "analyst@example.invalid"},
    },
    required_scopes=["cases:read"],
)
settings = load_settings()
mcp = FastMCP("Authenticated Case Evidence Lab", auth=verifier)
mcp.add_middleware(RateLimitingMiddleware(max_requests_per_second=5.0, burst_capacity=10))
mcp.add_middleware(ResponseLimitingMiddleware(max_size=32_000))


@mcp.tool(annotations=ToolAnnotations(title="List incident cases", readOnlyHint=True,
                                      destructiveHint=False, idempotentHint=True, openWorldHint=False))
def list_cases() -> list[dict[str, str]]:
    """List cases permitted by the authenticated read scope."""
    return collect_cases(settings)


@mcp.tool(annotations=ToolAnnotations(title="Read a safe artifact preview", readOnlyHint=True,
                                      destructiveHint=False, idempotentHint=True, openWorldHint=False))
def read_case_artifact(case_id: CaseId, artifact_name: ArtifactName) -> dict[str, object]:
    """Return a bounded, filtered preview of one permitted case artifact."""
    return read_artifact_preview(settings, case_id, artifact_name)


@mcp.tool(annotations=ToolAnnotations(title="Add a case note", readOnlyHint=False,
                                      destructiveHint=False, idempotentHint=False, openWorldHint=False))
def add_case_note(case_id: CaseId, note: CaseNote,
                  token: AccessToken = CurrentAccessToken()) -> dict[str, str]:
    """Append a note only when the caller's token carries the cases:write scope."""
    require_scope(token.scopes, "cases:write")
    return append_case_note(settings, case_id, note)


if __name__ == "__main__":
    mcp.run(transport="http", host=os.getenv("MCP_HOST", "127.0.0.1"),
            port=int(os.getenv("MCP_PORT", "8000")), show_banner=False)
