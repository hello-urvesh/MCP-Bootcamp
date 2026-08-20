"""Production profile: the secured core over HTTP, tokens verified by JWKS.

Same tools as the remote lab, but identity comes from an external
authorization server. This server never holds a signing key. It fetches the
issuer's public keys from a JWKS URL and checks each token's signature,
issuer, audience, expiry, and scopes. Startup fails if any identity setting is
missing, so there is no accidental anonymous mode.
"""
from __future__ import annotations

import os

from fastmcp import FastMCP
from fastmcp.dependencies import CurrentAccessToken
from fastmcp.server.auth import AccessToken
from fastmcp.server.auth.providers.jwt import JWTVerifier
from fastmcp.server.middleware.error_handling import ErrorHandlingMiddleware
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


def required_env(name: str) -> str:
    value = os.getenv(name)
    if not value:
        raise RuntimeError(f"Required environment variable is missing: {name}")
    return value


verifier = JWTVerifier(
    jwks_uri=required_env("MCP_JWKS_URI"),
    issuer=required_env("MCP_ISSUER"),
    audience=required_env("MCP_AUDIENCE"),
    required_scopes=["cases:read"],
)
settings = load_settings()
mcp = FastMCP("Production Case Evidence MCP", auth=verifier)
mcp.add_middleware(ErrorHandlingMiddleware(include_traceback=False, transform_errors=True))
mcp.add_middleware(RateLimitingMiddleware(max_requests_per_second=10.0, burst_capacity=20))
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
