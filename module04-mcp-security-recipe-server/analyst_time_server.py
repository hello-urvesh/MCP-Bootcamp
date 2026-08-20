from datetime import datetime, timezone
from typing import Annotated

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field


mcp = FastMCP(
    name="Analyst Time MCP",
    mask_error_details=True,
)


@mcp.tool(
    annotations=ToolAnnotations(
        title="Convert Epoch to UTC",
        readOnlyHint=True,
        idempotentHint=True,
        openWorldHint=False,
    )
)
def epoch_to_utc(
    epoch_seconds: Annotated[
        int,
        Field(
            description="Unix timestamp in whole seconds from 1970 through 2100.",
            ge=0,
            le=4_102_444_800,
        ),
    ],
) -> dict:
    """Convert Unix epoch seconds to an ISO 8601 UTC timestamp."""
    converted = datetime.fromtimestamp(epoch_seconds, tz=timezone.utc)
    return {
        "input_epoch_seconds": epoch_seconds,
        "utc_iso8601": converted.isoformat().replace("+00:00", "Z"),
        "timezone": "UTC",
    }


@mcp.tool(
    annotations=ToolAnnotations(
        title="Convert Timestamp to Epoch",
        readOnlyHint=True,
        idempotentHint=True,
        openWorldHint=False,
    )
)
def utc_to_epoch(
    timestamp: Annotated[
        str,
        Field(
            description=(
                "ISO 8601 timestamp with Z or an explicit UTC offset. "
                "Example: 2026-07-23T10:30:00Z."
            ),
            min_length=20,
            max_length=40,
        ),
    ],
) -> dict:
    """Convert a timezone-aware ISO 8601 timestamp to Unix epoch seconds."""
    normalized = timestamp.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"

    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ToolError(
            "Timestamp is not valid ISO 8601. Include a date, time, and timezone."
        ) from exc

    if parsed.tzinfo is None:
        raise ToolError("Timestamp must include Z or an explicit UTC offset.")

    utc_value = parsed.astimezone(timezone.utc)
    return {
        "input_timestamp": timestamp,
        "normalized_utc": utc_value.isoformat().replace("+00:00", "Z"),
        "epoch_seconds": int(utc_value.timestamp()),
    }


if __name__ == "__main__":
    mcp.run()
