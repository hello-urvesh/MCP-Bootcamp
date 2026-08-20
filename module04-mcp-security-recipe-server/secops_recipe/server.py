from __future__ import annotations

import json
from typing import Annotated, Literal

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from secops_recipe.models import DecodeOperation, RecipeStep
from secops_recipe.operations import (
    TransformationError,
    apply_decode,
    defang_value,
    extract_indicators,
    inspect_value,
    refang_value,
    run_recipe_steps,
)


RECIPE_CATALOGUE = {
    "recipes": [
        {
            "name": "decode_powershell_encoded_command",
            "description": (
                "Decode Base64 as UTF-16LE, matching the encoding convention "
                "used by PowerShell -EncodedCommand."
            ),
            "steps": [{"operation": "base64_to_utf16le"}],
        },
        {
            "name": "decode_url_encoded_base64",
            "description": "URL decode an input, then decode Base64 as UTF-8.",
            "steps": [
                {"operation": "url_decode"},
                {"operation": "base64_to_utf8"},
            ],
        },
        {
            "name": "decode_and_defang",
            "description": "Decode Base64 UTF-8 text and defang the result.",
            "steps": [
                {"operation": "base64_to_utf8"},
                {"operation": "defang"},
            ],
        },
    ],
    "limits": {
        "maximum_input_characters": 200_000,
        "maximum_output_characters": 500_000,
        "maximum_recipe_steps": 8,
    },
}


mcp = FastMCP(
    name="SecOps Recipe MCP",
    mask_error_details=True,
)


def controlled_error(exc: TransformationError) -> ToolError:
    return ToolError(str(exc))


@mcp.resource(
    "secops://recipes",
    name="Security Recipe Catalogue",
    description="Read-only catalogue of approved security transformation recipes.",
    mime_type="application/json",
    annotations={
        "readOnlyHint": True,
        "idempotentHint": True,
    },
)
def security_recipes() -> str:
    return json.dumps(RECIPE_CATALOGUE, indent=2)


@mcp.tool(
    annotations=ToolAnnotations(
        title="Inspect Artifact",
        readOnlyHint=True,
        idempotentHint=True,
        openWorldHint=False,
    )
)
def inspect_artifact(
    value: Annotated[
        str,
        Field(
            description="Text to inspect without decoding or executing it.",
            min_length=1,
            max_length=200_000,
        ),
    ],
) -> dict:
    """Inspect text length, hash, entropy, and possible representation."""
    try:
        return inspect_value(value)
    except TransformationError as exc:
        raise controlled_error(exc) from exc


@mcp.tool(
    annotations=ToolAnnotations(
        title="Decode Artifact",
        readOnlyHint=True,
        idempotentHint=True,
        openWorldHint=False,
    )
)
def decode_artifact(
    value: Annotated[
        str,
        Field(
            description="Encoded text to transform. Decoded content is never executed.",
            min_length=1,
            max_length=200_000,
        ),
    ],
    operation: Annotated[
        DecodeOperation,
        Field(description="Explicit decoding operation to apply."),
    ],
) -> dict:
    """Apply one allowlisted decoding operation and return the resulting text."""
    try:
        output = apply_decode(value, operation)
        return {
            "operation": operation,
            "input_length": len(value),
            "output_length": len(output),
            "output": output,
            "executed": False,
        }
    except TransformationError as exc:
        raise controlled_error(exc) from exc


@mcp.tool(
    annotations=ToolAnnotations(
        title="Run Security Recipe",
        readOnlyHint=True,
        idempotentHint=True,
        openWorldHint=False,
    ),
    timeout=10.0,
)
def run_security_recipe(
    value: Annotated[
        str,
        Field(
            description="Text supplied to the first recipe step.",
            min_length=1,
            max_length=200_000,
        ),
    ],
    steps: Annotated[
        list[RecipeStep],
        Field(
            description="Ordered allowlisted transformation steps.",
            min_length=1,
            max_length=8,
        ),
    ],
) -> dict:
    """Run a bounded text transformation recipe and return every stage."""
    try:
        result = run_recipe_steps(value, steps)
        result["executed"] = False
        return result
    except TransformationError as exc:
        raise controlled_error(exc) from exc


@mcp.tool(
    annotations=ToolAnnotations(
        title="Extract Indicators",
        readOnlyHint=True,
        idempotentHint=True,
        openWorldHint=False,
    )
)
def extract_iocs(
    value: Annotated[
        str,
        Field(
            description="Text from which syntactic indicator candidates are extracted.",
            min_length=1,
            max_length=200_000,
        ),
    ],
) -> dict:
    """Extract and classify candidate indicators without reputation lookups."""
    try:
        return extract_indicators(value)
    except TransformationError as exc:
        raise controlled_error(exc) from exc


@mcp.tool(
    annotations=ToolAnnotations(
        title="Format Indicators",
        readOnlyHint=True,
        idempotentHint=True,
        openWorldHint=False,
    )
)
def format_iocs(
    indicators: Annotated[
        list[str],
        Field(
            description="Indicators to defang or refang.",
            min_length=1,
            max_length=200,
        ),
    ],
    mode: Annotated[
        Literal["defang", "refang"],
        Field(description="Requested formatting mode."),
    ] = "defang",
) -> dict:
    """Defang or refang a bounded list of indicator strings."""
    if any(len(item) > 2_048 for item in indicators):
        raise ToolError("Each indicator must be 2,048 characters or fewer.")

    formatter = defang_value if mode == "defang" else refang_value
    unique_values = list(dict.fromkeys(indicators))
    return {
        "mode": mode,
        "count": len(unique_values),
        "results": [
            {
                "input": item,
                "output": formatter(item),
            }
            for item in unique_values
        ],
    }


if __name__ == "__main__":
    mcp.run()
