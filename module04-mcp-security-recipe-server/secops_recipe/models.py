from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


DecodeOperation = Literal[
    "url_decode",
    "base64_to_utf8",
    "base64_to_utf16le",
    "base32_to_utf8",
    "hex_to_utf8",
]

RecipeOperation = Literal[
    "url_decode",
    "base64_to_utf8",
    "base64_to_utf16le",
    "base32_to_utf8",
    "hex_to_utf8",
    "normalize_whitespace",
    "defang",
]


class RecipeStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    operation: RecipeOperation = Field(
        description="One allowlisted text transformation."
    )
