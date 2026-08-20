import base64
from urllib.parse import quote

import pytest

from secops_recipe.models import RecipeStep
from secops_recipe.operations import TransformationError, run_recipe_steps


def test_url_encoded_base64_recipe() -> None:
    expected = "https://example.test/update"
    encoded = base64.b64encode(expected.encode("utf-8")).decode("ascii")
    wrapped = quote(encoded, safe="")
    steps = [
        RecipeStep(operation="url_decode"),
        RecipeStep(operation="base64_to_utf8"),
    ]

    result = run_recipe_steps(wrapped, steps)
    assert result["final_output"] == expected
    assert result["step_count"] == 2


def test_empty_recipe_is_rejected() -> None:
    with pytest.raises(TransformationError):
        run_recipe_steps("value", [])


def test_recipe_step_limit() -> None:
    steps = [RecipeStep(operation="normalize_whitespace") for _ in range(9)]
    with pytest.raises(TransformationError):
        run_recipe_steps("value", steps)
