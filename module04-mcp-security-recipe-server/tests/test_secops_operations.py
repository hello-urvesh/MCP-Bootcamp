import base64

import pytest

from secops_recipe.operations import (
    TransformationError,
    apply_decode,
    defang_value,
    extract_indicators,
    inspect_value,
    refang_value,
)


def test_base64_to_utf8() -> None:
    encoded = base64.b64encode(b"incident-response").decode("ascii")
    assert apply_decode(encoded, "base64_to_utf8") == "incident-response"


def test_powershell_encoded_command_convention() -> None:
    command = 'Write-Output "IR-LAB"'
    encoded = base64.b64encode(command.encode("utf-16le")).decode("ascii")
    assert apply_decode(encoded, "base64_to_utf16le") == command


def test_invalid_base64_is_rejected() -> None:
    with pytest.raises(TransformationError):
        apply_decode("not valid base64%%", "base64_to_utf8")


def test_extract_iocs_classifies_candidates() -> None:
    text = (
        "Connect to https://example.test/a from 192.0.2.10 and compare "
        "e3b0c44298fc1c149afbf4c8996fb924"
        "27ae41e4649b934ca495991b7852b855."
    )
    result = extract_indicators(text)
    assert "https://example.test/a" in result["indicators"]["urls"]
    assert "192.0.2.10" in result["indicators"]["ipv4"]
    assert len(result["indicators"]["sha256"]) == 1


def test_defang_and_refang() -> None:
    original = "https://example.test/path"
    defanged = defang_value(original)
    assert defanged == "hxxps://example[.]test/path"
    assert refang_value(defanged) == original


def test_inspection_uses_cautious_labels() -> None:
    result = inspect_value("SGVsbG8=")
    assert "base64" in result["representation_candidates"]
    assert result["warnings"]
