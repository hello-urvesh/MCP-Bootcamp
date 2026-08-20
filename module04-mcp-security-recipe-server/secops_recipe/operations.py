from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import math
import re
from collections import Counter
from urllib.parse import unquote

from secops_recipe.models import DecodeOperation, RecipeStep


MAX_INPUT_CHARS = 200_000
MAX_OUTPUT_CHARS = 500_000
MAX_RECIPE_STEPS = 8
MAX_INDICATORS = 200

_BASE64_PATTERN = re.compile(r"^[A-Za-z0-9+/]*={0,2}$")
_HEX_PATTERN = re.compile(r"^(?:[0-9A-Fa-f]{2}[\s:]*)+$")
_URL_PATTERN = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_EMAIL_PATTERN = re.compile(
    r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}\b",
    re.IGNORECASE,
)
_DOMAIN_PATTERN = re.compile(
    r"\b(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,63}\b",
    re.IGNORECASE,
)
_HASH_PATTERN = re.compile(r"\b[A-Fa-f0-9]{32,64}\b")
_IPV4_CANDIDATE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_CANDIDATE = re.compile(r"(?<![0-9A-Fa-f:])[0-9A-Fa-f:]{2,39}(?![0-9A-Fa-f:])")


class TransformationError(ValueError):
    pass


def enforce_input_limit(value: str) -> None:
    if len(value) > MAX_INPUT_CHARS:
        raise TransformationError(
            f"Input exceeds the {MAX_INPUT_CHARS} character limit."
        )


def enforce_output_limit(value: str) -> None:
    if len(value) > MAX_OUTPUT_CHARS:
        raise TransformationError(
            f"Decoded output exceeds the {MAX_OUTPUT_CHARS} character limit."
        )


def decode_bytes(raw: bytes, encoding: str) -> str:
    try:
        decoded = raw.decode(encoding, errors="strict")
    except UnicodeDecodeError as exc:
        raise TransformationError(
            f"Decoded bytes are not valid {encoding} text."
        ) from exc
    enforce_output_limit(decoded)
    return decoded


def apply_decode(value: str, operation: DecodeOperation) -> str:
    enforce_input_limit(value)

    try:
        if operation == "url_decode":
            result = unquote(value, errors="strict")
        elif operation == "base64_to_utf8":
            compact = "".join(value.split())
            raw = base64.b64decode(compact, validate=True)
            result = decode_bytes(raw, "utf-8")
        elif operation == "base64_to_utf16le":
            compact = "".join(value.split())
            raw = base64.b64decode(compact, validate=True)
            result = decode_bytes(raw, "utf-16le")
        elif operation == "base32_to_utf8":
            compact = "".join(value.split())
            padded = compact + "=" * (-len(compact) % 8)
            raw = base64.b32decode(padded, casefold=True)
            result = decode_bytes(raw, "utf-8")
        elif operation == "hex_to_utf8":
            compact = value.replace(":", " ")
            raw = bytes.fromhex(compact)
            result = decode_bytes(raw, "utf-8")
        else:
            raise TransformationError("Operation is not supported.")
    except (binascii.Error, ValueError) as exc:
        if isinstance(exc, TransformationError):
            raise
        raise TransformationError(
            f"Input is not valid for operation {operation}."
        ) from exc

    enforce_output_limit(result)
    return result


def normalize_whitespace(value: str) -> str:
    return " ".join(value.split())


def refang_value(value: str) -> str:
    result = value
    result = result.replace("[.]", ".")
    result = result.replace("[:]", ":")
    result = result.replace("[@]", "@")
    result = re.sub(r"^hxxps://", "https://", result, flags=re.IGNORECASE)
    result = re.sub(r"^hxxp://", "http://", result, flags=re.IGNORECASE)
    return result


def defang_value(value: str) -> str:
    result = refang_value(value)
    result = re.sub(r"^https://", "hxxps://", result, flags=re.IGNORECASE)
    result = re.sub(r"^http://", "hxxp://", result, flags=re.IGNORECASE)
    result = result.replace(".", "[.]")
    result = result.replace("@", "[@]")
    return result


def run_recipe_steps(value: str, steps: list[RecipeStep]) -> dict:
    enforce_input_limit(value)
    if not steps:
        raise TransformationError("Recipe must contain at least one step.")
    if len(steps) > MAX_RECIPE_STEPS:
        raise TransformationError(
            f"Recipe exceeds the {MAX_RECIPE_STEPS} step limit."
        )

    current = value
    stages: list[dict] = []

    for index, step in enumerate(steps, start=1):
        if step.operation in {
            "url_decode",
            "base64_to_utf8",
            "base64_to_utf16le",
            "base32_to_utf8",
            "hex_to_utf8",
        }:
            current = apply_decode(current, step.operation)
        elif step.operation == "normalize_whitespace":
            current = normalize_whitespace(current)
        elif step.operation == "defang":
            current = defang_value(current)
        else:
            raise TransformationError(
                f"Recipe operation {step.operation} is not supported."
            )

        enforce_output_limit(current)
        stages.append(
            {
                "step": index,
                "operation": step.operation,
                "output_length": len(current),
                "output": current,
            }
        )

    return {
        "step_count": len(stages),
        "stages": stages,
        "final_output": current,
    }


def shannon_entropy(value: str) -> float:
    data = value.encode("utf-8")
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def inspect_value(value: str) -> dict:
    enforce_input_limit(value)
    stripped = "".join(value.split())
    candidates: list[str] = []
    warnings: list[str] = []

    if "%" in value and re.search(r"%[0-9A-Fa-f]{2}", value):
        candidates.append("url_encoding")

    if stripped and len(stripped) % 2 == 0 and _HEX_PATTERN.fullmatch(value.strip()):
        candidates.append("hexadecimal")

    if stripped and len(stripped) % 4 == 0 and _BASE64_PATTERN.fullmatch(stripped):
        try:
            base64.b64decode(stripped, validate=True)
            candidates.append("base64")
        except binascii.Error:
            pass

    if "base64" in candidates:
        try:
            decoded = base64.b64decode(stripped, validate=True)
            text = decoded.decode("utf-16le")
            printable_ratio = sum(char.isprintable() for char in text) / max(len(text), 1)
            if printable_ratio >= 0.85:
                candidates.append("possible_powershell_encoded_command")
        except (binascii.Error, UnicodeDecodeError):
            pass

    if not candidates:
        candidates.append("plain_text_or_unknown")

    warnings.append(
        "Representation detection is heuristic. A candidate is not proof of encoding or maliciousness."
    )
    warnings.append(
        "Entropy describes byte distribution. It does not determine whether content is encrypted or malicious."
    )

    return {
        "length_characters": len(value),
        "length_utf8_bytes": len(value.encode("utf-8")),
        "sha256": hashlib.sha256(value.encode("utf-8")).hexdigest(),
        "entropy_bits_per_byte": round(shannon_entropy(value), 4),
        "representation_candidates": candidates,
        "warnings": warnings,
    }


def clean_candidate(value: str) -> str:
    return value.rstrip(".,;:)]}")


def extract_indicators(value: str) -> dict:
    enforce_input_limit(value)

    urls = {clean_candidate(item) for item in _URL_PATTERN.findall(value)}
    emails = set(_EMAIL_PATTERN.findall(value))
    domains = set(_DOMAIN_PATTERN.findall(value))

    ipv4: set[str] = set()
    for candidate in _IPV4_CANDIDATE.findall(value):
        try:
            address = ipaddress.ip_address(candidate)
            if address.version == 4:
                ipv4.add(str(address))
        except ValueError:
            continue

    ipv6: set[str] = set()
    for candidate in _IPV6_CANDIDATE.findall(value):
        if ":" not in candidate:
            continue
        try:
            address = ipaddress.ip_address(candidate)
            if address.version == 6:
                ipv6.add(str(address))
        except ValueError:
            continue

    hashes = {"md5": set(), "sha1": set(), "sha256": set()}
    for candidate in _HASH_PATTERN.findall(value):
        normalized = candidate.lower()
        if len(normalized) == 32:
            hashes["md5"].add(normalized)
        elif len(normalized) == 40:
            hashes["sha1"].add(normalized)
        elif len(normalized) == 64:
            hashes["sha256"].add(normalized)

    for url in urls:
        without_scheme = re.sub(r"^https?://", "", url, flags=re.IGNORECASE)
        hostname = without_scheme.split("/", 1)[0].split(":", 1)[0]
        if _DOMAIN_PATTERN.fullmatch(hostname):
            domains.add(hostname)

    all_values = (
        list(urls)
        + list(emails)
        + list(domains)
        + list(ipv4)
        + list(ipv6)
        + list(hashes["md5"])
        + list(hashes["sha1"])
        + list(hashes["sha256"])
    )

    truncated = len(all_values) > MAX_INDICATORS

    return {
        "counts": {
            "urls": len(urls),
            "emails": len(emails),
            "domains": len(domains),
            "ipv4": len(ipv4),
            "ipv6": len(ipv6),
            "md5": len(hashes["md5"]),
            "sha1": len(hashes["sha1"]),
            "sha256": len(hashes["sha256"]),
        },
        "indicators": {
            "urls": sorted(urls)[:MAX_INDICATORS],
            "emails": sorted(emails)[:MAX_INDICATORS],
            "domains": sorted(domains)[:MAX_INDICATORS],
            "ipv4": sorted(ipv4)[:MAX_INDICATORS],
            "ipv6": sorted(ipv6)[:MAX_INDICATORS],
            "md5": sorted(hashes["md5"])[:MAX_INDICATORS],
            "sha1": sorted(hashes["sha1"])[:MAX_INDICATORS],
            "sha256": sorted(hashes["sha256"])[:MAX_INDICATORS],
        },
        "truncated": truncated,
        "warning": (
            "Matches are syntactic candidates. They are not reputation results "
            "and do not establish maliciousness."
        ),
    }
