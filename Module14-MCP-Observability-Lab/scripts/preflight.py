from __future__ import annotations

import importlib.metadata
import json
import shutil
import socket
import subprocess
import sys
from pathlib import Path


MIN_NODE = (22, 19, 0)
EXPECTED_PACKAGES = {
    "logfire": "4.40.0",
    "mcp": "1.29.0",
}


def parse_version(text: str) -> tuple[int, int, int]:
    cleaned = text.strip().lstrip("v")
    parts = cleaned.split(".")
    return tuple(int(part) for part in parts[:3])  # type: ignore[return-value]


def command_version(command: list[str]) -> str:
    completed = subprocess.run(command, check=True, capture_output=True, text=True)
    return completed.stdout.strip() or completed.stderr.strip()


def port_is_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    failures: list[str] = []
    warnings: list[str] = []

    print("=== Module 14 MCP observability preflight ===")
    python_version = sys.version_info[:3]
    if (3, 11, 0) <= python_version < (3, 15, 0):
        print(f"PASS: Python {sys.version.split()[0]}")
    else:
        failures.append(f"Python {sys.version.split()[0]} is unsupported. Use Python 3.11 through 3.14.")

    uv = shutil.which("uv")
    if uv:
        print(f"PASS: {command_version([uv, '--version'])}")
    else:
        failures.append("uv is not on PATH")

    node = shutil.which("node")
    npx = shutil.which("npx")
    if not node or not npx:
        failures.append("Node.js and npx are required for MCP Inspector and the filesystem server")
    else:
        node_text = command_version([node, "--version"])
        if parse_version(node_text) >= MIN_NODE:
            print(f"PASS: Node.js {node_text}")
            print(f"PASS: npx is available at {npx}")
        else:
            failures.append(f"Node.js {node_text} is too old. MCP Inspector 2 requires 22.19.0 or newer.")

    for package, expected in EXPECTED_PACKAGES.items():
        try:
            installed = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            failures.append(f"{package} is not installed. Run uv sync first.")
            continue
        if installed == expected:
            print(f"PASS: {package} {installed}")
        else:
            failures.append(f"{package} {installed} is installed, expected {expected}")

    config_path = root / "config" / "servers.json"
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
        if set(config["servers"]) >= {"expense-stdio", "expense-http", "filesystem", "github-readonly", "deepwiki"}:
            print("PASS: server configuration contains all lab targets")
        else:
            failures.append("server configuration is missing a required lab target")
    except (OSError, json.JSONDecodeError, KeyError) as exc:
        failures.append(f"server configuration is invalid: {exc}")

    for directory in (root / "data", root / "logs"):
        if directory.exists() and directory.is_dir():
            print(f"PASS: required directory exists at {directory}")
        else:
            failures.append(f"required directory is missing: {directory}. Run scripts/bootstrap.py")

    if port_is_free(8000):
        print("PASS: TCP port 8000 is free for the HTTP lab")
    else:
        warnings.append("TCP port 8000 is already in use. Stop that process or set MCP_PORT and update the expense-http URL.")

    for warning in warnings:
        print(f"WARN: {warning}")
    for failure in failures:
        print(f"FAIL: {failure}")

    if failures:
        print(f"Preflight failed with {len(failures)} blocking issue(s).")
        return 1
    print("PASS: preflight complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
