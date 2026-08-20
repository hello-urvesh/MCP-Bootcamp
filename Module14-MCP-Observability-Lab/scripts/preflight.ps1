$ErrorActionPreference = "Stop"
uv run python scripts/preflight.py
exit $LASTEXITCODE
