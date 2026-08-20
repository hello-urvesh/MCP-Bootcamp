$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$env:UV_CACHE_DIR = Join-Path $PSScriptRoot ".uv-cache"

if (-not (Test-Path .venv\Scripts\python.exe)) {
    uv venv .venv
}
uv pip install --python .venv\Scripts\python.exe --require-hashes --requirement requirements.lock
& .venv\Scripts\python.exe scripts\bootstrap_range.py

Write-Host "Bootstrap passed. The range and Python environment are ready."
