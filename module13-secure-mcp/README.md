# Module 13: Secure MCP Design and Hardening

A single MCP server built in one Python file (`src/case_server.py`) that grows
one tool at a time into a hardened, read only case evidence server, plus two
follow on files that reuse the secured core for authenticated and production
remote access.

## Quick start

1. Check prerequisites (Python 3.11+, uv, Node.js 22.19.0+ for MCP Inspector):
   - Windows PowerShell: `Set-ExecutionPolicy -Scope Process Bypass; .\preflight.ps1`
   - Linux or macOS: `chmod +x preflight.sh && ./preflight.sh`

2. If you need to regenerate the hashed lock (optional, one is included):
   - `uv pip compile requirements.txt --generate-hashes --output-file requirements.lock`

3. Create the environment, install pinned dependencies, and build the range
   (this also generates local lab tokens under `range/keys/`):
   - Windows PowerShell: `.\bootstrap.ps1`
   - Linux or macOS: `chmod +x bootstrap.sh && ./bootstrap.sh`

4. Verify everything, in order:
   - `.\.venv\Scripts\python.exe scripts\stdio_smoke.py`      (Windows)
   - `./.venv/bin/python scripts/stdio_smoke.py`               (Linux/macOS)
   - `... scripts/http_auth_smoke.py`
   - `... scripts/jwt_smoke.py`
   - `... -m pytest -q`
   - `... -m pip_audit -r requirements.txt`

5. Connect the hardened local server to Claude Desktop using
   `configs/claude_desktop_config.json`. Replace every `/ABSOLUTE/PATH/...`
   placeholder with this project's real absolute path, then fully restart
   Claude Desktop. On Windows use the Windows block from the module.

## Layout

- `src/case_server.py`        the file you build across Labs 2 to 9, connected to Claude
- `src/remote_server.py`      Lab 10, imports the secured core, adds auth and a scoped write
- `src/production_server.py`  Lab 11, imports the secured core, verifies tokens via JWKS
- `scripts/`                  range builder and the three smoke tests
- `tests/`                    the security regression suite (Lab 12)
- `configs/`                  MCP Inspector and Claude Desktop configuration
- `range/`                    sample incident case, including one hostile artifact

## Notes

- The included `range/cases/IR-2026-001` sample data lets the read and search
  tools work immediately. Running bootstrap regenerates it harmlessly.
- Lab tokens (`range/keys/lab_tokens.json`), the audit log, and the virtual
  environment are generated locally and are intentionally not shipped.
- All code was validated together on 16 August 2026. See the module page for
  the full walkthrough and the validated component baseline.
