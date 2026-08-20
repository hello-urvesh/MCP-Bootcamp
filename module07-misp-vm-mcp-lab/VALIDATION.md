# Validation record

Validation date: 2026-08-15

Validated in the packaged project:

1. Python 3.14.6 dependency resolution with `uv` 0.12.5 and the committed `uv.lock`.
2. MCP Python SDK 2.0.0 imports and server construction on Python 3.14.
3. Python compilation for every source and test file.
4. Nine automated tests for IOC validation, bounded normalization, environment requirements, event payload structure, two independent write gates, two MCP STDIO initialize handshakes, exact tool discovery, and a real MCP tool call that loads its URL and key only from a temporary `.env` file.
5. HTTPX host-only behavior with ambient proxy settings ignored through `trust_env=False`.
6. Bash syntax for `scripts/preflight.sh`.
7. JSON parsing, UUID parsing, required fields, safe values, and intended correlation pairs for all three MISP event payloads.
8. Strict event and attribute model loading with PyMISP 2.5.34.2 for all three event payloads.
9. Lockfile consistency through `uv sync --frozen`.
10. Pinned MCP Inspector 2.2.0 startup with the packaged Python 3.14 environment.
11. Unicode scan for prohibited dash characters and terminology scan for prohibited audience labels.
12. ZIP integrity, path inventory, and exclusion of `.env`, virtual environments, caches, and generated responses.

Environment-dependent checkpoints:

The MISP VM, certificate, account, role, and API keys exist outside the package. Live authentication, event creation, local event IDs, correlation rendering, and optional sighting creation must therefore be confirmed against the supplied VM at the explicit stop points in `README.md`.

The PowerShell preflight uses Windows PowerShell 5.1-compatible language constructs. Static review covers its parsing and command construction. Its live Schannel behavior must be confirmed on the Windows host because Windows PowerShell is not available in the package validation environment.

Publishing condition:

The package is complete only when all local checks pass. VM-dependent checks intentionally stop execution on missing configuration, incompatible versions, non-200 HTTP status, invalid JSON, missing MISP version, missing event IDs, absent correlations, or a write-policy mismatch.
