# Module 10 Lab: MCP Attack Surface and Threat Modeling

This is an analysis lab, not a report generator. The two Python programs are the systems being assessed:

- `target_server.py` is the real MCP server under review.
- `fixture_api.py` is the deterministic HTTP service reached by two MCP tools.

Threat identification, boundary analysis, risk decisions, and control selection are completed manually in `workbook`.

Read `SCENARIO.md` before the source files. It explains the fictional organization, normal SecOps workflow, deployment assumptions, assessment scope, and why each capability exists. The `answer-key` folder contains a complete threat model and should be opened only after completing the corresponding workbook exercise.

## Start here

1. Run the platform preflight script.
2. Install the locked environment with `uv sync --frozen`.
3. Read the module page before starting either Python program.
4. Complete workbook files in numeric order.

Windows PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\preflight.ps1
$env:UV_CACHE_DIR = "$PWD\.uv-cache"
uv sync --frozen
.\preflight.ps1
```

Linux or macOS:

```bash
bash ./preflight.sh
export UV_CACHE_DIR="$PWD/.uv-cache"
uv sync --frozen
bash ./preflight.sh
```

The lab is ready only when the second preflight ends with `PASS: preflight completed` and confirms FastMCP 3.4.7 with MCP SDK 1.29.0.

## Directory map

```text
module10-threat-model-lab/
├── SCENARIO.md
├── target_server.py
├── fixture_api.py
├── pyproject.toml
├── uv.lock
├── preflight.ps1
├── preflight.sh
├── workspace/
│   ├── alerts.json
│   ├── cases.json
│   └── runbooks/vpn-triage.md
├── workbook/
│   ├── 01-surface-inventory.csv
│   ├── 02-tool-review.md
│   ├── 03-data-flow.mmd
│   ├── 04-threat-register.csv
│   ├── 05-final-threat-model.md
│   └── evidence/README.md
└── answer-key/
    ├── README.md
    ├── 01-surface-inventory.csv
    ├── 02-tool-review.md
    ├── 03-data-flow.mmd
    ├── 04-threat-register.csv
    ├── 05-final-threat-model.md
    └── 06-validation-and-drift.md
```

Use the Notion module for the purpose, reasoning method, commands, expected results, and failure stops for every exercise.
