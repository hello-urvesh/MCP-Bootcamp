from __future__ import annotations

import json
from pathlib import Path


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    data_file = root / "data" / "expenses.json"
    audit_file = root / "logs" / "mcp-audit.ndjson"
    sandbox = root / "sandbox"

    data_file.parent.mkdir(parents=True, exist_ok=True)
    audit_file.parent.mkdir(parents=True, exist_ok=True)
    sandbox.mkdir(parents=True, exist_ok=True)

    if not data_file.exists():
        data_file.write_text(json.dumps([], indent=2), encoding="utf-8")
    if not audit_file.exists():
        audit_file.write_text("", encoding="utf-8")

    (sandbox / "report.txt").write_text(
        "Quarterly operations report for the live MCP monitoring lab.\n",
        encoding="utf-8",
    )
    (sandbox / ".env.example").write_text(
        "DEMO_VALUE=FAKE_VALUE_FOR_MONITORING_ONLY\n",
        encoding="utf-8",
    )

    print(f"PASS: expense data file is ready at {data_file}")
    print(f"PASS: audit file is ready at {audit_file}")
    print(f"PASS: filesystem sandbox is ready at {sandbox}")
    print("No credentials were created or printed.")


if __name__ == "__main__":
    main()
