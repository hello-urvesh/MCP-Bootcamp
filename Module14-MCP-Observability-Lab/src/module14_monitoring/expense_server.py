from __future__ import annotations

import json
import os
import threading
import uuid
import warnings
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Literal

warnings.filterwarnings(
    "ignore",
    message=r"Field 'lifespan' has an incomplete definition:.*",
)

from mcp.server.fastmcp import FastMCP

from module14_monitoring.audit import monitored_tool
from module14_monitoring.telemetry import configure_observability


Category = Literal["food", "travel", "housing", "utilities", "health", "shopping", "other"]
SERVER_NAME = "expense-monitor"


class ExpenseStore:
    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()

    def _read(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        data = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise ValueError("Expense data file must contain a JSON array")
        return data

    def _write(self, rows: list[dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(self.path.suffix + ".tmp")
        temporary.write_text(json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")
        temporary.replace(self.path)

    def add(self, *, amount: float, category: Category, merchant: str, occurred_on: str, note: str) -> dict[str, Any]:
        if amount <= 0 or amount > 1_000_000:
            raise ValueError("amount must be greater than 0 and at most 1000000")
        parsed_date = date.fromisoformat(occurred_on)
        if len(merchant.strip()) < 2 or len(merchant) > 120:
            raise ValueError("merchant must contain 2 to 120 characters")
        if len(note) > 500:
            raise ValueError("note must contain at most 500 characters")

        row = {
            "expense_id": str(uuid.uuid4()),
            "amount": round(amount, 2),
            "category": category,
            "merchant": merchant.strip(),
            "occurred_on": parsed_date.isoformat(),
            "note": note,
            "created_at": datetime.now(UTC).isoformat(),
        }
        with self._lock:
            rows = self._read()
            rows.append(row)
            self._write(rows)
        return row

    def list(self, *, month: str | None, category: str | None, limit: int) -> list[dict[str, Any]]:
        if not 1 <= limit <= 200:
            raise ValueError("limit must be between 1 and 200")
        if month is not None:
            datetime.strptime(month, "%Y-%m")
        with self._lock:
            rows = self._read()
        filtered = [
            row
            for row in rows
            if (month is None or str(row["occurred_on"]).startswith(month))
            and (category is None or row["category"] == category)
        ]
        return sorted(filtered, key=lambda row: (row["occurred_on"], row["created_at"]), reverse=True)[:limit]

    def delete(self, expense_id: str) -> dict[str, Any]:
        with self._lock:
            rows = self._read()
            retained = [row for row in rows if row["expense_id"] != expense_id]
            if len(retained) == len(rows):
                raise ValueError("expense_id was not found")
            self._write(retained)
        return {"deleted": True, "expense_id": expense_id}


def _store() -> ExpenseStore:
    path = Path(os.getenv("EXPENSE_DATA_FILE", "data/expenses.json")).expanduser().resolve()
    return ExpenseStore(path)


configure_observability(SERVER_NAME)
mcp = FastMCP(
    "Expense Monitor",
    instructions="Store and summarize expenses from the configured local JSON data file.",
    host=os.getenv("MCP_HOST", "127.0.0.1"),
    port=int(os.getenv("MCP_PORT", "8000")),
)


@mcp.tool()
@monitored_tool(server_name=SERVER_NAME, tool_name="health", capture_keys=set())
def health() -> dict[str, Any]:
    """Return server health and the current number of stored expenses."""
    return {"status": "ok", "expense_count": len(_store().list(month=None, category=None, limit=200))}


@mcp.tool()
@monitored_tool(
    server_name=SERVER_NAME,
    tool_name="add_expense",
    capture_keys={"amount", "category", "occurred_on"},
)
def add_expense(amount: float, category: Category, merchant: str, occurred_on: str, note: str = "") -> dict[str, Any]:
    """Persist one expense and return the stored record."""
    return _store().add(amount=amount, category=category, merchant=merchant, occurred_on=occurred_on, note=note)


@mcp.tool()
@monitored_tool(
    server_name=SERVER_NAME,
    tool_name="list_expenses",
    capture_keys={"month", "category", "limit"},
)
def list_expenses(month: str | None = None, category: str | None = None, limit: int = 50) -> dict[str, Any]:
    """List persisted expenses with optional month and category filters."""
    rows = _store().list(month=month, category=category, limit=limit)
    return {"count": len(rows), "expenses": rows}


@mcp.tool()
@monitored_tool(
    server_name=SERVER_NAME,
    tool_name="monthly_summary",
    capture_keys={"month"},
)
def monthly_summary(month: str) -> dict[str, Any]:
    """Aggregate persisted expenses for one month in YYYY-MM format."""
    rows = _store().list(month=month, category=None, limit=200)
    totals: dict[str, float] = {}
    for row in rows:
        category = str(row["category"])
        totals[category] = round(totals.get(category, 0.0) + float(row["amount"]), 2)
    return {"month": month, "expense_count": len(rows), "total": round(sum(totals.values()), 2), "by_category": totals}


@mcp.tool()
@monitored_tool(
    server_name=SERVER_NAME,
    tool_name="delete_expense",
    capture_keys={"expense_id"},
)
def delete_expense(expense_id: str) -> dict[str, Any]:
    """Delete one persisted expense by its exact identifier."""
    return _store().delete(expense_id)


def main() -> None:
    transport = os.getenv("MCP_TRANSPORT", "stdio")
    if transport not in {"stdio", "streamable-http"}:
        raise ValueError("MCP_TRANSPORT must be stdio or streamable-http")
    mcp.run(transport=transport)


if __name__ == "__main__":
    main()
