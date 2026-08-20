from __future__ import annotations
import json, os, threading, time
from pathlib import Path
from typing import Any

DB = Path(os.environ.get("EXPENSE_DB", "expenses.json"))
_lock = threading.Lock()

def _load() -> list[dict[str, Any]]:
    if DB.exists():
        return json.loads(DB.read_text() or "[]")
    return []

def _save(items: list[dict[str, Any]]) -> None:
    DB.write_text(json.dumps(items, indent=2))

def register_tools(mcp) -> None:
    """Register the four expense tools on any FastMCP server. Identical for local and remote."""

    @mcp.tool
    def add_expense(amount: float, category: str, note: str = "") -> dict[str, Any]:
        """Record one expense and return it with its new id."""
        if amount <= 0:
            raise ValueError("amount must be greater than 0")
        with _lock:
            items = _load()
            eid = max((e["id"] for e in items), default=0) + 1
            item = {"id": eid, "amount": round(float(amount), 2),
                    "category": category.strip().lower(), "note": note.strip(),
                    "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
            items.append(item); _save(items)
        return item

    @mcp.tool
    def list_expenses(category: str = "") -> list[dict[str, Any]]:
        """List all expenses, or only those in one category."""
        c = category.strip().lower()
        return [e for e in _load() if not c or e["category"] == c]

    @mcp.tool
    def total_by_category() -> dict[str, float]:
        """Return the summed amount for each category."""
        out: dict[str, float] = {}
        for e in _load():
            out[e["category"]] = round(out.get(e["category"], 0.0) + e["amount"], 2)
        return out

    @mcp.tool
    def delete_expense(expense_id: int) -> dict[str, Any]:
        """Delete one expense by id."""
        with _lock:
            items = _load()
            keep = [e for e in items if e["id"] != expense_id]
            _save(keep)
        return {"deleted": len(items) - len(keep), "id": expense_id}