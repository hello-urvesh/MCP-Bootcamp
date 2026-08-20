from __future__ import annotations

from pathlib import Path

import pytest

from module14_monitoring.expense_server import ExpenseStore


def test_real_persistence_and_summary_inputs(tmp_path: Path) -> None:
    store = ExpenseStore(tmp_path / "expenses.json")
    first = store.add(
        amount=125.25,
        category="food",
        merchant="Cafe",
        occurred_on="2026-08-19",
        note="Breakfast",
    )
    store.add(
        amount=50.0,
        category="travel",
        merchant="Metro",
        occurred_on="2026-08-19",
        note="Transit",
    )
    rows = store.list(month="2026-08", category=None, limit=20)
    assert len(rows) == 2
    assert sum(row["amount"] for row in rows) == 175.25
    assert store.delete(first["expense_id"])["deleted"] is True
    assert len(store.list(month=None, category=None, limit=20)) == 1


@pytest.mark.parametrize("amount", [0, -1, 1_000_001])
def test_invalid_amounts_are_rejected(tmp_path: Path, amount: float) -> None:
    store = ExpenseStore(tmp_path / "expenses.json")
    with pytest.raises(ValueError):
        store.add(
            amount=amount,
            category="other",
            merchant="Test Merchant",
            occurred_on="2026-08-19",
            note="",
        )
