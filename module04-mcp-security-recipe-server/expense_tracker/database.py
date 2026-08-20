from __future__ import annotations

import sqlite3
from datetime import date, datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_PATH = PROJECT_ROOT / "data" / "expenses.db"


def connect() -> sqlite3.Connection:
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database() -> None:
    with connect() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS expenses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                amount_cents INTEGER NOT NULL CHECK (amount_cents > 0),
                category TEXT NOT NULL,
                description TEXT NOT NULL,
                expense_date TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )


def decimal_to_cents(amount: Decimal) -> int:
    quantized = amount.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    return int(quantized * 100)


def cents_to_string(amount_cents: int) -> str:
    return f"{Decimal(amount_cents) / Decimal(100):.2f}"


def add_expense_record(
    amount: Decimal,
    category: str,
    description: str,
    expense_date: date,
) -> dict:
    created_at = datetime.now(timezone.utc).isoformat()
    amount_cents = decimal_to_cents(amount)

    with connect() as connection:
        cursor = connection.execute(
            """
            INSERT INTO expenses (
                amount_cents,
                category,
                description,
                expense_date,
                created_at
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                amount_cents,
                category,
                description,
                expense_date.isoformat(),
                created_at,
            ),
        )
        expense_id = int(cursor.lastrowid)

    return {
        "id": expense_id,
        "amount": cents_to_string(amount_cents),
        "currency": "INR",
        "category": category,
        "description": description,
        "expense_date": expense_date.isoformat(),
        "created_at": created_at,
    }


def list_expense_records(
    category: str | None,
    start_date: date | None,
    end_date: date | None,
    limit: int,
) -> list[dict]:
    conditions: list[str] = []
    parameters: list[object] = []

    if category is not None:
        conditions.append("category = ?")
        parameters.append(category)
    if start_date is not None:
        conditions.append("expense_date >= ?")
        parameters.append(start_date.isoformat())
    if end_date is not None:
        conditions.append("expense_date <= ?")
        parameters.append(end_date.isoformat())

    where_clause = ""
    if conditions:
        where_clause = " WHERE " + " AND ".join(conditions)

    query = (
        "SELECT id, amount_cents, category, description, expense_date, created_at "
        "FROM expenses"
        + where_clause
        + " ORDER BY expense_date DESC, id DESC LIMIT ?"
    )
    parameters.append(limit)

    with connect() as connection:
        rows = connection.execute(query, parameters).fetchall()

    return [
        {
            "id": row["id"],
            "amount": cents_to_string(row["amount_cents"]),
            "currency": "INR",
            "category": row["category"],
            "description": row["description"],
            "expense_date": row["expense_date"],
            "created_at": row["created_at"],
        }
        for row in rows
    ]


def summarize_expense_records(
    start_date: date | None,
    end_date: date | None,
) -> dict:
    conditions: list[str] = []
    parameters: list[object] = []

    if start_date is not None:
        conditions.append("expense_date >= ?")
        parameters.append(start_date.isoformat())
    if end_date is not None:
        conditions.append("expense_date <= ?")
        parameters.append(end_date.isoformat())

    where_clause = ""
    if conditions:
        where_clause = " WHERE " + " AND ".join(conditions)

    query = (
        "SELECT category, COUNT(*) AS expense_count, "
        "SUM(amount_cents) AS total_cents "
        "FROM expenses"
        + where_clause
        + " GROUP BY category ORDER BY total_cents DESC"
    )

    with connect() as connection:
        rows = connection.execute(query, parameters).fetchall()

    categories = [
        {
            "category": row["category"],
            "expense_count": row["expense_count"],
            "total": cents_to_string(row["total_cents"]),
            "currency": "INR",
        }
        for row in rows
    ]
    grand_total_cents = sum(row["total_cents"] for row in rows)

    return {
        "period": {
            "start_date": start_date.isoformat() if start_date else None,
            "end_date": end_date.isoformat() if end_date else None,
        },
        "expense_count": sum(row["expense_count"] for row in rows),
        "grand_total": cents_to_string(grand_total_cents),
        "currency": "INR",
        "categories": categories,
    }


def delete_expense_record(expense_id: int) -> bool:
    with connect() as connection:
        cursor = connection.execute(
            "DELETE FROM expenses WHERE id = ?",
            (expense_id,),
        )
        return cursor.rowcount == 1
