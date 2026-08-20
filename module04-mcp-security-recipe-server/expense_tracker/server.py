from __future__ import annotations

import json
from datetime import date
from decimal import Decimal
from typing import Annotated, Literal

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from expense_tracker.database import (
    add_expense_record,
    delete_expense_record,
    initialize_database,
    list_expense_records,
    summarize_expense_records,
)


Category = Literal[
    "food",
    "travel",
    "accommodation",
    "software",
    "training",
    "office",
    "other",
]

CATEGORIES = {
    "currency": "INR",
    "categories": [
        {"name": "food", "description": "Meals, snacks, and refreshments"},
        {"name": "travel", "description": "Local or intercity transport"},
        {"name": "accommodation", "description": "Hotel or lodging"},
        {"name": "software", "description": "Software and online services"},
        {"name": "training", "description": "Courses, books, and lab access"},
        {"name": "office", "description": "Office equipment and supplies"},
        {"name": "other", "description": "Expense outside the listed groups"},
    ],
}

mcp = FastMCP(
    name="Local Expense Tracker",
    mask_error_details=True,
)

initialize_database()


@mcp.resource(
    "expense://categories",
    name="Expense Categories",
    description="Read-only list of categories accepted by the expense tools.",
    mime_type="application/json",
    annotations={
        "readOnlyHint": True,
        "idempotentHint": True,
    },
)
def expense_categories() -> str:
    return json.dumps(CATEGORIES, indent=2)


@mcp.tool(
    annotations=ToolAnnotations(
        title="Add Expense",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=False,
    )
)
def add_expense(
    amount: Annotated[
        Decimal,
        Field(
            description="Positive expense amount in INR with at most two decimals.",
            gt=0,
            le=1_000_000,
            decimal_places=2,
        ),
    ],
    category: Annotated[
        Category,
        Field(description="One category from expense://categories."),
    ],
    description: Annotated[
        str,
        Field(
            description="Short explanation of the expense.",
            min_length=1,
            max_length=200,
        ),
    ],
    expense_date: Annotated[
        date | None,
        Field(description="Expense date in YYYY-MM-DD format. Defaults to today."),
    ] = None,
) -> dict:
    """Create one expense record in the local SQLite database."""
    return add_expense_record(
        amount=amount,
        category=category,
        description=description.strip(),
        expense_date=expense_date or date.today(),
    )


@mcp.tool(
    annotations=ToolAnnotations(
        title="List Expenses",
        readOnlyHint=True,
        idempotentHint=True,
        openWorldHint=False,
    )
)
def list_expenses(
    category: Annotated[
        Category | None,
        Field(description="Optional category filter."),
    ] = None,
    start_date: Annotated[
        date | None,
        Field(description="Optional inclusive start date."),
    ] = None,
    end_date: Annotated[
        date | None,
        Field(description="Optional inclusive end date."),
    ] = None,
    limit: Annotated[
        int,
        Field(description="Maximum records to return.", ge=1, le=200),
    ] = 50,
) -> dict:
    """Return expense records using optional category and date filters."""
    if start_date and end_date and start_date > end_date:
        raise ToolError("start_date must be on or before end_date.")

    records = list_expense_records(category, start_date, end_date, limit)
    return {
        "filters": {
            "category": category,
            "start_date": start_date.isoformat() if start_date else None,
            "end_date": end_date.isoformat() if end_date else None,
            "limit": limit,
        },
        "returned": len(records),
        "expenses": records,
    }


@mcp.tool(
    annotations=ToolAnnotations(
        title="Summarize Expenses",
        readOnlyHint=True,
        idempotentHint=True,
        openWorldHint=False,
    )
)
def summarize_expenses(
    start_date: Annotated[
        date | None,
        Field(description="Optional inclusive start date."),
    ] = None,
    end_date: Annotated[
        date | None,
        Field(description="Optional inclusive end date."),
    ] = None,
) -> dict:
    """Summarize local expenses by category for an optional date range."""
    if start_date and end_date and start_date > end_date:
        raise ToolError("start_date must be on or before end_date.")
    return summarize_expense_records(start_date, end_date)


@mcp.tool(
    annotations=ToolAnnotations(
        title="Delete Expense",
        readOnlyHint=False,
        destructiveHint=True,
        idempotentHint=False,
        openWorldHint=False,
    )
)
def delete_expense(
    expense_id: Annotated[
        int,
        Field(description="Exact numeric ID of the expense to delete.", ge=1),
    ],
    confirm: Annotated[
        Literal["DELETE"],
        Field(description='Required confirmation value: "DELETE".'),
    ],
) -> dict:
    """Permanently delete one expense identified by its exact ID."""
    deleted = delete_expense_record(expense_id)
    if not deleted:
        raise ToolError("No expense exists with that ID.")
    return {"deleted": True, "expense_id": expense_id}


if __name__ == "__main__":
    mcp.run()
