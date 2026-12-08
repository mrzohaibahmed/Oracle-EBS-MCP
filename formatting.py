"""Compact markdown rendering of query results."""

from __future__ import annotations

import datetime as dt
from collections.abc import Sequence
from decimal import Decimal
from typing import Any

DEFAULT_CELL_CHARS = 80
MAX_OUTPUT_CHARS = 60_000  # keep one tool result well inside the model's context
ELLIPSIS = "…"


def format_value(value: Any, max_chars: int = DEFAULT_CELL_CHARS) -> str:
    """One cell: readable, single-line, markdown-safe, truncated."""
    if value is None:
        text = ""  # Oracle stores '' as NULL, so blank is accurate
    elif isinstance(value, dt.datetime):
        text = value.strftime("%Y-%m-%d") if value.time() == dt.time() else value.strftime("%Y-%m-%d %H:%M:%S")
    elif isinstance(value, dt.date):
        text = value.isoformat()
    elif isinstance(value, Decimal):
        text = format(value.normalize(), "f") if value == value.to_integral() else format(value, "f")
    elif isinstance(value, float):
        text = repr(value) if value != int(value) or abs(value) >= 1e16 else str(int(value))
    elif isinstance(value, bytes):
        text = value.hex().upper()  # RAW columns (GUIDs etc.)
        if len(value) > 32:
            text = f"<{len(value):,} bytes> {value[:16].hex().upper()}"
    else:
        text = str(value)

    text = text.replace("\r\n", " ").replace("\n", " ").replace("\r", " ").replace("\t", " ")
    if len(text) > max_chars:
        text = text[: max_chars - 1].rstrip() + ELLIPSIS
    return text.replace("|", "\\|")


def markdown_table(
    columns: Sequence[str],
    rows: Sequence[Sequence[Any]],
    max_cell_chars: int = DEFAULT_CELL_CHARS,
    max_chars: int = MAX_OUTPUT_CHARS,
) -> tuple[str, int]:
    """Render rows as a markdown table.

    Returns (table, rows_shown). rows_shown < len(rows) when the output-size
    budget ran out.
    """
    if not columns:
        return "_(no columns)_", 0
    header = "| " + " | ".join(format_value(c, max_cell_chars) for c in columns) + " |"
    divider = "|" + "|".join("---" for _ in columns) + "|"
    lines = [header, divider]
    size = len(header) + len(divider) + 2
    shown = 0
    for row in rows:
        line = "| " + " | ".join(format_value(v, max_cell_chars) for v in row) + " |"
        if size + len(line) + 1 > max_chars and shown > 0:
            break
        lines.append(line)
        size += len(line) + 1
        shown += 1
    if not rows:
        lines.append("| " + " | ".join("" for _ in columns) + " |")
    return "\n".join(lines), shown


def result_footer(shown: int, fetched: int, truncated: bool, cap: int, elapsed_ms: float) -> str:
    """Status line under a result table."""
    parts = [f"{shown} row{'s' if shown != 1 else ''}"]
    if shown < fetched:
        parts.append(f"output trimmed to fit (fetched {fetched})")
    if truncated:
        parts.append(f"more rows exist: capped at {cap}; add filters or aggregate")
    parts.append(f"{elapsed_ms:,.0f} ms")
    return "_" + " · ".join(parts) + "_"
