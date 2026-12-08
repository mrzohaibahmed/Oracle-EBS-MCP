"""Append-only audit trail: one JSON line per database request, in audit.log
(logs/ next to this file, or MCP_AUDIT_LOG_DIR).

Each line has: ts (UTC, ISO 8601), tool, status (OK | BLOCKED | ERROR), and
where relevant sql, params, rows, truncated, ms, error, and hidden, masked and
findings (what the data protection changed in the result). Personal data typed
into a query (card numbers, IBANs, national IDs, email addresses) is masked
before writing, and masked_in_log says what was masked. Rotates at 10 MB,
keeping 10 old files.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import os
from collections import Counter
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

import redact


def _log_dir() -> Path:
    """MCP_AUDIT_LOG_DIR if set (the Claude Desktop extension sets it outside the
    extension folder, which is replaced on update), else logs/ next to this file."""
    raw = os.getenv("MCP_AUDIT_LOG_DIR", "").strip()
    if raw and not (raw.startswith("${") and raw.endswith("}")):
        return Path(os.path.expanduser(raw))
    return Path(__file__).resolve().parent / "logs"


LOG_DIR = _log_dir()
LOG_FILE = LOG_DIR / "audit.log"

_logger: logging.Logger | None = None


def _get_logger() -> logging.Logger:
    global _logger
    if _logger is None:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        logger = logging.getLogger("oracle_ebs_mcp.audit")
        logger.setLevel(logging.INFO)
        logger.propagate = False  # never to stdout/stderr: stdout is the MCP channel
        handler = RotatingFileHandler(LOG_FILE, maxBytes=10 * 1024 * 1024, backupCount=10, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        _logger = logger
    return _logger


# Fields that can hold values typed into a query (or echoed back by Oracle).
SCRUBBED_FIELDS = ("sql", "params", "reason", "error")
NOT_LOGGED = "[not logged: could not be checked for personal data]"


def _scrub(value: Any, found: list[str]) -> Any:
    """Mask personal data in a field: text, or the values inside binds (dict/list)."""
    if isinstance(value, str):
        text, kinds = redact.scrub_for_log(value)
        found.extend(kinds)
        return text
    if isinstance(value, dict):
        return {k: _scrub(v, found) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub(v, found) for v in value]
    return value


def record(tool: str, status: str, **fields: Any) -> None:
    """Write one audit line. Never raises: auditing must not break a query.

    Card numbers, IBANs, national IDs, email addresses and encrypted-looking values in
    the SQL, binds, reasons and errors are masked before writing (redact.scrub_for_log);
    the line then carries masked_in_log with what was masked. Table and column names,
    dates, order numbers and other values stay readable.
    """
    entry = {
        "ts": dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds"),
        "tool": tool,
        "status": status,
    }
    found: list[str] = []
    for key, value in fields.items():
        if value is None:
            continue
        if key in SCRUBBED_FIELDS:
            try:
                value = _scrub(value, found)
            except Exception:  # noqa: BLE001 - never write a value that was not checked
                value = NOT_LOGGED
        entry[key] = value
    if found:
        entry["masked_in_log"] = dict(Counter(found))
    try:
        _get_logger().info(json.dumps(entry, default=str, ensure_ascii=False))
    except Exception:  # noqa: BLE001 - disk full, permissions, etc.
        logging.getLogger("oracle_ebs_mcp").exception("Could not write audit log")
