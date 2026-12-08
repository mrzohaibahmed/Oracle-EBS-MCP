"""Append-only audit trail: one JSON line per database request, in audit.log
(logs/ next to this file, or MCP_AUDIT_LOG_DIR).

Each line has: ts (UTC, ISO 8601), tool, status (OK | BLOCKED | ERROR), and
where relevant sql, params, rows, truncated, ms, error. Rotates at 10 MB,
keeping 10 old files.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import os
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any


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


def record(tool: str, status: str, **fields: Any) -> None:
    """Write one audit line. Never raises: auditing must not break a query."""
    entry = {
        "ts": dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds"),
        "tool": tool,
        "status": status,
    }
    entry.update({k: v for k, v in fields.items() if v is not None})
    try:
        _get_logger().info(json.dumps(entry, default=str, ensure_ascii=False))
    except Exception:  # noqa: BLE001 - disk full, permissions, etc.
        logging.getLogger("oracle_ebs_mcp").exception("Could not write audit log")
