"""Sensitive-data policy: which columns are hidden or masked, which tables are off limits,
and which EBS profile options hold secrets.

The built-in rules below always apply. A policy file (JSON) can add rules, never remove
them. Its path is MCP_POLICY_FILE, or policy.json next to this file. A policy file that
cannot be read or is invalid makes every query fail (sql_guard turns PolicyError into a
GuardError): the server never runs with fewer rules than intended.

Policy file format (every key optional; patterns are Python regular expressions matched
against the whole upper-case name):

    {
      "hide_columns": ["XX_.*_SECRET"],
      "mask_columns": ["XX_VENDOR_ACCOUNT_REF"],
      "deny_tables": ["XX_INTEGRATION_CREDENTIALS"],
      "secret_profile_options": ["XX_API_KEY"]
    }

hide: the column never reaches Claude (a query naming it is refused; SELECT * drops it).
mask: only the last 4 characters reach Claude, as ****1234.
"""

from __future__ import annotations

import json
import os
import re
import threading
from dataclasses import dataclass
from pathlib import Path

HIDE = "hide"
MASK = "mask"

PROJECT_DIR = Path(__file__).resolve().parent
POLICY_ENV = "MCP_POLICY_FILE"


class PolicyError(ValueError):
    """The policy file is unreadable or invalid. The message is safe to show."""


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.I)


@dataclass(frozen=True)
class ColumnRule:
    label: str  # shown to the user, e.g. "pay"
    action: str  # HIDE or MASK
    pattern: re.Pattern[str]  # matched against the whole column name
    tables: re.Pattern[str] | None = None  # rule applies only when the query uses a matching table
    exceptions: frozenset[str] = frozenset()  # names the pattern matches that stay visible

    def matches(self, column: str, tables: frozenset[str] | None) -> bool:
        name = column.strip().strip('"').upper()
        if name in self.exceptions or not self.pattern.fullmatch(name):
            return False
        if self.tables is None or tables is None:  # unknown tables: apply the rule (safe side)
            return True
        return any(self.tables.fullmatch(t) for t in tables)


# Columns about a password rather than the password itself.
SAFE_PASSWORD_COLUMNS = frozenset(
    """
    PASSWORD_DATE PASSWORD_LIFESPAN_DAYS PASSWORD_LIFESPAN_ACCESSES PASSWORD_ACCESSES_LEFT
    PASSWORD_CHANGE_DATE PASSWORD_VERSIONS
    """.split()
)

# Order matters: the first matching rule wins, so HIDE rules come before MASK rules.
BUILTIN_RULES: tuple[ColumnRule, ...] = (
    ColumnRule("password or secret", HIDE, _rx(r".*(PASSWORD|PASSWD|PWD|ENCRYPTED).*"),
               exceptions=SAFE_PASSWORD_COLUMNS),
    ColumnRule("session token", HIDE, _rx(r"XSID|.*COOKIE.*|.*SESSION_TOKEN.*")),
    ColumnRule("personal identifier", HIDE, _rx(
        r"NATIONAL_IDENTIFIER|NATIONAL_ID(_.*)?|SSN|SOCIAL_SECURITY.*|NI_NUMBER|PASSPORT_NUM.*"
        r"|.*TAX_REFERENCE.*|TAXPAYER_ID|NUM_1099|JGZZ_FISCAL_CODE")),
    ColumnRule("date of birth", HIDE, _rx(r"DATE_OF_BIRTH|BIRTH_DATE|DOB")),
    ColumnRule("pay", HIDE, _rx(r".*SALARY.*")),
    # Payroll results and element entries use generic names (RESULT_VALUE, AMOUNT): hidden only
    # in queries on payroll tables, so order, invoice and GL amounts stay visible elsewhere.
    ColumnRule("pay", HIDE, _rx(r".*VALUE|.*AMOUNT.*"), tables=_rx(r"PAY_.*|PER_PAY_.*")),
    ColumnRule("bank account", MASK, _rx(r".*BANK_ACCOUNT_NUM.*|IBAN(_.*)?|.*_IBAN|.*ROUTING_NUM.*")),
    ColumnRule("card number", MASK, _rx(r".*CARD_NUM.*|CCNUMBER|.*CC_NUM.*")),
)

# Tables that hold live session tokens: anyone holding one can act as that signed-in EBS user.
BUILTIN_DENY_TABLES: tuple[re.Pattern[str], ...] = (_rx(r"ICX_SESSIONS|ICX_SESSION_ATTRIBUTES|ICX_TRANSACTIONS"),)

# Profile options whose value is a secret (GUEST_USER_PWD holds the GUEST password as plain text).
# Used inside SQL (REGEXP_LIKE), so it must never contain a quote.
BUILTIN_SECRET_PROFILE_PATTERN = "PASSWORD|PASSWD|PWD|SECRET|CREDENTIAL|TOKEN|WALLET"

_PROFILE_NAME = re.compile(r"[A-Z][A-Z0-9_$#]{0,79}")


@dataclass(frozen=True)
class Policy:
    rules: tuple[ColumnRule, ...]
    deny_tables: tuple[re.Pattern[str], ...]
    secret_profile_options: tuple[str, ...]  # exact names added by the policy file
    source: str  # "built-in" or the policy file's path

    def column_rule(self, column: str, tables: frozenset[str] | None = None) -> ColumnRule | None:
        """The rule for a column, or None. tables: the tables the query uses (None = unknown)."""
        for rule in self.rules:
            if rule.matches(column, tables):
                return rule
        return None

    def is_denied_table(self, name: str) -> bool:
        bare = name.strip().strip('"').upper()
        return any(p.fullmatch(bare) for p in self.deny_tables)

    @property
    def secret_profile_pattern(self) -> str:
        """Oracle regex (case-insensitive) for secret profile option names. Quote-free by construction."""
        extra = "".join(f"|^{name}$" for name in self.secret_profile_options)
        return BUILTIN_SECRET_PROFILE_PATTERN + extra


BUILTIN = Policy(BUILTIN_RULES, BUILTIN_DENY_TABLES, (), "built-in")


def policy_path() -> Path:
    raw = os.getenv(POLICY_ENV, "").strip()
    if raw and not (raw.startswith("${") and raw.endswith("}")):  # unfilled extension placeholder
        return Path(os.path.expanduser(raw))
    return PROJECT_DIR / "policy.json"


def _patterns(data: dict, key: str) -> list[re.Pattern[str]]:
    values = data.get(key, [])
    if not isinstance(values, list) or not all(isinstance(v, str) and v.strip() for v in values):
        raise PolicyError(f"{key} must be a list of non-empty strings.")
    out = []
    for value in values:
        try:
            out.append(_rx(value.strip()))
        except re.error as exc:
            raise PolicyError(f"{key}: {value!r} is not a valid pattern ({exc}).") from None
    return out


def load(path: Path) -> Policy:
    """The built-in policy plus the file's additions. No file: the built-in policy."""
    if not path.exists():
        return BUILTIN
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PolicyError(f"cannot read {path}: {exc}") from None
    if not isinstance(data, dict):
        raise PolicyError(f"{path} must hold a JSON object.")
    unknown = set(data) - {"hide_columns", "mask_columns", "deny_tables", "secret_profile_options"}
    if unknown:
        raise PolicyError(f"{path}: unknown key(s) {', '.join(sorted(unknown))}.")

    extra_rules = [ColumnRule("restricted by policy", HIDE, p) for p in _patterns(data, "hide_columns")]
    extra_rules += [ColumnRule("restricted by policy", MASK, p) for p in _patterns(data, "mask_columns")]
    hides = [r for r in extra_rules if r.action == HIDE]
    masks = [r for r in extra_rules if r.action == MASK]
    builtin_hides = tuple(r for r in BUILTIN_RULES if r.action == HIDE)
    builtin_masks = tuple(r for r in BUILTIN_RULES if r.action == MASK)

    names = data.get("secret_profile_options", [])
    if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        raise PolicyError("secret_profile_options must be a list of profile option names.")
    names = [n.strip().upper() for n in names]
    bad = [n for n in names if not _PROFILE_NAME.fullmatch(n)]
    if bad:
        raise PolicyError(f"secret_profile_options: {', '.join(bad)} is not a profile option name.")

    return Policy(
        rules=builtin_hides + tuple(hides) + builtin_masks + tuple(masks),
        deny_tables=BUILTIN_DENY_TABLES + tuple(_patterns(data, "deny_tables")),
        secret_profile_options=tuple(names),
        source=str(path),
    )


_lock = threading.Lock()
_current: Policy | None = None


def get() -> Policy:
    """The policy in force, loaded once per process. Raises PolicyError if the file is invalid."""
    global _current
    with _lock:
        if _current is None:
            _current = load(policy_path())
        return _current


def reset() -> None:
    """Forget the loaded policy (tests, or after the file changed)."""
    global _current
    with _lock:
        _current = None
