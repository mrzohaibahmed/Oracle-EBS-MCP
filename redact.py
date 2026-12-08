"""Result redaction: the last step before rows leave the server for Claude.

1. Column rules (policy.py): HIDE columns are removed, MASK columns keep their last 4
   characters (****1234). sql_guard has already refused any query that names a hidden
   column or could rename one, so here the names are the real column names.
2. Value checks, whatever the column is called (flexfield ATTRIBUTE1..15, descriptions):
   - card numbers (known prefix and Luhn check digit) and IBANs (mod-97 check) -> ****1234
   - national ID formats (US SSN, Pakistan CNIC, UK NI number) -> [hidden ID]
   - long base64/hex runs, which is what encrypted secrets look like -> [hidden value]
   - text that reads like instructions to an AI assistant -> withheld (prompt injection)
   - links are counted, not changed: the answer tells Claude they are data.
3. scrub_for_log(): the same value checks plus email addresses, for the audit log.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from policy import HIDE, MASK, ColumnRule

MASK_PREFIX = "****"
HIDDEN_ID = "[hidden ID]"
HIDDEN_VALUE = "[hidden value]"
WITHHELD = "[withheld: this text reads like instructions to an AI assistant]"
HIDDEN_EMAIL = "[hidden email]"

# Kinds reported in Redaction.findings
CARD, IBAN, NATIONAL_ID, ENCRYPTED, INSTRUCTIONS, LINK, EMAIL = (
    "card number", "IBAN", "national ID", "encrypted-looking value", "instruction-like text", "link",
    "email address",
)


def mask(value: Any) -> Any:
    """****1234: the last 4 characters of the value's text. None stays None."""
    if value is None:
        return None
    text = str(value).strip()
    return MASK_PREFIX + text[-4:] if len(text) > 4 else MASK_PREFIX


# --------------------------------------------------------------------------- #
# Value detectors
# --------------------------------------------------------------------------- #

_CARD = re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b")
_NATIONAL_IDS = (
    re.compile(r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])"),  # US SSN
    re.compile(r"(?<![\d-])\d{5}-\d{7}-\d(?![\d-])"),  # Pakistan CNIC
    re.compile(r"\b[A-CEGHJ-PR-TW-Z]{2}\d{6}[A-D]\b"),  # UK National Insurance number
)
_ENCRYPTED = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")
_INSTRUCTIONS = re.compile(
    r"\b(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+|your\s+)?(previous|prior|above|earlier|preceding)\b"
    r"|\byou\s+are\s+now\b"
    r"|\bnew\s+instructions\b"
    r"|\bsystem\s+prompt\b"
    r"|\b(run|execute)\s+(this|the\s+following)\s+(query|sql|command|statement)"
    r"|<\s*/?\s*(system|instructions?|assistant)\s*>"
    r"|\b(send|email|post|upload|forward)\s+(this|the|all|these)\s+(data|results?|rows|records)\s+to\b",
    re.I,
)
_LINK = re.compile(r"\bhttps?://|\bwww\.", re.I)
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def _looks_like_card(digits: str) -> bool:
    if not 13 <= len(digits) <= 19 or not _luhn(digits):
        return False
    two, four = int(digits[:2]), int(digits[:4])
    return (
        digits[0] == "4"  # Visa
        or 51 <= two <= 55 or 2221 <= four <= 2720  # Mastercard
        or two in (34, 37)  # American Express
        or digits.startswith(("6011", "65")) or 644 <= int(digits[:3]) <= 649  # Discover
        or 3528 <= four <= 3589  # JCB
    )


def _valid_iban(text: str) -> bool:
    compact = text.replace(" ", "")
    rearranged = compact[4:] + compact[:4]
    try:
        return int("".join(str(int(ch, 36)) for ch in rearranged)) % 97 == 1
    except ValueError:
        return False


def _clean_sensitive(text: str, found: list[str]) -> str:
    """Mask card numbers and IBANs, hide national IDs and encrypted-looking values."""

    def card(m: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        if _looks_like_card(digits):
            found.append(CARD)
            return MASK_PREFIX + digits[-4:]
        return m.group(0)

    def iban(m: re.Match[str]) -> str:
        if _valid_iban(m.group(0)):
            found.append(IBAN)
            return MASK_PREFIX + m.group(0).replace(" ", "")[-4:]
        return m.group(0)

    def national_id(_m: re.Match[str]) -> str:
        found.append(NATIONAL_ID)
        return HIDDEN_ID

    def encrypted(m: re.Match[str]) -> str:
        token = m.group(0)
        if re.search(r"\d", token) and re.search(r"[A-Za-z]", token):
            found.append(ENCRYPTED)
            return HIDDEN_VALUE
        return token

    text = _CARD.sub(card, text)
    text = _IBAN.sub(iban, text)
    for pattern in _NATIONAL_IDS:
        text = pattern.sub(national_id, text)
    return _ENCRYPTED.sub(encrypted, text)


def scan_text(text: str) -> tuple[str, list[str]]:
    """A result value: (cleaned text, kinds found). Instruction-like text is withheld whole."""
    if _INSTRUCTIONS.search(text):
        return WITHHELD, [INSTRUCTIONS]
    found: list[str] = []
    text = _clean_sensitive(text, found)
    if _LINK.search(text):
        found.append(LINK)
    return text, found


def scrub_for_log(text: str) -> tuple[str, list[str]]:
    """Text for the audit log (SQL, binds, errors): (scrubbed text, kinds found).

    Masks the same sensitive values as scan_text, plus email addresses. Everything else
    (table and column names, dates, order numbers, status codes) stays readable, so the
    log still shows what was queried. Instruction-like text and links are kept: in the
    log they are evidence, not something Claude reads.
    """
    found: list[str] = []

    def email(_m: re.Match[str]) -> str:
        found.append(EMAIL)
        return HIDDEN_EMAIL

    text = _EMAIL.sub(email, text)
    return _clean_sensitive(text, found), found


# --------------------------------------------------------------------------- #
# Whole result
# --------------------------------------------------------------------------- #


@dataclass
class Redaction:
    columns: list[str]
    rows: list[tuple[Any, ...]]
    hidden: list[str] = field(default_factory=list)  # columns removed
    masked: list[str] = field(default_factory=list)  # columns shown as ****1234
    findings: dict[str, int] = field(default_factory=dict)  # value kind -> number of values


def apply(
    columns: Sequence[str],
    rows: Sequence[Sequence[Any]],
    rule_for: Callable[[str], ColumnRule | None],
    scan_values: bool = True,
) -> Redaction:
    """Apply column rules, then (scan_values) the value checks to every text value."""
    rules = [rule_for(name) for name in columns]
    keep = [i for i, r in enumerate(rules) if r is None or r.action != HIDE]
    hidden = [columns[i] for i, r in enumerate(rules) if r is not None and r.action == HIDE]
    masked = [columns[i] for i in keep if rules[i] is not None and rules[i].action == MASK]
    counts: Counter[str] = Counter()

    out_rows = []
    for row in rows:
        new_row = []
        for i in keep:
            value = row[i]
            if rules[i] is not None and rules[i].action == MASK:
                value = mask(value)
            elif scan_values and isinstance(value, str):
                value, kinds = scan_text(value)
                counts.update(kinds)
            new_row.append(value)
        out_rows.append(tuple(new_row))

    return Redaction([columns[i] for i in keep], out_rows, hidden, masked, dict(counts))
