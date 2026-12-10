"""SQL guard. DENY BY DEFAULT: a statement reaches Oracle only if it passes every check.

  1. Normalize: comments (-- and /* */) are removed, the text is trimmed; empty
     input and input over 20,000 characters are rejected.
  2. One statement: a ';' anywhere except one trailing ';' (which is removed) is rejected.
  3. The first keyword must be SELECT or WITH.
  4. sqlglot (dialect oracle) must parse it, and the root must be a SELECT
     (with or without WITH) or a UNION of SELECTs.
  5. The whole syntax tree, subqueries and CTEs included, must hold no DML, DDL,
     DCL, transaction control, locking, SELECT INTO or unparsed command node, and
     no table or column owned by an Oracle system schema (SYS, SYSTEM, XDB...),
     however the owner is spelled or quoted.
  5b. Sensitive data (policy.py): a query reading a denied table (session tokens)
     or naming a hidden column (passwords, national IDs, pay...), aliased or not, is
     rejected; SELECT * is rejected where Oracle could rename its columns (set
     operations, WITH column lists). db.run_readonly() hides and masks columns in
     every other SELECT * result.
  5c. Masked columns (bank accounts, card numbers) may appear only in a select
     list, where 7b masks them. Anywhere else (WHERE, JOIN, GROUP BY, HAVING,
     ORDER BY, CONNECT BY...) they are rejected: a filter on the real value would
     let a series of queries work the number out digit by digit.
  6. Keyword scan, case-insensitive, outside string literals, with the quotes
     taken off identifiers ("SYS".X is SYS.X): INSERT, UPDATE,
     DELETE, MERGE, CREATE, DROP, ALTER, TRUNCATE, GRANT, REVOKE, RENAME, COMMIT,
     ROLLBACK, SAVEPOINT, LOCK, EXECUTE, EXEC, CALL, BEGIN, DECLARE, NEXTVAL,
     CURRVAL (a sequence's NEXTVAL is a write), FOR UPDATE,
     WITH FUNCTION, WITH PROCEDURE, DBMS_, UTL_, SYS., AS OF and @ are rejected.
  7. Function calls: calls into packages or schemas (x.f(...)) are rejected, and
     only functions on ALLOWED_FUNCTIONS (Oracle built-ins) may be called.
  7b. Masked columns (bank accounts, card numbers) are rewritten in every select
     list to '****' || their last 4 characters.
  7c. Secret rows: every reference to FND_PROFILE_OPTION_VALUES is replaced by a
     subquery without the rows of password-like profile options (GUEST_USER_PWD...).
  7d. If 7b or 7c changed the query, the SQL sqlglot generates from the tree is
     what runs, so it goes through rules 1-7 again before it is returned.
  8. Rewrite: SELECT * FROM (<query>) FETCH FIRST :max_rows ROWS ONLY
     (11g: SELECT * FROM (<query>) WHERE ROWNUM <= :max_rows).

Checks 6 and 7 use this module's own lexer, which follows Oracle's quoting
rules ('...', q'[...]', N'...', "identifiers"), so they do not depend on how
sqlglot reads the text. What runs is the normalized text inside the wrapper.

db.Database.run_readonly() is the only caller that executes SQL, and it calls
validate() and wrap() first.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError, TokenError

import policy

DIALECT = "oracle"
MAX_SQL_LENGTH = 20_000
MAX_ROWS_BIND = "max_rows"


class GuardError(ValueError):
    """The statement is blocked. The message says why and is safe to show."""


class RowLimitStyle(Enum):
    FETCH_FIRST = "fetch_first"  # Oracle 12c+
    ROWNUM = "rownum"  # Oracle 11g and older


def style_for_version(version: str) -> RowLimitStyle:
    """Row-limit syntax for a server version such as '19.21.0.0.0'. Unknown -> ROWNUM (works everywhere)."""
    try:
        major = int(version.split(".")[0])
    except (ValueError, IndexError, AttributeError):
        return RowLimitStyle.ROWNUM
    return RowLimitStyle.FETCH_FIRST if major >= 12 else RowLimitStyle.ROWNUM


# --------------------------------------------------------------------------- #
# Lexer: splits SQL into code, strings, quoted identifiers and comments
# --------------------------------------------------------------------------- #

_Q_CLOSERS = {"[": "]", "(": ")", "{": "}", "<": ">"}
_IDENT_CHARS = re.compile(r"[A-Za-z0-9_$#]")


def _lex(sql: str) -> list[tuple[str, str]]:
    """Return (kind, text) segments; kind is code, string, ident or comment.

    Follows Oracle rules: '' escapes a quote inside a string, there are no
    backslash escapes, q'X...X' uses a chosen delimiter, "..." is an identifier.
    """
    segments: list[tuple[str, str]] = []
    i, n, code_start = 0, len(sql), 0

    def flush(end: int) -> None:
        if end > code_start:
            segments.append(("code", sql[code_start:end]))

    while i < n:
        ch, nxt = sql[i], sql[i + 1] if i + 1 < n else ""
        if ch == "-" and nxt == "-":
            flush(i)
            end = sql.find("\n", i)
            end = n if end == -1 else end
            segments.append(("comment", sql[i:end]))
            i = code_start = end
        elif ch == "/" and nxt == "*":
            flush(i)
            end = sql.find("*/", i + 2)
            if end == -1:
                raise GuardError("unterminated /* comment.")
            segments.append(("comment", sql[i : end + 2]))
            i = code_start = end + 2
        elif ch == "'":
            # q'X...X' (optionally Nq'...'): the q must be a prefix, not the end of a name.
            def starts_word(pos: int) -> bool:  # no identifier character right before pos
                return pos == 0 or not _IDENT_CHARS.match(sql[pos - 1])

            prefix_len = 0
            if i >= 1 and sql[i - 1] in "qQ" and i - 1 >= code_start:
                if starts_word(i - 1):
                    prefix_len = 1  # q'...'
                elif i >= 2 and sql[i - 2] in "nN" and starts_word(i - 2):
                    prefix_len = 2  # Nq'...'
            if prefix_len:
                flush(i - prefix_len)
                if i + 1 >= n:
                    raise GuardError("unterminated q-quoted string.")
                opener = sql[i + 1]
                closer = _Q_CLOSERS.get(opener, opener)
                end = sql.find(closer + "'", i + 2)
                if end == -1:
                    raise GuardError("unterminated q-quoted string.")
                segments.append(("string", sql[i - prefix_len : end + 2]))
                i = code_start = end + 2
            else:
                flush(i)
                j = i + 1
                while True:
                    j = sql.find("'", j)
                    if j == -1:
                        raise GuardError("unterminated string literal.")
                    if j + 1 < n and sql[j + 1] == "'":
                        j += 2
                        continue
                    break
                segments.append(("string", sql[i : j + 1]))
                i = code_start = j + 1
        elif ch == '"':
            flush(i)
            end = sql.find('"', i + 1)
            if end == -1:
                raise GuardError("unterminated quoted identifier.")
            segments.append(("ident", sql[i : end + 1]))
            i = code_start = end + 1
        else:
            i += 1
    flush(n)
    return segments


# --------------------------------------------------------------------------- #
# Rules 1-3: normalize, single statement, first keyword
# --------------------------------------------------------------------------- #


def normalize(sql: str) -> str:
    """Rules 1 and 2. Returns the query with comments removed, trimmed, no trailing ';'."""
    if not isinstance(sql, str) or not sql.strip():
        raise GuardError("empty query.")
    if len(sql) > MAX_SQL_LENGTH:
        raise GuardError(f"query is {len(sql):,} characters; the limit is {MAX_SQL_LENGTH:,}.")

    # A comment becomes a space, as Oracle treats it: SEL/**/ECT is "SEL ECT", not SELECT.
    text = "".join(" " if kind == "comment" else part for kind, part in _lex(sql)).strip()
    if text.endswith(";"):
        text = text[:-1].rstrip()
    if not text:
        raise GuardError("empty query.")
    if ";" in text:
        raise GuardError("only one statement is allowed: ';' may appear only once, at the very end.")
    return text


_FIRST_WORD = re.compile(r"[A-Za-z_]+")


def _check_first_keyword(text: str) -> None:
    """Rule 3."""
    match = _FIRST_WORD.match(text)
    word = match.group(0).upper() if match else text[:1]
    if word not in {"SELECT", "WITH"}:
        raise GuardError(f"the query must start with SELECT or WITH, not {word!r}.")


# --------------------------------------------------------------------------- #
# Rules 4-5: parse, root type, syntax-tree walk
# --------------------------------------------------------------------------- #


def _types(*names: str) -> tuple[type, ...]:
    return tuple(t for name in names if isinstance(t := getattr(exp, name, None), type))


_FORBIDDEN_NODES: dict[type, str] = {}
for _label, _names in {
    "INSERT": ("Insert", "MultitableInserts"),
    "UPDATE": ("Update",),
    "DELETE": ("Delete",),
    "MERGE": ("Merge",),
    "CREATE": ("Create",),
    "DROP": ("Drop",),
    "ALTER": ("Alter", "AlterColumn", "AlterRename", "RenameTable"),
    "TRUNCATE": ("TruncateTable",),
    "GRANT/REVOKE": ("Grant", "Revoke"),
    "COMMENT": ("Comment",),
    "transaction control": ("Commit", "Rollback", "Transaction"),
    "FOR UPDATE": ("Lock",),
    "SELECT ... INTO": ("Into",),
    "unparsed command": ("Command",),
    "SET/USE/PRAGMA": ("Set", "Use", "Pragma"),
    "COPY/LOAD": ("Copy", "LoadData"),
    "procedure or function definition": ("UserDefinedFunction", "StoredProcedure"),
}.items():
    for _t in _types(*_names):
        _FORBIDDEN_NODES[_t] = _label


def _parse(text: str) -> exp.Expression:
    """Rule 4: parse; exactly one statement whose root is a SELECT or a UNION of SELECTs."""
    try:
        statements = [s for s in sqlglot.parse(text, read=DIALECT) if s is not None]
    except (ParseError, TokenError) as exc:
        detail = str(exc).strip().splitlines()[0][:160] if str(exc).strip() else type(exc).__name__
        raise GuardError(f"the query could not be parsed as Oracle SQL ({detail}).") from None
    if len(statements) != 1:
        raise GuardError("only one statement is allowed.")
    root = statements[0]
    if not _is_select_or_union(root):
        raise GuardError(f"only a SELECT or a UNION of SELECTs is allowed, not {type(root).__name__.upper()}.")
    return root


def _is_select_or_union(node: exp.Expression) -> bool:
    if isinstance(node, exp.Subquery):
        return _is_select_or_union(node.this)
    if isinstance(node, exp.Select):
        return True
    if type(node) is exp.Union:
        return _is_select_or_union(node.left) and _is_select_or_union(node.right)
    return False


# Oracle's own schemas: password hashes (SYS.USER$), db link passwords (SYS.LINK$) and
# other internals. The data dictionary stays readable through its public synonyms
# (ALL_TABLES, ALL_OBJECTS, V$VERSION...), which carry no owner.
SYSTEM_SCHEMAS = frozenset(
    """
    SYS SYSTEM AUDSYS XDB DBSNMP SYSMAN CTXSYS MDSYS MDDATA OLAPSYS ORDSYS ORDDATA ORDPLUGINS
    SI_INFORMTN_SCHEMA WMSYS OUTLN LBACSYS DVSYS DVF GSMADMIN_INTERNAL OJVMSYS APPQOSSYS
    SYSBACKUP SYSDG SYSKM SYSRAC DBSFWUSER REMOTE_SCHEDULER_AGENT EXFSYS ORACLE_OCM OWBSYS
    FLOWS_FILES ANONYMOUS DIP
    """.split()
)


def _check_tree(root: exp.Expression) -> None:
    """Rule 5: nothing but query nodes anywhere, subqueries and CTEs included, and
    nothing owned by a system schema. sqlglot has already taken the quotes off
    names, so "SYS".USER$, sys . user$ and SYS.USER$ are all caught here."""
    for node in root.walk():
        for node_type, label in _FORBIDDEN_NODES.items():
            if isinstance(node, node_type):
                raise GuardError(f"{label} is not allowed (found inside the query).")
        if isinstance(node, (exp.Table, exp.Column)):
            for part in ("catalog", "db"):
                owner = node.text(part).upper()
                if owner in SYSTEM_SCHEMAS:
                    raise GuardError(f"objects owned by the Oracle system schema {owner} cannot be queried.")


# --------------------------------------------------------------------------- #
# Rule 5b: sensitive columns and tables (policy.py) never reach Claude
# --------------------------------------------------------------------------- #


def _policy() -> policy.Policy:
    try:
        return policy.get()
    except policy.PolicyError as exc:
        raise GuardError(f"the data policy file is invalid, so every query is refused: {exc}") from None


def query_tables(root: exp.Expression) -> frozenset[str]:
    """Upper-case names of the tables and views a query reads (CTE names excluded)."""
    cte_names = {cte.alias_or_name.upper() for cte in root.find_all(exp.CTE)}
    return frozenset(t.name.upper() for t in root.find_all(exp.Table) if t.name.upper() not in cte_names)


def is_secret_column(name: str) -> bool:
    """True for a column the policy hides in every query, e.g. FND_USER.ENCRYPTED_USER_PASSWORD."""
    rule = _policy().column_rule(name)
    return rule is not None and rule.action == policy.HIDE and rule.tables is None


def column_rules_for(sql: str) -> Callable[[str], policy.ColumnRule | None]:
    """For db.run_readonly(): the column rule lookup for one validated query's result."""
    pol = _policy()
    try:
        tables: frozenset[str] | None = query_tables(sqlglot.parse_one(sql, read=DIALECT))
    except (ParseError, TokenError):
        tables = None  # unknown: every table-scoped rule applies
    return lambda column: pol.column_rule(column, tables)


def _check_sensitive(root: exp.Expression, pol: policy.Policy, tables: frozenset[str]) -> None:
    """Rule 5b.

    1. A query that reads a denied table (session tokens) is blocked.
    2. A query that names a HIDE column anywhere (select list, WHERE, a function
       argument, a subquery), with or without an alias, is blocked.
    3. SELECT * is allowed: db.run_readonly() hides and masks columns in the result
       by name. That is reliable only while a column keeps its own name, so * is
       blocked where Oracle can rename what it returns: in a UNION/INTERSECT/MINUS
       (names come from the first branch) or under a WITH whose columns are renamed
       (WITH x (a, b) AS (SELECT * ...)).
    MASK columns named in the query are rewritten later (_mask_projections).
    """
    for name in sorted(tables):
        if pol.is_denied_table(name):
            raise GuardError(f"{name} holds session tokens or other secrets and cannot be queried.")
    for column in root.find_all(exp.Column):
        rule = pol.column_rule(column.name, tables)
        if rule is not None and rule.action == policy.HIDE:
            raise GuardError(
                f"column {column.name.upper()} holds {rule.label} data and cannot be queried; "
                "select the other columns instead."
            )
    if not any(isinstance(n, exp.Star) for n in root.walk()):
        return
    if any(isinstance(n, exp.SetOperation) for n in root.walk()):
        raise GuardError("SELECT * cannot be combined with UNION, INTERSECT or MINUS: list the columns instead.")
    for cte in root.find_all(exp.CTE):
        alias = cte.args.get("alias")
        if alias is not None and alias.args.get("columns"):
            raise GuardError("SELECT * cannot be used with a WITH clause that renames its columns: list the columns instead.")


# --------------------------------------------------------------------------- #
# Rule 5c: masked columns may only be selected, never filtered, joined or sorted on
# --------------------------------------------------------------------------- #


def _in_select_list(column: exp.Column) -> bool:
    """True if the column sits in the select list of its nearest SELECT (inside any
    expression there), not in its WHERE, JOIN, GROUP BY, HAVING, ORDER BY or other clause."""
    node: exp.Expression = column
    while node.parent is not None and not isinstance(node.parent, exp.Select):
        node = node.parent
    return node.parent is not None and node.arg_key == "expressions"


def _check_masked_usage(root: exp.Expression, pol: policy.Policy, tables: frozenset[str]) -> None:
    """Rule 5c. In a select list a MASK column is rewritten to ****1234 (rule 7b), whatever
    expression it is in, so nothing there can see the real value. Anywhere else the real
    value would be compared or sorted, and WHERE bank_account_num LIKE '1%', '12%'... would
    give the whole number away one digit at a time. So that is refused."""
    for column in root.find_all(exp.Column):
        rule = pol.column_rule(column.name, tables)
        if rule is not None and rule.action == policy.MASK and not _in_select_list(column):
            raise GuardError(
                f"column {column.name.upper()} holds {rule.label} data, which is masked: it can be selected "
                "(shown as ****1234) but not used in WHERE, JOIN, GROUP BY, HAVING, ORDER BY or other "
                "conditions. Filter on another column instead, such as the account or supplier ID."
            )


# --------------------------------------------------------------------------- #
# Rule 7b: masked columns are rewritten in every select list
# --------------------------------------------------------------------------- #

_MASK_TEMPLATE = "CASE WHEN mask_col IS NULL THEN NULL ELSE '****' || SUBSTR(mask_col, -4) END"


def _masked(column: exp.Column) -> exp.Expression:
    node = sqlglot.parse_one(_MASK_TEMPLATE, read=DIALECT)
    for placeholder in list(node.find_all(exp.Column)):
        placeholder.replace(column.copy())
    return node


def _mask_projections(root: exp.Expression, pol: policy.Policy, tables: frozenset[str]) -> bool:
    """Rule 7b. In every SELECT list (subqueries and CTEs too), a MASK column becomes
    '****' || its last 4 characters, inside whatever expression uses it and whatever its
    alias. WHERE, JOIN, GROUP BY and ORDER BY keep the real value, so filters still work.
    A bare column keeps its name. Returns True if anything changed."""
    changed = False
    for select in list(root.find_all(exp.Select)):
        for index, projection in enumerate(list(select.expressions)):
            columns = [
                c for c in projection.find_all(exp.Column)
                if c.find_ancestor(exp.Select) is select
                and (rule := pol.column_rule(c.name, tables)) is not None and rule.action == policy.MASK
            ]
            if not columns:
                continue
            bare_name = projection.name if isinstance(projection, exp.Column) else None
            for column in columns:
                column.replace(_masked(column))
            if bare_name:
                current = select.expressions[index]
                current.replace(exp.alias_(current.copy(), bare_name))
            changed = True
    return changed


# --------------------------------------------------------------------------- #
# Rule 7c: secret rows (profile options that hold passwords) never reach Claude
# --------------------------------------------------------------------------- #

PROFILE_VALUES_TABLE = "FND_PROFILE_OPTION_VALUES"
SECRET_PROFILE_PATTERN = policy.BUILTIN_SECRET_PROFILE_PATTERN

_PROFILE_FILTER = """
SELECT pv.* FROM {values} pv
 WHERE NOT EXISTS (
       SELECT 1 FROM {options} po
        WHERE po.application_id = pv.application_id
          AND po.profile_option_id = pv.profile_option_id
          AND REGEXP_LIKE(po.profile_option_name, '{pattern}', 'i'))
"""


def _protect_secret_rows(root: exp.Expression, pol: policy.Policy) -> bool:
    """Rule 7c. Every reference to FND_PROFILE_OPTION_VALUES (any schema, or a synonym of
    that name) is replaced by a subquery that leaves out the rows of secret profile
    options, keeping the original alias. So no query, whatever it selects, joins or
    filters on, can return the value of GUEST_USER_PWD or a similar option.
    Returns True if anything changed."""
    cte_names = {cte.alias_or_name.upper() for cte in root.find_all(exp.CTE)}
    targets = [
        t for t in root.find_all(exp.Table)
        if t.name.upper() == PROFILE_VALUES_TABLE and t.name.upper() not in cte_names
    ]
    pattern = pol.secret_profile_pattern
    assert "'" not in pattern  # policy.py only ever builds it from quote-free names
    for table in targets:
        owner = f"{table.db}." if table.db else ""
        filtered = _PROFILE_FILTER.format(
            values=f"{owner}{PROFILE_VALUES_TABLE}",
            options=f"{owner}FND_PROFILE_OPTIONS",
            pattern=pattern,
        )
        subquery = sqlglot.parse_one(filtered, read=DIALECT)
        alias = exp.TableAlias(this=exp.to_identifier(table.alias_or_name))
        table.replace(exp.Subquery(this=subquery, alias=alias))
    return bool(targets)


# --------------------------------------------------------------------------- #
# Rule 6: keyword scan outside string literals
# --------------------------------------------------------------------------- #

_W = r"(?<![A-Za-z0-9_$#])"  # Oracle identifiers include _ $ #: LAST_UPDATE_DATE is not UPDATE
_E = r"(?![A-Za-z0-9_$#])"
_FORBIDDEN_WORDS = (
    "INSERT", "UPDATE", "DELETE", "MERGE", "CREATE", "DROP", "ALTER", "TRUNCATE",
    "GRANT", "REVOKE", "RENAME", "COMMIT", "ROLLBACK", "SAVEPOINT", "LOCK",
    "EXECUTE", "EXEC", "CALL", "BEGIN", "DECLARE",
    "NEXTVAL", "CURRVAL",  # SELECT seq.NEXTVAL advances the sequence: a write
)
_FORBIDDEN_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(rf"{_W}FOR\s+UPDATE{_E}", re.I), "FOR UPDATE"),
    (re.compile(rf"{_W}WITH\s+FUNCTION{_E}", re.I), "WITH FUNCTION"),
    (re.compile(rf"{_W}WITH\s+PROCEDURE{_E}", re.I), "WITH PROCEDURE"),
    (re.compile(rf"{_W}AS\s+OF{_E}", re.I), "AS OF"),
    *[(re.compile(rf"{_W}{w}{_E}", re.I), w) for w in _FORBIDDEN_WORDS],
    (re.compile(rf"{_W}DBMS_", re.I), "DBMS_"),
    (re.compile(rf"{_W}UTL_", re.I), "UTL_"),
    (re.compile(rf"{_W}SYS\s*\.", re.I), "SYS."),
    (re.compile(r"@"), "@ (database link)"),
]


def _code_only(segments: list[tuple[str, str]]) -> str:
    """The SQL with string literals blanked to '' and comments removed."""
    return "".join("''" if kind == "string" else " " if kind == "comment" else part for kind, part in segments)


def _code_unquoted(segments: list[tuple[str, str]]) -> str:
    """Like _code_only, but quoted identifiers lose their quotes, as Oracle reads them:
    "SYS".USER$ is SYS.USER$ and "DBMS_LOB" is DBMS_LOB. For the keyword scan only."""
    return "".join(
        "''" if kind == "string" else " " if kind == "comment" else part[1:-1] if kind == "ident" else part
        for kind, part in segments
    )


def _check_keywords(code: str) -> None:
    for pattern, label in _FORBIDDEN_PATTERNS:
        if pattern.search(code):
            raise GuardError(f"{label} is not allowed.")


# --------------------------------------------------------------------------- #
# Rule 7: function calls
# --------------------------------------------------------------------------- #

ALLOWED_FUNCTIONS = frozenset(
    """
    AVG COUNT MAX MIN SUM MEDIAN STDDEV STDDEV_POP STDDEV_SAMP VARIANCE VAR_POP VAR_SAMP
    CORR COVAR_POP COVAR_SAMP LISTAGG PERCENTILE_CONT PERCENTILE_DISC APPROX_COUNT_DISTINCT
    RANK DENSE_RANK ROW_NUMBER NTILE LAG LEAD FIRST_VALUE LAST_VALUE NTH_VALUE CUME_DIST
    PERCENT_RANK RATIO_TO_REPORT GROUPING GROUPING_ID GROUP_ID ROLLUP CUBE
    ABS CEIL FLOOR ROUND TRUNC MOD REMAINDER POWER SQRT EXP LN LOG SIGN BITAND WIDTH_BUCKET
    SIN COS TAN ASIN ACOS ATAN ATAN2 SINH COSH TANH NANVL
    ASCII CHR CONCAT INITCAP LOWER UPPER LPAD RPAD LTRIM RTRIM TRIM REPLACE TRANSLATE
    SUBSTR SUBSTRB INSTR INSTRB LENGTH LENGTHB SOUNDEX NLS_UPPER NLS_LOWER NLS_INITCAP
    REGEXP_LIKE REGEXP_SUBSTR REGEXP_INSTR REGEXP_REPLACE REGEXP_COUNT RAWTOHEX HEXTORAW
    ADD_MONTHS LAST_DAY MONTHS_BETWEEN NEXT_DAY EXTRACT NEW_TIME FROM_TZ TZ_OFFSET
    NUMTODSINTERVAL NUMTOYMINTERVAL TO_DSINTERVAL TO_YMINTERVAL SYS_EXTRACT_UTC
    TO_CHAR TO_DATE TO_NUMBER TO_TIMESTAMP TO_TIMESTAMP_TZ TO_CLOB TO_NCHAR
    TO_BINARY_DOUBLE TO_BINARY_FLOAT ROWIDTOCHAR CHARTOROWID CAST
    NVL NVL2 NULLIF COALESCE LNNVL DECODE GREATEST LEAST
    SYS_CONTEXT ORA_HASH VSIZE DUMP SYS_GUID SYS_CONNECT_BY_PATH
    JSON_VALUE JSON_QUERY JSON_EXISTS
    """.split()
)

# Words that may precede "(" without being a function call.
_NOT_CALLS = frozenset(
    """
    IN EXISTS AS FROM JOIN ON AND OR NOT WHERE SELECT WHEN THEN ELSE UNION ALL ANY SOME
    OVER GROUP KEEP PARTITION PIVOT UNPIVOT SAMPLE SEED USING HAVING DISTINCT BY SETS
    LIKE BETWEEN WITH TABLE LATERAL PRIOR IS FOR
    """.split()
)
# Data types take a "(" after AS (CAST) or RETURNING (JSON_VALUE), and interval fields after TO or a literal.
_TYPE_NAMES = frozenset(
    "NUMBER VARCHAR2 VARCHAR NVARCHAR2 CHAR NCHAR RAW TIMESTAMP FLOAT DECIMAL INTEGER INTERVAL".split()
)
_INTERVAL_FIELDS = frozenset("YEAR MONTH DAY HOUR MINUTE SECOND".split())

_TOKEN = re.compile(r'"[^"]*"|[A-Za-z][A-Za-z0-9_$#]*|\d+(?:\.\d+)?|\'\'|\S')


def _check_function_calls(code: str, cte_names: set[str]) -> None:
    tokens = _TOKEN.findall(code)
    for i, tok in enumerate(tokens[:-1]):
        if tokens[i + 1] != "(" or not (tok[0].isalpha() or tok.startswith('"')):
            continue
        name = tok.strip('"').upper()
        prev = tokens[i - 1].upper() if i else ""
        if prev == ".":
            j = i
            while j >= 2 and tokens[j - 1] == "." and (tokens[j - 2][0].isalnum() or tokens[j - 2].startswith('"')):
                j -= 2
            dotted = "".join(tokens[j : i + 1])
            raise GuardError(f"calls into packages or schemas are not allowed ({dotted}(...)).")
        if tok.startswith('"'):
            raise GuardError(f"calling a quoted name ({tok}) is not allowed.")
        if name in _NOT_CALLS or name in cte_names:
            continue
        if name in _TYPE_NAMES and prev in {"AS", "RETURNING"}:
            continue
        if name in _INTERVAL_FIELDS and (prev == "TO" or prev == "''"):
            continue
        if name not in ALLOWED_FUNCTIONS:
            raise GuardError(f"function {name} is not on the allowlist of Oracle built-ins.")


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #


def _check(text: str) -> tuple[exp.Expression, policy.Policy, frozenset[str]]:
    """Rules 3-7 on normalized text. Returns the parsed tree, the policy and the tables read."""
    _check_first_keyword(text)  # rule 3
    root = _parse(text)  # rule 4
    _check_tree(root)  # rule 5
    pol = _policy()
    tables = query_tables(root)
    _check_sensitive(root, pol, tables)  # rule 5b
    _check_masked_usage(root, pol, tables)  # rule 5c
    segments = _lex(text)
    _check_keywords(_code_unquoted(segments))  # rule 6
    cte_names = {cte.alias_or_name.upper() for cte in root.find_all(exp.CTE)}
    _check_function_calls(_code_only(segments), cte_names)  # rule 7
    return root, pol, tables


def validate(sql: str) -> str:
    """Run rules 1-7. Returns the normalized query, or raises GuardError with the reason."""
    text = normalize(sql)  # rules 1, 2
    root, pol, tables = _check(text)  # rules 3-7
    changed = _mask_projections(root, pol, tables)  # rule 7b
    changed = _protect_secret_rows(root, pol) or changed  # rule 7c
    if not changed:
        return text
    # Rule 7d: the text generated from the rewritten tree is what runs, so check it again.
    try:
        rewritten = normalize(root.sql(dialect=DIALECT))
        _check(rewritten)
    except GuardError as exc:
        raise GuardError(f"the query failed the checks after its sensitive columns were protected ({exc})") from None
    return rewritten


def wrap(validated_sql: str, style: RowLimitStyle = RowLimitStyle.FETCH_FIRST) -> str:
    """Rule 8: cap rows with the :max_rows bind. The caller binds max_rows."""
    if style is RowLimitStyle.ROWNUM:
        wrapped = f"SELECT * FROM (\n{validated_sql}\n) WHERE ROWNUM <= :{MAX_ROWS_BIND}"
    else:
        wrapped = f"SELECT * FROM (\n{validated_sql}\n) FETCH FIRST :{MAX_ROWS_BIND} ROWS ONLY"
    root = _parse(wrapped)  # the wrapper must itself be a single plain SELECT
    _check_tree(root)
    return wrapped


@dataclass(frozen=True)
class GuardedQuery:
    sql: str  # wrapped SQL to execute (needs :max_rows bound)
    validated: str  # the normalized query that passed rules 1-7


def guard(sql: str, style: RowLimitStyle = RowLimitStyle.FETCH_FIRST) -> GuardedQuery:
    """validate() then wrap()."""
    validated = validate(sql)
    return GuardedQuery(sql=wrap(validated, style), validated=validated)
