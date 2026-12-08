"""Read-only database layer for the Oracle EBS MCP server.

Database.run_readonly() is the ONLY code path that executes SQL. For each call it:
  1. runs sql_guard.validate() (deny by default) and logs any rejection,
  2. wraps the query with a :max_rows cap (FETCH FIRST, or ROWNUM on 11g),
  3. rolls back, runs SET TRANSACTION READ ONLY, executes, fetches,
  4. rolls back again. Nothing in this project ever commits.

The pool's session callback only sets call_timeout and the module tag. The
MCP_RO account itself holds read grants only (see README): the last line of defence.
"""

from __future__ import annotations

import os
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import oracledb
from dotenv import load_dotenv

import audit
import redact
from sql_guard import MAX_ROWS_BIND, GuardError, RowLimitStyle, column_rules_for, style_for_version, validate, wrap

PROJECT_DIR = Path(__file__).resolve().parent

# Fetch CLOBs as str and BLOBs as bytes instead of LOB locators, so results can
# be rendered directly (and no LOB locator outlives the cursor).
oracledb.defaults.fetch_lobs = False
# Fetch NUMBER as Decimal (exact) rather than float, so amounts are not rounded.
oracledb.defaults.fetch_decimals = True

APP_MODULE = "oracle-ebs-mcp"  # shows in V$SESSION.MODULE so DBAs can see us

# Ceiling for the server's own data-dictionary queries (describe_table on a
# 400-column EBS table, for example). User queries are capped at MAX_ROWS.
METADATA_MAX_ROWS = 2000


# --- account check (Database.check_account) ---------------------------------- #

# Never acceptable as the server's account, whatever their grants look like.
FORBIDDEN_ACCOUNTS = frozenset(
    "SYS SYSTEM APPS APPLSYS APPLSYSPUB APPS_NE SYSMAN DBSNMP XDB CTXSYS MDSYS OLAPSYS ORDSYS WMSYS".split()
)
# System privileges a read-only account may hold. Every other one (CREATE ..., any write or
# EXECUTE ANY privilege, SELECT ANY SEQUENCE, which can advance sequences) makes the server refuse
# to run. SELECT/READ ANY TABLE are accepted: they cannot change data, and every query still goes
# through the SQL guard and the data protection. They do expose every schema to anyone who uses
# the account's password in another SQL tool, so object grants remain the better setup.
READ_ONLY_SYS_PRIVS = frozenset({
    "CREATE SESSION", "ALTER SESSION", "SET CONTAINER",
    "SELECT ANY DICTIONARY", "SELECT ANY TABLE", "READ ANY TABLE",
})
POWERFUL_ROLES = frozenset(
    {"DBA", "IMP_FULL_DATABASE", "EXP_FULL_DATABASE", "DATAPUMP_EXP_FULL_DATABASE",
     "DATAPUMP_IMP_FULL_DATABASE", "RESOURCE", "SYSBACKUP", "SYSDG", "SYSKM", "PDB_DBA"}
)


class ConfigError(RuntimeError):
    """A required setting is missing or invalid."""


class DatabaseError(RuntimeError):
    """A database call failed. The message is safe to show to the user."""


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #


def _env(name: str) -> str:
    """An environment variable, trimmed. Unset, blank, or an unfilled ${...} placeholder
    (an optional Claude Desktop extension field left empty) all count as empty."""
    raw = os.getenv(name, "").strip()
    return "" if raw.startswith("${") and raw.endswith("}") else raw


def _int_env(name: str, default: int, minimum: int = 1) -> int:
    raw = _env(name)
    if not raw:
        return default
    try:
        number = float(raw)  # extension number fields may arrive as "200.0"
    except ValueError:
        raise ConfigError(f"{name} must be a whole number, got {raw!r}") from None
    if number != int(number):
        raise ConfigError(f"{name} must be a whole number, got {raw!r}")
    value = int(number)
    if value < minimum:
        raise ConfigError(f"{name} must be at least {minimum}, got {value}")
    return value


def _bool_env(name: str, default: bool = False) -> bool:
    raw = _env(name).lower()
    if not raw:
        return default
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{name} must be true or false, got {raw!r}")


@dataclass(frozen=True)
class Settings:
    user: str
    password: str
    dsn: str
    max_rows: int = 200
    query_timeout_ms: int = 30_000
    thick_mode: bool = False
    client_lib_dir: str | None = None

    @classmethod
    def from_env(cls, env_file: Path | None = None) -> "Settings":
        """Read settings from environment variables.

        Installed as a Claude Desktop extension, the values come from the
        extension's settings (manifest.json user_config -> env). For a source
        checkout, a .env file next to this file fills in anything not already
        set in the environment.
        """
        load_dotenv(env_file or PROJECT_DIR / ".env", override=False)

        missing = [n for n in ("ORACLE_USER", "ORACLE_PASSWORD", "ORACLE_DSN") if not _env(n)]
        if missing:
            raise ConfigError(
                f"Missing required setting(s): {', '.join(missing)}. In Claude Desktop, fill them in under "
                f"Settings > Extensions > Oracle EBS; from source, copy .env.example to .env in {PROJECT_DIR}."
            )

        lib_dir = _env("ORACLE_CLIENT_LIB_DIR") or None
        thick = _bool_env("ORACLE_THICK_MODE", default=lib_dir is not None)  # a client folder implies thick mode
        if thick and lib_dir and not Path(lib_dir).is_dir():
            raise ConfigError(f"ORACLE_CLIENT_LIB_DIR does not exist: {lib_dir}")

        return cls(
            user=_env("ORACLE_USER"),
            password=os.environ["ORACLE_PASSWORD"],  # not trimmed: spaces may be part of it
            dsn=_env("ORACLE_DSN"),
            max_rows=_int_env("MAX_ROWS", 200),
            query_timeout_ms=_int_env("QUERY_TIMEOUT_MS", 30_000, minimum=1000),
            thick_mode=thick,
            client_lib_dir=lib_dir,
        )


# --------------------------------------------------------------------------- #
# Results
# --------------------------------------------------------------------------- #


@dataclass
class QueryResult:
    columns: list[str]
    rows: list[tuple[Any, ...]]
    truncated: bool  # True when more rows existed than were returned
    hidden: list[str] = field(default_factory=list)  # sensitive columns removed (policy.py)
    masked: list[str] = field(default_factory=list)  # sensitive columns shown as ****1234
    findings: dict[str, int] = field(default_factory=dict)  # sensitive values found and cleaned (redact.py)


def _friendly(exc: oracledb.Error, timeout_ms: int) -> DatabaseError:
    """Turn a driver error into a short, clear message."""
    err = exc.args[0] if exc.args else None
    code = getattr(err, "full_code", "") or ""
    message = (getattr(err, "message", None) or str(exc)).strip()
    if code in {"DPY-4024", "ORA-03156", "DPY-4011"} or "call timeout" in message.lower():
        return DatabaseError(
            f"Query cancelled after {timeout_ms / 1000:g}s (QUERY_TIMEOUT_MS). "
            "Narrow it with WHERE filters on indexed columns or ask for fewer rows."
        )
    if code == "ORA-01456":
        return DatabaseError("Refused by the database: the session is READ ONLY.")
    if code == "ORA-00918":
        return DatabaseError(
            f"{message} The row limit wraps your query, so every selected column needs a "
            "unique name: alias duplicates, e.g. a.org_id AS a_org_id, b.org_id AS b_org_id."
        )
    if code == "ORA-00942":
        return DatabaseError(
            f"{message} The table/view does not exist or MCP_RO has no SELECT grant on it."
        )
    return DatabaseError(message)


# --------------------------------------------------------------------------- #
# Database
# --------------------------------------------------------------------------- #

# Reads back an EXPLAIN PLAN result; validated by sql_guard like everything else.
PLAN_SQL = (
    "SELECT id, parent_id, depth, operation, options, object_owner, object_name, "
    "cardinality, bytes, cost FROM plan_table WHERE statement_id = :sid ORDER BY id"
)


_thick_initialised = False


def _init_thick_mode(lib_dir: str | None) -> None:
    """Switch python-oracledb to thick mode (required for Oracle 11g). Runs once per process."""
    global _thick_initialised
    if _thick_initialised:
        return
    try:
        oracledb.init_oracle_client(lib_dir=lib_dir)
    except oracledb.Error as exc:
        raise ConfigError(
            "ORACLE_THICK_MODE=true but Oracle Instant Client could not be loaded "
            f"(ORACLE_CLIENT_LIB_DIR={lib_dir!r}): {exc}"
        ) from exc
    _thick_initialised = True


class Database:
    """Read-only access to Oracle through a connection pool.

    run_readonly() is the only method that executes SQL. No other code in this
    project calls cursor.execute; tests/test_sql_guard.py checks that.
    """

    def __init__(self, settings: Settings, pool_min: int = 1, pool_max: int = 4) -> None:
        self.settings = settings
        self._pool_min = pool_min
        self._pool_max = pool_max
        self._pool: oracledb.ConnectionPool | None = None
        self._version: str | None = None
        self._style: RowLimitStyle | None = None

    # -- lifecycle ---------------------------------------------------------- #

    def open(self) -> None:
        if self._pool is not None:
            return
        s = self.settings
        if s.thick_mode:
            _init_thick_mode(s.client_lib_dir)
        try:
            self._pool = oracledb.create_pool(
                user=s.user,
                password=s.password,
                dsn=s.dsn,
                min=self._pool_min,
                max=self._pool_max,
                increment=1,
                getmode=oracledb.POOL_GETMODE_TIMEDWAIT,
                wait_timeout=s.query_timeout_ms,  # don't queue forever for a free connection
                session_callback=self._init_session,
                ping_interval=60,
            )
        except oracledb.Error as exc:
            raise _friendly(exc, s.query_timeout_ms) from exc

    def close(self) -> None:
        if self._pool is not None:
            try:
                self._pool.close(force=True)
            finally:
                self._pool = None

    def _init_session(self, conn: oracledb.Connection, requested_tag: str | None) -> None:
        """Pool session_callback for each new session: timeout and module tag only.

        No SQL runs here; run_readonly() starts a READ ONLY transaction for every request.
        """
        conn.call_timeout = self.settings.query_timeout_ms
        conn.module = APP_MODULE

    @contextmanager
    def _connection(self) -> Iterator[oracledb.Connection]:
        """Borrow a pooled connection; roll back on return and drop it if it failed."""
        if self._pool is None:
            self.open()
        assert self._pool is not None
        timeout_ms = self.settings.query_timeout_ms
        try:
            conn = self._pool.acquire()
        except oracledb.Error as exc:
            raise _friendly(exc, timeout_ms) from exc

        healthy = True
        try:
            conn.call_timeout = timeout_ms
            if self._version is None:
                self._version = conn.version  # from the login handshake: no SQL needed
                self._style = style_for_version(self._version)
            yield conn
        except oracledb.Error as exc:
            healthy = False
            raise _friendly(exc, timeout_ms) from exc
        finally:
            try:
                conn.rollback()  # never commit
            except oracledb.Error:
                healthy = False
            if healthy:
                self._pool.release(conn)
            else:
                # A timed-out or broken session is not trusted again.
                try:
                    self._pool.drop(conn)
                except oracledb.Error:
                    pass

    # -- information -------------------------------------------------------- #

    def server_version(self) -> str:
        """Database version, e.g. '19.21.0.0.0' (connects if needed)."""
        if self._version is None:
            with self._connection():
                pass
        assert self._version is not None
        return self._version

    @property
    def row_limit_style(self) -> RowLimitStyle:
        self.server_version()
        assert self._style is not None
        return self._style

    # -- the only way to execute SQL ---------------------------------------- #

    def run_readonly(
        self,
        sql: str,
        *,
        params: dict[str, Any] | None = None,
        max_rows: int | None = None,
        metadata: bool = False,
        explain: bool = False,
        tool: str = "run_query",
    ) -> QueryResult:
        """Validate sql with sql_guard, run it in a READ ONLY transaction, fetch, roll back.

        max_rows may lower the cap but never raise it above MAX_ROWS
        (METADATA_MAX_ROWS for the server's own dictionary queries). The query is
        wrapped with a :max_rows cap of max_rows + 1; the extra row is never
        returned and only signals truncation.

        explain=True returns the optimizer plan rows for sql instead of its data.
        EXPLAIN PLAN must write the plan to PLAN_TABLE (a per-session temporary
        table), which a READ ONLY transaction refuses, so that one statement runs
        in a normal transaction. It never executes the query, the plan is read
        back with a guarded SELECT, and everything is rolled back.

        Every call is audited: BLOCKED (with the reason), ERROR or OK.
        """
        try:
            validated = validate(sql)  # rules 1-7: nothing unvalidated reaches Oracle
        except GuardError as exc:
            audit.record(tool, "BLOCKED", sql=sql, params=params, reason=str(exc))
            raise

        ceiling = METADATA_MAX_ROWS if (metadata or explain) else self.settings.max_rows
        limit = ceiling if max_rows is None else max(1, min(max_rows, ceiling))
        statement_id = "MCP" + uuid.uuid4().hex[:24]  # PLAN_TABLE.STATEMENT_ID is VARCHAR2(30)
        started = time.perf_counter()
        try:
            with self._connection() as conn:
                assert self._style is not None
                if explain:
                    to_run = wrap(validate(PLAN_SQL), self._style)
                    binds: dict[str, Any] = {"sid": statement_id}
                else:
                    to_run = wrap(validated, self._style)
                    binds = dict(params or {})
                binds[MAX_ROWS_BIND] = limit + 1

                cursor = conn.cursor()
                try:
                    conn.rollback()  # SET TRANSACTION must be the first statement of a transaction
                    if explain:
                        cursor.execute(f"EXPLAIN PLAN SET STATEMENT_ID = '{statement_id}' FOR {validated}")
                    else:
                        cursor.execute("SET TRANSACTION READ ONLY")
                    cursor.prefetchrows = limit + 2
                    cursor.arraysize = min(limit + 1, 500)
                    cursor.execute(to_run, binds)
                    columns = [d[0] for d in cursor.description or []]
                    rows = cursor.fetchmany(limit + 1)
                finally:
                    cursor.close()
                    conn.rollback()  # never commit; also discards any PLAN_TABLE rows
        except DatabaseError as exc:
            audit.record(tool, "ERROR", sql=validated, params=params, error=str(exc),
                         ms=round((time.perf_counter() - started) * 1000))
            raise

        truncated = len(rows) > limit
        # Last step before rows leave the server: hide and mask sensitive columns (policy.py)
        # and clean sensitive values (redact.py). The server's own dictionary queries and
        # plans get the column rules only.
        clean = redact.apply(columns, rows[:limit], column_rules_for(validated),
                             scan_values=not (metadata or explain))
        audit.record(tool, "OK", sql=validated, params=params, rows=len(clean.rows), truncated=truncated,
                     hidden=clean.hidden or None, masked=clean.masked or None, findings=clean.findings or None,
                     ms=round((time.perf_counter() - started) * 1000))
        return QueryResult(columns=clean.columns, rows=clean.rows, truncated=truncated,
                           hidden=clean.hidden, masked=clean.masked, findings=clean.findings)

    def check_account(self) -> list[str]:
        """Why this account must not be used, or [] if it looks read-only.

        The server refuses to run when the account is an EBS or Oracle system schema, owns
        tables (so it could write to them), holds a powerful role, a system privilege other
        than READ_ONLY_SYS_PRIVS, or an object privilege other than SELECT/READ.
        A check that cannot run counts as a problem: the server fails closed.
        """
        def q(sql: str) -> list[tuple]:
            return self.run_readonly(sql, metadata=True, tool="account_check").rows

        problems: list[str] = []
        try:
            user = str(q("SELECT SYS_CONTEXT('USERENV', 'SESSION_USER') FROM dual")[0][0]).upper()
            if user in FORBIDDEN_ACCOUNTS:
                problems.append(f"{user} is an EBS or Oracle system account")
            roles = sorted({r[0] for r in q("SELECT role FROM session_roles")} & POWERFUL_ROLES)
            if roles:
                problems.append(f"it has the role(s) {', '.join(roles)}")
            privs = sorted({r[0] for r in q("SELECT privilege FROM session_privs")} - READ_ONLY_SYS_PRIVS)
            if privs:
                problems.append(f"it has system privilege(s) beyond read-only: {', '.join(privs)}")
            obj_privs = sorted(
                {r[0] for r in q("SELECT privilege FROM user_tab_privs_recd WHERE privilege NOT IN ('SELECT', 'READ')")}
                | {r[0] for r in q("SELECT privilege FROM role_tab_privs WHERE privilege NOT IN ('SELECT', 'READ')")}
            )
            if obj_privs:
                problems.append(f"it has object privilege(s) beyond read-only: {', '.join(obj_privs)}")
            owned = int(q("SELECT COUNT(*) FROM user_tables WHERE table_name <> 'PLAN_TABLE'")[0][0])
            if owned:
                problems.append(f"it owns {owned} table(s), so it could change data in them")
        except (DatabaseError, GuardError) as exc:
            problems.append(f"its privileges could not be checked ({exc})")
        return problems

    def describe_session(self) -> QueryResult:
        """Who and where we are connected as, for diagnostics."""
        return self.run_readonly(
            "SELECT SYS_CONTEXT('USERENV','SESSION_USER') AS session_user, "
            "SYS_CONTEXT('USERENV','DB_NAME') AS db_name, "
            "SYS_CONTEXT('USERENV','SERVER_HOST') AS server_host "
            "FROM dual",
            tool="test_connection",
        )
