"""db.Database.run_readonly against a fake driver (no Oracle needed).

Proves: the guard runs before any connection is used; each request does
rollback -> SET TRANSACTION READ ONLY -> wrapped query with :max_rows -> rollback;
nothing commits; the row cap holds; blocked, failed and successful requests are
all audited; broken sessions are dropped.
"""

import oracledb
import pytest

import audit
import db
from db import Database, DatabaseError, Settings
from sql_guard import GuardError


class FakeCursor:
    def __init__(self, conn):
        self.conn = conn
        self.description = None
        self.prefetchrows = self.arraysize = None

    def execute(self, sql, params=None):
        self.conn.log.append(("execute", sql, dict(params or {})))
        if self.conn.fail_on and self.conn.fail_on in sql:
            raise oracledb.DatabaseError("ORA-03156: call timeout")
        self.description = [(c,) for c in self.conn.columns]

    def fetchmany(self, n):
        self.conn.log.append(("fetchmany", n))
        return self.conn.rows[:n]

    def close(self):
        self.conn.log.append(("close",))


class FakeConn:
    def __init__(self, rows=None, fail_on=None, version="19.21.0.0.0", columns=("A", "B")):
        self.rows = rows or []
        self.columns = columns
        self.fail_on = fail_on
        self.version = version
        self.log = []
        self.call_timeout = None
        self.module = None

    def cursor(self):
        return FakeCursor(self)

    def rollback(self):
        self.log.append(("rollback",))

    def commit(self):  # pragma: no cover - must never be called
        raise AssertionError("commit() called")


class FakePool:
    def __init__(self, conn):
        self.conn = conn
        self.acquired = self.released = self.dropped = 0

    def acquire(self):
        self.acquired += 1
        return self.conn

    def release(self, c):
        self.released += 1

    def drop(self, c):
        self.dropped += 1


SETTINGS = Settings(user="u", password="p", dsn="d", max_rows=5, query_timeout_ms=30000)


@pytest.fixture
def events(monkeypatch):
    seen = []
    monkeypatch.setattr(audit, "record", lambda tool, status, **f: seen.append((tool, status, f)))
    return seen


def make_db(conn):
    d = Database(SETTINGS)
    d._pool = FakePool(conn)
    return d


def executed(conn):
    return [e[1] for e in conn.log if e[0] == "execute"]


def test_order_is_rollback_readonly_query_rollback(events):
    conn = FakeConn(rows=[(1, 2)])
    make_db(conn).run_readonly("SELECT a, b FROM t")
    kinds = [e[0] for e in conn.log]
    assert kinds[0] == "rollback"
    assert executed(conn) == [
        "SET TRANSACTION READ ONLY",
        "SELECT * FROM (\nSELECT a, b FROM t\n) FETCH FIRST :max_rows ROWS ONLY",
    ]
    assert kinds[-1] == "rollback"
    assert conn.call_timeout == 30000


def test_max_rows_bind_is_cap_plus_one(events):
    conn = FakeConn(rows=[(i, i) for i in range(50)])
    result = make_db(conn).run_readonly("SELECT a FROM t")
    query = next(e for e in conn.log if e[0] == "execute" and "max_rows" in e[1])
    assert query[2] == {"max_rows": 6}
    assert len(result.rows) == 5 and result.truncated
    assert ("fetchmany", 6) in conn.log


def test_11g_uses_rownum(events):
    conn = FakeConn(version="11.2.0.4.0")
    make_db(conn).run_readonly("SELECT a FROM t")
    assert executed(conn)[-1].endswith("WHERE ROWNUM <= :max_rows")


def test_caller_cannot_raise_cap(events):
    conn = FakeConn(rows=[(i, i) for i in range(50)])
    assert len(make_db(conn).run_readonly("SELECT a FROM t", max_rows=10_000).rows) == 5


def test_metadata_ceiling_is_separate_and_bounded(events):
    conn = FakeConn(rows=[(i, i) for i in range(5000)])
    result = make_db(conn).run_readonly("SELECT a FROM all_tab_columns", max_rows=10_000, metadata=True)
    assert len(result.rows) == db.METADATA_MAX_ROWS and result.truncated


def test_params_are_bound_alongside_max_rows(events):
    conn = FakeConn()
    make_db(conn).run_readonly("SELECT a FROM t WHERE owner = :owner", params={"owner": "PO"})
    query = next(e for e in conn.log if e[0] == "execute" and ":owner" in e[1])
    assert query[2] == {"owner": "PO", "max_rows": 6}


@pytest.mark.parametrize(
    "sql",
    ["DELETE FROM t", "BEGIN NULL; END;", "SELECT 1 FROM dual; DROP TABLE t", "SELECT * FROM t FOR UPDATE", ""],
)
def test_blocked_sql_never_touches_the_database_and_is_audited(events, sql):
    conn = FakeConn()
    d = make_db(conn)
    with pytest.raises(GuardError):
        d.run_readonly(sql, tool="run_query")
    assert d._pool.acquired == 0 and conn.log == []
    tool, status, fields = events[-1]
    assert (tool, status) == ("run_query", "BLOCKED") and fields["reason"]


def test_success_is_audited(events):
    make_db(FakeConn(rows=[(1, 1)])).run_readonly("SELECT a FROM t", tool="describe_table")
    tool, status, fields = events[-1]
    assert (tool, status, fields["rows"], fields["sql"]) == ("describe_table", "OK", 1, "SELECT a FROM t")


def test_timeout_is_clear_audited_and_session_dropped(events):
    conn = FakeConn(fail_on="FROM big")
    d = make_db(conn)
    with pytest.raises(DatabaseError, match="QUERY_TIMEOUT_MS"):
        d.run_readonly("SELECT * FROM big")
    assert d._pool.dropped == 1 and d._pool.released == 0
    assert events[-1][1] == "ERROR"


def test_explain_runs_explain_plan_then_guarded_plan_query(events):
    conn = FakeConn(rows=[(0, None, 0, "SELECT STATEMENT", None, None, None, 1, 10, 2)])
    make_db(conn).run_readonly("SELECT * FROM t", explain=True, tool="explain_plan")
    stmts = executed(conn)
    assert stmts[0].startswith("EXPLAIN PLAN SET STATEMENT_ID = 'MCP")
    assert stmts[0].endswith("FOR SELECT * FROM t")
    assert "SET TRANSACTION READ ONLY" not in stmts  # PLAN_TABLE insert needs a normal transaction
    assert "FROM plan_table WHERE statement_id = :sid" in stmts[1]
    assert [e[0] for e in conn.log][-1] == "rollback"


def test_explain_refuses_non_select(events):
    conn = FakeConn()
    with pytest.raises(GuardError):
        make_db(conn).run_readonly("DELETE FROM t", explain=True)
    assert conn.log == []


def test_session_callback_runs_no_sql():
    conn = FakeConn()
    Database(SETTINGS)._init_session(conn, None)
    assert conn.call_timeout == 30000 and conn.module == db.APP_MODULE
    assert conn.log == []


def test_server_version_needs_no_sql():
    conn = FakeConn(version="11.2.0.4.0")
    d = make_db(conn)
    assert d.server_version() == "11.2.0.4.0"
    assert executed(conn) == []
    assert d.row_limit_style.value == "rownum"


def test_missing_settings_give_clear_error(monkeypatch, tmp_path):
    for n in ("ORACLE_USER", "ORACLE_PASSWORD", "ORACLE_DSN"):
        monkeypatch.delenv(n, raising=False)
    with pytest.raises(db.ConfigError, match="ORACLE_USER, ORACLE_PASSWORD, ORACLE_DSN"):
        Settings.from_env(tmp_path / "missing.env")


def test_settings_parse(monkeypatch, tmp_path):
    env = tmp_path / ".env"
    env.write_text("ORACLE_USER=MCP_RO\nORACLE_PASSWORD=x\nORACLE_DSN=h:1521/s\nMAX_ROWS=50\nORACLE_THICK_MODE=false\n")
    names = ("ORACLE_USER", "ORACLE_PASSWORD", "ORACLE_DSN", "MAX_ROWS", "QUERY_TIMEOUT_MS", "ORACLE_THICK_MODE")
    for n in names:
        monkeypatch.setenv(n, "placeholder")  # registers the var so monkeypatch restores it afterwards
        monkeypatch.delenv(n)
    s = Settings.from_env(env)
    assert (s.user, s.max_rows, s.query_timeout_ms, s.thick_mode) == ("MCP_RO", 50, 30000, False)


def test_select_star_result_has_password_columns_removed(events):
    conn = FakeConn(
        rows=[(1, "JSMITH", "ZG1A-not-real", "ZH7D-not-real", "j@x")],
        columns=("USER_ID", "USER_NAME", "ENCRYPTED_FOUNDATION_PASSWORD", "ENCRYPTED_USER_PASSWORD", "EMAIL_ADDRESS"),
    )
    result = make_db(conn).run_readonly("SELECT * FROM applsys.fnd_user")
    assert result.columns == ["USER_ID", "USER_NAME", "EMAIL_ADDRESS"]
    assert result.rows == [(1, "JSMITH", "j@x")]
    assert result.hidden == ["ENCRYPTED_FOUNDATION_PASSWORD", "ENCRYPTED_USER_PASSWORD"]
    ok = [f for _, status, f in events if status == "OK"]
    assert ok and ok[0]["hidden"] == result.hidden


def test_no_redaction_leaves_result_unchanged(events):
    conn = FakeConn(rows=[(1, 2)])
    result = make_db(conn).run_readonly("SELECT a, b FROM t")
    assert result.columns == ["A", "B"] and result.rows == [(1, 2)] and result.hidden == []
