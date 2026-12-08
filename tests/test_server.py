"""server.py tools end to end: MCPServer.call_tool -> real Database.run_readonly
(guard, wrap, READ ONLY, audit) -> a fake connection that answers by SQL fragment."""

import asyncio
import datetime as dt
import json
import logging
from decimal import Decimal

import oracledb
import pytest
from mcp.server.mcpserver.exceptions import ToolError

import audit
import server
from db import Database, Settings
from formatting import format_value, markdown_table
from sql_guard import RowLimitStyle, guard


class RoutingConn:
    """Returns rows by SQL fragment; records every executed statement and its binds."""

    def __init__(self, routes, fail, version):
        self.routes, self.fail, self.version = routes, fail, version
        self.calls = []
        self.call_timeout = self.module = None

    def cursor(self):
        conn = self

        class Cursor:
            description = None
            prefetchrows = arraysize = None
            _rows: list = []

            def execute(self, sql, params=None):
                conn.calls.append((sql, dict(params or {})))
                if sql == "SET TRANSACTION READ ONLY" or sql.startswith("EXPLAIN PLAN"):
                    return
                for fragment, message in conn.fail.items():
                    if fragment in sql:
                        raise oracledb.DatabaseError(message)
                for fragment, (columns, rows) in conn.routes.items():
                    if fragment in sql:
                        self.description = [(c,) for c in columns]
                        self._rows = list(rows)
                        return
                self.description, self._rows = [("X",)], []

            def fetchmany(self, n):
                return self._rows[:n]

            def close(self):
                pass

        return Cursor()

    def rollback(self):
        pass


class FakePool:
    def __init__(self, conn):
        self.conn = conn

    def acquire(self):
        return self.conn

    def release(self, c):
        pass

    def drop(self, c):
        pass


def make_db(routes=None, fail=None, max_rows=200, version="19.21.0.0.0"):
    d = Database(Settings(user="MCP_RO", password="x", dsn="d", max_rows=max_rows))
    d._pool = FakePool(RoutingConn(routes or {}, fail or {}, version))
    return d


def queries(d):
    """Executed statements other than SET TRANSACTION / EXPLAIN PLAN."""
    return [c for c in d._pool.conn.calls if c[0] != "SET TRANSACTION READ ONLY" and not c[0].startswith("EXPLAIN")]


@pytest.fixture
def fake(monkeypatch):
    events = []
    monkeypatch.setattr(audit, "record", lambda tool, status, **f: events.append((tool, status, f)))

    def install(d):
        monkeypatch.setattr(server.STATE, "db", d)
        return events

    return install


def call(tool, **args):
    result = asyncio.run(server.mcp.call_tool(tool, args))
    assert not result.is_error
    return result.content[0].text


def call_error(tool, **args) -> str:
    with pytest.raises(ToolError) as info:
        asyncio.run(server.mcp.call_tool(tool, args))
    return str(info.value)


# ---- the server's own SQL must pass the guard ----------------------------- #

DICTIONARY_SQL = [v for k, v in vars(server).items() if k.startswith("SQL_")]


@pytest.mark.parametrize("sql", DICTIONARY_SQL)
@pytest.mark.parametrize("style", list(RowLimitStyle))
def test_dictionary_queries_pass_the_guard(sql, style):
    guard(sql, style)


def test_plan_query_passes_the_guard():
    import db

    guard(db.PLAN_SQL)


def test_all_tools_registered_and_read_only():
    tools = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
    assert set(tools) == {"list_schemas", "list_tables", "describe_table", "search_objects", "run_query", "explain_plan"}
    for t in tools.values():
        assert t.annotations.read_only_hint is True and t.annotations.destructive_hint is False


# ---- run_query ------------------------------------------------------------ #


def test_run_query_returns_markdown_and_audits(fake):
    d = make_db(routes={"FROM fnd_user": (["USER_NAME", "START_DATE"], [("SYSADMIN", dt.datetime(2020, 1, 1))])})
    events = fake(d)
    text = call("run_query", sql="SELECT user_name, start_date FROM fnd_user")
    assert "| USER_NAME | START_DATE |" in text and "| SYSADMIN | 2020-01-01 |" in text
    sql, binds = queries(d)[0]
    assert sql.endswith(") FETCH FIRST :max_rows ROWS ONLY") and binds == {"max_rows": 201}
    assert events[-1][:2] == ("run_query", "OK") and events[-1][2]["rows"] == 1


def test_run_query_uses_rownum_on_11g(fake):
    d = make_db(version="11.2.0.4.0")
    fake(d)
    call("run_query", sql="SELECT * FROM fnd_user")
    assert queries(d)[0][0].endswith("WHERE ROWNUM <= :max_rows")


def test_run_query_caller_cannot_exceed_max_rows(fake):
    d = make_db(max_rows=50)
    fake(d)
    text = call("run_query", sql="SELECT * FROM t", max_rows=10_000)
    assert queries(d)[0][1]["max_rows"] == 51
    assert "above the server limit" in text


def test_run_query_reports_truncation(fake):
    fake(make_db(routes={"FROM t": (["A"], [(i,) for i in range(9)])}, max_rows=5))
    assert "more rows exist: capped at 5" in call("run_query", sql="SELECT a FROM t")


@pytest.mark.parametrize(
    "sql, reason",
    [
        ("DELETE FROM fnd_user", "start with SELECT or WITH"),
        ("SELECT * FROM t FOR UPDATE", "UPDATE"),
        ("SELECT 1 FROM dual; DROP TABLE t", "one statement"),
        ("BEGIN NULL; END;", "one statement"),
        ("SELECT fnd_profile.value('ORG_ID') FROM dual", "packages or schemas"),
    ],
)
def test_run_query_blocked_message_and_audit(fake, sql, reason):
    d = make_db()
    events = fake(d)
    message = call_error("run_query", sql=sql)
    assert "blocked: " in message and reason in message
    assert d._pool.conn.calls == []  # never reached the database
    assert events[-1][:2] == ("run_query", "BLOCKED") and events[-1][2]["reason"]


def test_run_query_oracle_error_is_clear_and_audited(fake):
    events = fake(make_db(fail={"FROM nope": "ORA-00942: table or view does not exist"}))
    assert "ORA-00942" in call_error("run_query", sql="SELECT * FROM nope")
    assert events[-1][:2] == ("run_query", "ERROR")


def test_run_query_zero_rows_hint(fake):
    fake(make_db())
    assert "_ALL" in call("run_query", sql="SELECT * FROM po_headers")


def test_connection_failure_is_audited(fake, monkeypatch):
    events = fake(make_db())
    monkeypatch.setattr(server.STATE, "db", None)

    def boom():
        raise ToolError("Cannot connect to Oracle at d as MCP_RO: ORA-12541")

    monkeypatch.setattr(server.STATE, "get", boom)
    assert "Cannot connect" in call_error("run_query", sql="SELECT 1 FROM dual")
    assert events[-1][:2] == ("run_query", "ERROR") and events[-1][2]["sql"] == "SELECT 1 FROM dual"


# ---- explain_plan --------------------------------------------------------- #

PLAN_COLUMNS = ["ID", "PARENT_ID", "DEPTH", "OPERATION", "OPTIONS", "OBJECT_OWNER", "OBJECT_NAME", "CARDINALITY", "BYTES", "COST"]


def test_explain_plan(fake):
    d = make_db(
        routes={
            "FROM plan_table": (
                PLAN_COLUMNS,
                [
                    (0, None, 0, "SELECT STATEMENT", None, None, None, Decimal(10), Decimal(500), Decimal(3)),
                    (1, 0, 1, "TABLE ACCESS", "FULL", "APPLSYS", "FND_USER", Decimal(10), Decimal(500), Decimal(3)),
                ],
            )
        }
    )
    events = fake(d)
    text = call("explain_plan", sql="SELECT * FROM fnd_user")
    assert text.startswith("```text") and "TABLE ACCESS FULL" in text and "APPLSYS.FND_USER" in text
    calls = d._pool.conn.calls
    assert calls[0][0].startswith("EXPLAIN PLAN") and calls[0][0].endswith("FOR SELECT * FROM fnd_user")
    assert events[-1][:2] == ("explain_plan", "OK")


def test_explain_plan_blocks_dml(fake):
    d = make_db()
    fake(d)
    assert "blocked: " in call_error("explain_plan", sql="UPDATE t SET a = 1")
    assert d._pool.conn.calls == []


# ---- metadata tools ------------------------------------------------------- #


def test_list_schemas(fake):
    fake(make_db(routes={"GROUP BY owner": (["SCHEMA_NAME", "TABLE_COUNT"], [("AP", 500), ("PO", 400)])}))
    text = call("list_schemas")
    assert "Schemas (2)" in text and "| AP | 500 |" in text


def test_list_tables_binds_owner_and_pattern(fake):
    d = make_db(routes={"o.object_name LIKE": (["NAME", "TYPE"], [("PO_HEADERS_ALL", "TABLE")])})
    fake(d)
    text = call("list_tables", schema="po", name_filter="headers")
    binds = queries(d)[0][1]
    assert binds["owner"] == "PO" and binds["pattern"] == "%HEADERS%"
    assert "PO_HEADERS_ALL" in text


def test_list_tables_rejects_bad_schema_name(fake):
    fake(make_db())
    assert "Invalid schema" in call_error("list_tables", schema="PO; DROP TABLE x")


def test_describe_table_follows_synonym_and_marks_keys(fake):
    d = make_db(
        routes={
            "FROM all_synonyms": (["O", "N", "L"], [("PO", "PO_HEADERS_ALL", None)]),
            "FROM all_tab_columns": (
                ["ID", "NAME", "T", "L", "CL", "CU", "P", "S", "N", "C"],
                [
                    (1, "PO_HEADER_ID", "NUMBER", 22, 0, None, None, Decimal(0), "N", "Unique id"),
                    (2, "SEGMENT1", "VARCHAR2", 20, 20, "B", None, None, "N", "PO number"),
                    (3, "VENDOR_ID", "NUMBER", 22, 0, None, Decimal(15), Decimal(0), "Y", None),
                ],
            ),
            "FROM all_tab_comments": (["TT", "C"], [("TABLE", "Purchase order headers")]),
            "uniqueness = 'UNIQUE'": (["I", "C", "P"], [("PO_HEADERS_U1", "PO_HEADER_ID", 1)]),
            "fnd_foreign_keys": (["K", "C", "RT", "RC"], [("PO_HEADERS_FK1", "VENDOR_ID", "PO_VENDORS", "VENDOR_ID")]),
        },
        fail={"fnd_primary_keys pk": "ORA-00942: table or view does not exist"},
    )
    answers = iter([(["T"], [("SYNONYM",)]), (["T"], [("TABLE",)])])
    conn = d._pool.conn
    original_cursor = conn.cursor

    def cursor():
        cur = original_cursor()
        real_execute = cur.execute

        def execute(sql, params=None):
            if "ORDER BY CASE object_type" in sql:
                conn.calls.append((sql, dict(params or {})))
                cur.description, cur._rows = [("T",)], next(answers)[1]
                return
            real_execute(sql, params)

        cur.execute = execute
        return cur

    conn.cursor = cursor
    fake(d)
    text = call("describe_table", schema="APPS", table="po_headers_all")
    assert "APPS.PO_HEADERS_ALL → PO.PO_HEADERS_ALL" in text
    assert "Purchase order headers" in text
    assert "| 1 | PO_HEADER_ID | INTEGER | NOT NULL | UI | Unique id |" in text
    assert "| 2 | SEGMENT1 | VARCHAR2(20) | NOT NULL |  | PO number |" in text
    assert "NUMBER(15) |  | EBS-FK→PO_VENDORS.VENDOR_ID" in text
    assert "Unique index `PO_HEADERS_U1`" in text


def test_describe_table_accepts_owner_dot_table(fake):
    d = make_db()
    fake(d)
    assert "not found" in call_error("describe_table", schema="", table="ap.ap_invoices_all")
    assert queries(d)[0][1] == {"owner": "AP", "name": "AP_INVOICES_ALL", "max_rows": 6}


def test_describe_table_refuses_synonym_over_db_link(fake):
    fake(
        make_db(
            routes={
                "ORDER BY CASE object_type": (["T"], [("SYNONYM",)]),
                "all_synonyms": (["O", "N", "L"], [("X", "Y", "REMOTE.WORLD")]),
            }
        )
    )
    assert "database link" in call_error("describe_table", schema="APPS", table="REMOTE_T")


def test_search_objects_searches_names_and_comments(fake):
    d = make_db(
        routes={
            "FROM all_objects": (["OWNER", "OBJECT_NAME", "OBJECT_TYPE", "STATUS"], [("AP", "AP_INVOICES_ALL", "TABLE", "VALID")]),
            "FROM all_tab_comments": (["OWNER", "TABLE_NAME", "TABLE_TYPE", "COMMENTS"], [("AP", "AP_INVOICES_ALL", "TABLE", "Detailed invoice records")]),
        }
    )
    fake(d)
    text = call("search_objects", keyword="ap invoices")
    assert queries(d)[0][1]["pattern"] == "%AP%INVOICES%"
    assert "AP_INVOICES_ALL" in text and "Detailed invoice records" in text


def test_search_objects_rejects_unknown_type(fake):
    fake(make_db())
    assert "object_type must be one of" in call_error("search_objects", keyword="x", object_type="JAVA CLASS")


# ---- formatting and audit ------------------------------------------------- #


def test_format_value_types_and_truncation():
    assert format_value(None) == ""
    assert format_value(dt.datetime(2024, 5, 1)) == "2024-05-01"
    assert format_value(dt.datetime(2024, 5, 1, 13, 5, 9)) == "2024-05-01 13:05:09"
    assert format_value(Decimal("100")) == "100"
    assert format_value(Decimal("12.50")) == "12.50"
    assert format_value(b"\x01\xab") == "01AB"
    assert format_value("a|b\nc") == "a\\|b c"
    long = format_value("x" * 500, 20)
    assert len(long) == 20 and long.endswith("…")


def test_markdown_table_respects_output_budget():
    table, shown = markdown_table(["A"], [("x" * 50,)] * 1000, max_chars=2000)
    assert 0 < shown < 1000 and len(table) <= 2000


def test_audit_writes_json_lines(tmp_path, monkeypatch):
    logger = logging.getLogger("oracle_ebs_mcp.audit")
    old_handlers = logger.handlers[:]
    logger.handlers.clear()
    monkeypatch.setattr(audit, "LOG_DIR", tmp_path)
    monkeypatch.setattr(audit, "LOG_FILE", tmp_path / "audit.log")
    monkeypatch.setattr(audit, "_logger", None)
    try:
        audit.record("run_query", "BLOCKED", sql="DELETE FROM t", reason="the query must start with SELECT or WITH")
        for h in logger.handlers:
            h.flush()
        line = json.loads((tmp_path / "audit.log").read_text(encoding="utf-8").strip())
        assert line["tool"] == "run_query" and line["status"] == "BLOCKED"
        assert line["sql"] == "DELETE FROM t" and line["reason"].startswith("the query must")
        assert line["ts"].endswith("+00:00")
    finally:
        for h in logger.handlers:
            h.close()
        logger.handlers[:] = old_handlers


def test_blocked_query_is_reported_as_blocked_even_when_database_is_down(fake, monkeypatch):
    events = fake(make_db())
    monkeypatch.setattr(server.STATE, "db", None)

    def boom():
        raise ToolError("Cannot connect to Oracle at d as MCP_RO: ORA-12541")

    monkeypatch.setattr(server.STATE, "get", boom)
    for tool in ("run_query", "explain_plan"):
        message = call_error(tool, sql="DELETE FROM fnd_user")
        assert "blocked: " in message and "Cannot connect" not in message
        assert events[-1][:2] == (tool, "BLOCKED")
