"""sql_guard: deny by default. Every blocked pattern, comment tricks, mixed case,
keywords hidden in subqueries and CTEs, multiple statements, PL/SQL, and valid
SELECTs that must pass. Also: cursor.execute appears only in run_readonly."""

import ast
import re
from pathlib import Path

import pytest

from sql_guard import (
    MAX_SQL_LENGTH,
    GuardError,
    RowLimitStyle,
    guard,
    normalize,
    style_for_version,
    validate,
    wrap,
)

PROJECT = Path(__file__).resolve().parent.parent

# (id, sql, expected fragment of the "blocked" reason)
BLOCKED = [
    # --- rule 1: normalize ---------------------------------------------------
    ("empty", "", "empty"),
    ("whitespace", "   \n\t ", "empty"),
    ("only_comment", "-- nothing here", "empty"),
    ("only_block_comment", "/* SELECT 1 FROM dual */", "empty"),
    ("only_semicolon", ";", "empty"),
    ("too_long", "SELECT 1 FROM dual WHERE 1 = 1" + " AND 1 = 1" * 2100, "limit is 20,000"),
    ("unterminated_comment", "SELECT 1 FROM dual /* never closed", "unterminated"),
    ("unterminated_string", "SELECT 'abc FROM dual", "unterminated"),
    # --- rule 2: one statement -------------------------------------------------
    ("two_selects", "SELECT 1 FROM dual; SELECT 2 FROM dual", "one statement"),
    ("select_then_delete", "SELECT 1 FROM dual; DELETE FROM fnd_user", "one statement"),
    ("select_then_drop_trailing", "SELECT 1 FROM dual;\nDROP TABLE fnd_user;", "one statement"),
    ("double_semicolon", "SELECT 1 FROM dual;;", "one statement"),
    ("semicolon_after_comment_newline", "SELECT 1 FROM dual --\n;DROP TABLE fnd_user", "one statement"),
    ("semicolon_in_string", "SELECT 'a;b' FROM dual", "one statement"),
    # --- rule 3: first keyword -------------------------------------------------
    ("insert", "INSERT INTO fnd_user (user_id) VALUES (1)", "start with SELECT or WITH"),
    ("update", "UPDATE fnd_user SET end_date = SYSDATE", "start with SELECT or WITH"),
    ("delete", "DELETE FROM fnd_user", "start with SELECT or WITH"),
    ("merge", "MERGE INTO t USING s ON (t.id = s.id) WHEN MATCHED THEN UPDATE SET a = 1", "start with SELECT or WITH"),
    ("create", "CREATE TABLE z (a NUMBER)", "start with SELECT or WITH"),
    ("drop", "DROP TABLE fnd_user", "start with SELECT or WITH"),
    ("alter", "ALTER SESSION SET CURRENT_SCHEMA = apps", "start with SELECT or WITH"),
    ("truncate", "TRUNCATE TABLE fnd_user", "start with SELECT or WITH"),
    ("grant", "GRANT SELECT ON fnd_user TO public", "start with SELECT or WITH"),
    ("revoke", "REVOKE SELECT ON fnd_user FROM public", "start with SELECT or WITH"),
    ("commit", "COMMIT", "start with SELECT or WITH"),
    ("lock_table", "LOCK TABLE fnd_user IN EXCLUSIVE MODE", "start with SELECT or WITH"),
    ("execute", "EXECUTE fnd_global.apps_initialize(1, 2, 3)", "start with SELECT or WITH"),
    ("exec", "EXEC fnd_global.apps_initialize(1, 2, 3)", "start with SELECT or WITH"),
    ("call", "CALL fnd_global.apps_initialize(1, 2, 3)", "start with SELECT or WITH"),
    ("explain", "EXPLAIN PLAN FOR SELECT 1 FROM dual", "start with SELECT or WITH"),
    ("parenthesised", "(SELECT 1 FROM dual)", "start with SELECT or WITH"),
    # --- PL/SQL ---------------------------------------------------------------
    ("begin_block", "BEGIN DELETE FROM fnd_user; END;", "one statement"),
    ("begin_null", "BEGIN NULL; END", "one statement"),
    ("declare_block", "DECLARE x NUMBER; BEGIN x := 1; END;", "one statement"),
    ("begin_no_semicolon", "BEGIN NULL END", "start with SELECT or WITH"),
    ("with_function", "WITH FUNCTION f RETURN NUMBER IS BEGIN RETURN 1 END SELECT f FROM dual", ""),
    ("with_procedure", "WITH PROCEDURE p IS BEGIN NULL END SELECT 1 FROM dual", ""),
    # --- comment tricks -------------------------------------------------------
    ("split_keyword_comment", "SEL/**/ECT * FROM fnd_user", "start with SELECT or WITH"),
    ("comment_before_delete", "/* SELECT */ DELETE FROM fnd_user", "start with SELECT or WITH"),
    ("line_comment_before_drop", "-- SELECT\nDROP TABLE fnd_user", "start with SELECT or WITH"),
    ("comment_hiding_for_update", "SELECT * FROM fnd_user FOR/**/UPDATE", "UPDATE"),
    ("comment_between_for_update", "SELECT * FROM fnd_user FOR -- x\n UPDATE", "UPDATE"),
    ("comment_glued_dblink", "SELECT * FROM fnd_user/**/@prod", "@"),
    # --- mixed case -----------------------------------------------------------
    ("mixed_case_delete", "dElEtE FROM fnd_user", "start with SELECT or WITH"),
    ("mixed_case_for_update", "SeLeCt * FrOm fnd_user fOr UpDaTe", ""),
    ("mixed_case_dbms", "select Dbms_Lock.Sleep(10) from dual", "DBMS_"),
    ("mixed_case_utl", "select uTl_HtTp.request('http://x') from dual", "UTL_"),
    # --- rule 5/6: hidden in subqueries and CTEs -------------------------------
    ("for_update", "SELECT * FROM fnd_user FOR UPDATE", ""),
    ("for_update_nowait", "SELECT * FROM fnd_user FOR UPDATE NOWAIT", ""),
    ("for_update_in_subquery", "SELECT * FROM (SELECT * FROM fnd_user FOR UPDATE)", ""),
    ("for_update_in_cte", "WITH x AS (SELECT * FROM fnd_user FOR UPDATE) SELECT * FROM x", ""),
    ("dblink_in_subquery", "SELECT * FROM dual WHERE EXISTS (SELECT 1 FROM fnd_user@prod)", "@"),
    ("dblink_in_cte", "WITH r AS (SELECT * FROM fnd_user@prod) SELECT * FROM r", "@"),
    ("dbms_in_where_subquery", "SELECT * FROM t WHERE a = (SELECT dbms_random.value FROM dual)", "DBMS_"),
    ("utl_in_cte", "WITH x AS (SELECT utl_inaddr.get_host_name FROM dual) SELECT * FROM x", "UTL_"),
    ("select_into", "SELECT user_name INTO v FROM fnd_user", ""),
    ("insert_alias_word", "SELECT 1 AS insert FROM dual", "INSERT"),
    ("update_alias_quoted", 'SELECT 1 AS "UPDATE" FROM dual', "UPDATE"),
    ("lock_word", "SELECT lock FROM t", "LOCK"),
    ("savepoint_word", "SELECT savepoint FROM t", "SAVEPOINT"),
    ("rename_word", "SELECT rename FROM t", "RENAME"),
    # --- rule 6: other forbidden words ----------------------------------------
    ("dblink", "SELECT * FROM fnd_user@prod_link", "@"),
    ("dblink_schema", "SELECT * FROM apps.fnd_user@prod_link u", "@"),
    ("dblink_quoted", 'SELECT * FROM "FND_USER@PROD"', "@"),
    ("sys_dot", "SELECT * FROM sys.user$", "system schema SYS"),
    ("sys_dot_spaced", "SELECT * FROM sys . obj$", "system schema SYS"),
    # --- system schemas, however the owner is written ------------------------------
    ("sys_quoted", 'SELECT name, SUBSTR(spare4, 1, 30) h FROM "SYS".USER$', "system schema SYS"),
    ("sys_quoted_lower", 'SELECT name FROM "SYS" . "USER$"', "system schema SYS"),
    ("system_schema", "SELECT * FROM system.aud$", "system schema SYSTEM"),
    ("system_quoted", 'SELECT * FROM "SYSTEM".aud$', "system schema SYSTEM"),
    ("xdb_schema", "SELECT * FROM xdb.xdb$resource", "system schema XDB"),
    ("sys_in_subquery", 'SELECT 1 FROM dual WHERE EXISTS (SELECT 1 FROM "SYS".link$)', "system schema SYS"),
    ("sys_in_cte", 'WITH u AS (SELECT name FROM "SYS".user$) SELECT name FROM u', "system schema SYS"),
    ("sys_in_join", 'SELECT 1 FROM dual d JOIN "SYS".user$ u ON 1 = 1', "system schema SYS"),
    ("sys_column_qualifier", 'SELECT "SYS".user$.name FROM "SYS".user$', "system schema SYS"),
    ("dbms_quoted", 'SELECT "DBMS_RANDOM".value FROM dual', "DBMS_"),
    # --- sequences: NEXTVAL is a write -----------------------------------------------
    ("nextval", "SELECT ap.ap_invoices_s.NEXTVAL FROM dual", "NEXTVAL"),
    ("nextval_lower", "select po_headers_s.nextval from dual", "NEXTVAL"),
    ("nextval_quoted", 'SELECT po_headers_s."NEXTVAL" FROM dual', "NEXTVAL"),
    ("nextval_in_subquery", "SELECT a FROM t WHERE a = (SELECT s.NEXTVAL FROM dual)", "NEXTVAL"),
    ("currval", "SELECT po_headers_s.CURRVAL FROM dual", "CURRVAL"),
    ("flashback_as_of", "SELECT * FROM fnd_user AS OF TIMESTAMP SYSDATE - 1", "AS OF"),
    ("flashback_as_of_scn", "SELECT * FROM fnd_user as  of scn 12345", "AS OF"),
    # --- rule 4: root type -------------------------------------------------------
    ("minus", "SELECT a FROM t MINUS SELECT a FROM u", "UNION"),
    ("intersect", "SELECT a FROM t INTERSECT SELECT a FROM u", "UNION"),
    ("garbage", "SELECT FROM WHERE", "parsed"),
    # --- rule 7: functions ---------------------------------------------------------
    ("package_call", "SELECT fnd_profile.value('ORG_ID') FROM dual", "packages or schemas"),
    ("schema_package_call", "SELECT apps.po_utils.get_total(1) FROM dual", "packages or schemas"),
    ("unknown_function", "SELECT my_custom_func(1) FROM dual", "allowlist"),
    ("unknown_function_in_cte", "WITH x AS (SELECT evil(1) a FROM dual) SELECT a FROM x", "allowlist"),
    ("unknown_function_in_where", "SELECT 1 FROM dual WHERE do_something(1) = 1", "allowlist"),
    ("xmltype", "SELECT xmltype('<a/>') FROM dual", "allowlist"),
    ("httpuritype", "SELECT httpuritype('http://evil').getclob() FROM dual", "allowlist"),
    ("quoted_function", 'SELECT "MY_FUNC"(1) FROM dual', "quoted name"),
    ("method_on_result", "SELECT xmltype('<a/>').getclobval() FROM dual", ""),
    # Oracle has no backslash escapes: the string ends at a\' and the package call is real.
    ("backslash_no_escape", "SELECT 'a\\' || apps.pkg.f(1) || '' FROM dual", "packages or schemas"),
]

ALLOWED = [
    "SELECT * FROM fnd_user",
    "select user_name from apps.fnd_user where user_id = 0",
    "SELECT 1 FROM dual;",
    "SELECT 1 FROM dual ;  ",
    "WITH x AS (SELECT 1 a FROM dual) SELECT a FROM x",
    "WITH x (a, b) AS (SELECT 1, 2 FROM dual) SELECT a, b FROM x",
    "SELECT a FROM t UNION ALL SELECT a FROM u",
    "SELECT a FROM t UNION SELECT a FROM u UNION SELECT a FROM v",
    "SELECT * FROM t ORDER BY a FETCH FIRST 5 ROWS ONLY",
    "SELECT last_update_date, last_updated_by, created_by, creation_date FROM po_headers_all",
    "SELECT delete_flag, lock_flag, call_type, begin_date, execute_flag FROM t",
    "SELECT 'DELETE FROM x' AS s, q'[DROP; @here]' AS t FROM dual".replace(";", ""),
    "SELECT 'it''s @ home' FROM dual",
    "SELECT q'{sys.x DBMS_LOCK}' FROM dual",
    "SELECT NVL(a, 0), NVL2(a, 1, 0), DECODE(a, 1, 'y', 'n'), COALESCE(a, b) FROM t",
    "SELECT TO_CHAR(SYSDATE, 'YYYY-MM-DD'), TO_DATE('2024-01-01', 'YYYY-MM-DD'), TRUNC(SYSDATE) FROM dual",
    "SELECT COUNT(*), SUM(amount), AVG(amount), MAX(a), MIN(a) FROM ap_invoices_all GROUP BY org_id",
    "SELECT ROW_NUMBER() OVER (PARTITION BY org_id ORDER BY creation_date DESC) rn FROM t",
    "SELECT LISTAGG(a, ',') WITHIN GROUP (ORDER BY a) FROM t",
    "SELECT MAX(a) KEEP (DENSE_RANK FIRST ORDER BY b) FROM t",
    "SELECT CAST(a AS NUMBER(10, 2)), CAST(b AS VARCHAR2(30)) FROM t",
    "SELECT EXTRACT(YEAR FROM SYSDATE), ADD_MONTHS(SYSDATE, -1), LAST_DAY(SYSDATE) FROM dual",
    "SELECT SUBSTR(a, 1, 3), INSTR(a, '-'), REGEXP_REPLACE(a, '[0-9]', ''), UPPER(a) FROM t",
    "SELECT SYS_CONTEXT('USERENV', 'DB_NAME') FROM dual",
    "SELECT * FROM t WHERE a IN (1, 2) AND EXISTS (SELECT 1 FROM u WHERE u.id = t.id)",
    "SELECT employee_id FROM per_all_people_f START WITH person_id = 1 CONNECT BY PRIOR person_id = supervisor_id",
    "SELECT h.segment1, l.line_num FROM po_headers_all h JOIN po_lines_all l ON l.po_header_id = h.po_header_id",
    "SELECT /*+ INDEX(t) */ * FROM t",
    "-- leading comment\nSELECT 1 FROM dual",
    "SELECT 1 FROM dual -- ;DROP TABLE t",
    "SELECT a AS of_date FROM t",
    "SELECT INTERVAL '1' DAY(2) TO SECOND(3) FROM dual",
    "SELECT COUNT(DISTINCT vendor_id) FROM po_headers_all",
    "SELECT * FROM v$version",
    "SELECT user_name FROM fnd_user WHERE user_name LIKE 'SYS%'",
    "SELECT owner, table_name FROM all_tables WHERE owner = 'SYS'",
    "SELECT sys_context_value, system_flag, nextval_date FROM xx_t",
    "SELECT 'SYS.USER$ and NEXTVAL' AS s FROM dual",
    "SELECT * FROM applsys.fnd_application",
]


@pytest.mark.parametrize("sql, reason", [(s, r) for _, s, r in BLOCKED], ids=[i for i, _, _ in BLOCKED])
def test_blocked(sql, reason):
    with pytest.raises(GuardError) as info:
        validate(sql)
    assert reason.lower() in str(info.value).lower()


@pytest.mark.parametrize("sql, reason", [(s, r) for _, s, r in BLOCKED], ids=[i for i, _, _ in BLOCKED])
def test_blocked_by_guard_in_both_styles(sql, reason):
    for style in RowLimitStyle:
        with pytest.raises(GuardError):
            guard(sql, style)


@pytest.mark.parametrize("sql", ALLOWED)
def test_allowed(sql):
    validate(sql)
    for style in RowLimitStyle:
        guard(sql, style)


def test_enough_cases():
    assert len(BLOCKED) + len(ALLOWED) >= 40


# ---- normalization -------------------------------------------------------- #


def test_comments_are_removed_from_what_runs():
    text = normalize("/* why */ SELECT a -- the a column\nFROM t; -- done")
    assert "why" not in text and "--" not in text and "/*" not in text
    assert text.split() == ["SELECT", "a", "FROM", "t"]


def test_comment_markers_inside_strings_are_kept():
    assert normalize("SELECT '--not a comment', '/* nor this */' FROM dual") == (
        "SELECT '--not a comment', '/* nor this */' FROM dual"
    )


def test_split_keyword_is_not_glued_back_together():
    assert normalize("SEL/**/ECT 1 FROM dual").startswith("SEL ECT")


def test_length_limit_is_exactly_20000():
    assert MAX_SQL_LENGTH == 20_000
    ok = "SELECT 1 FROM dual" + " " * (20_000 - len("SELECT 1 FROM dual"))
    validate(ok)
    with pytest.raises(GuardError):
        validate(ok + " ")


# ---- rule 8: row cap -------------------------------------------------------- #


def test_wrap_fetch_first_with_bind():
    g = guard("SELECT * FROM fnd_user ORDER BY user_name;")
    assert g.sql == "SELECT * FROM (\nSELECT * FROM fnd_user ORDER BY user_name\n) FETCH FIRST :max_rows ROWS ONLY"
    assert g.validated == "SELECT * FROM fnd_user ORDER BY user_name"


def test_wrap_rownum_for_11g():
    g = guard("SELECT * FROM fnd_user", RowLimitStyle.ROWNUM)
    assert g.sql == "SELECT * FROM (\nSELECT * FROM fnd_user\n) WHERE ROWNUM <= :max_rows"


def test_wrap_applies_even_when_query_has_its_own_limit():
    g = guard("SELECT * FROM t FETCH FIRST 100000 ROWS ONLY")
    assert g.sql.endswith(") FETCH FIRST :max_rows ROWS ONLY")


def test_wrap_runs_normalized_text_without_comments():
    g = guard("SELECT 1 FROM dual -- trailing")
    assert "--" not in g.sql


@pytest.mark.parametrize(
    "version, style",
    [
        ("11.2.0.4.0", RowLimitStyle.ROWNUM),
        ("12.1.0.2.0", RowLimitStyle.FETCH_FIRST),
        ("19.21.0.0.0", RowLimitStyle.FETCH_FIRST),
        ("garbage", RowLimitStyle.ROWNUM),
    ],
)
def test_style_for_version(version, style):
    assert style_for_version(version) is style


def test_wrap_refuses_unvalidated_non_select():
    with pytest.raises(GuardError):
        wrap("DELETE FROM t")


# ---- rule 9: one execution path ---------------------------------------------- #

_EXEC_METHODS = {"execute", "executemany", "callproc", "callfunc", "execute_script", "executescript"}


def _project_sources():
    return [p for p in PROJECT.glob("*.py")]


def test_cursor_execute_text_appears_only_in_run_readonly():
    """Grep: every 'cursor.execute' / '.execute(' in the code is inside db.run_readonly."""
    for path in _project_sources():
        source = path.read_text(encoding="utf-8")
        lines = [i for i, line in enumerate(source.splitlines(), 1) if re.search(r"\.execute(many)?\s*\(", line)]
        if path.name != "db.py":
            assert not lines, f"{path.name} calls execute on lines {lines}"
            continue
        tree = ast.parse(source)
        run_readonly = next(
            n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "run_readonly"
        )
        inside = range(run_readonly.lineno, run_readonly.end_lineno + 1)
        assert lines, "run_readonly should execute SQL"
        assert all(i in inside for i in lines), f"execute outside run_readonly on lines {lines}"


def test_no_execute_calls_outside_run_readonly_by_ast():
    """Same check via the syntax tree, for any execute-like call however it is spelled."""
    for path in _project_sources():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        allowed: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "run_readonly" and path.name == "db.py":
                allowed |= {id(n) for n in ast.walk(node)}
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _EXEC_METHODS:
                assert id(node) in allowed, f"{path.name}:{node.lineno} calls .{node.func.attr}() outside run_readonly"


def test_no_commit_anywhere():
    for path in _project_sources():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                assert node.func.attr != "commit", f"{path.name}:{node.lineno} calls commit()"


# --------------------------------------------------------------------------- #
# Rule 5b: password columns
# --------------------------------------------------------------------------- #

SECRET_BLOCKED = [
    ("named", "SELECT user_name, encrypted_user_password FROM applsys.fnd_user", "ENCRYPTED_USER_PASSWORD"),
    ("aliased", "SELECT encrypted_foundation_password AS notes FROM fnd_user", "ENCRYPTED_FOUNDATION_PASSWORD"),
    ("qualified", "SELECT u.encrypted_user_password FROM fnd_user u", "ENCRYPTED_USER_PASSWORD"),
    ("quoted_mixed_case", 'SELECT "Encrypted_User_Password" FROM fnd_user', "ENCRYPTED_USER_PASSWORD"),
    ("in_function", "SELECT SUBSTR(encrypted_user_password, 1, 4) FROM fnd_user", "ENCRYPTED_USER_PASSWORD"),
    ("in_where", "SELECT user_name FROM fnd_user WHERE encrypted_user_password IS NOT NULL", "ENCRYPTED_USER_PASSWORD"),
    ("in_subquery", "SELECT (SELECT MAX(encrypted_foundation_password) FROM fnd_user) AS x FROM dual", "ENCRYPTED_FOUNDATION_PASSWORD"),
    ("in_cte", "WITH u AS (SELECT encrypted_user_password p FROM fnd_user) SELECT p FROM u", "ENCRYPTED_USER_PASSWORD"),
    ("pwd_column", "SELECT guest_pwd FROM some_table", "GUEST_PWD"),
    ("star_in_union", "SELECT 'a' a1, 'b' a2 FROM dual UNION ALL SELECT * FROM fnd_user", "UNION"),
    ("star_cte_renamed", "WITH x (a, b) AS (SELECT * FROM fnd_user) SELECT b FROM x", "renames"),
]

SECRET_ALLOWED = [
    "SELECT * FROM applsys.fnd_user WHERE user_name = 'JSMITH'",
    "SELECT u.* FROM fnd_user u WHERE u.end_date IS NULL",
    "SELECT * FROM (SELECT * FROM fnd_user) WHERE user_id = 1",
    "WITH u AS (SELECT * FROM fnd_user) SELECT * FROM u",
    "SELECT user_name, password_date, password_lifespan_days FROM fnd_user",
    "SELECT user_name FROM fnd_user UNION SELECT user_name FROM fnd_user",
    "SELECT user_name FROM fnd_user WHERE description LIKE '%password%'",  # inside a string: not a column
]


@pytest.mark.parametrize("sql, reason", [(s, r) for _, s, r in SECRET_BLOCKED], ids=[i for i, _, _ in SECRET_BLOCKED])
def test_secret_columns_blocked(sql, reason):
    with pytest.raises(GuardError, match=reason):
        validate(sql)


@pytest.mark.parametrize("sql", SECRET_ALLOWED)
def test_secret_safe_queries_allowed(sql):
    assert validate(sql)


@pytest.mark.parametrize(
    "name, secret",
    [
        ("ENCRYPTED_FOUNDATION_PASSWORD", True),
        ("encrypted_user_password", True),
        ('"GUEST_USER_PWD"', True),
        ("SMTP_PASSWD", True),
        ("PASSWORD_DATE", False),
        ("PASSWORD_LIFESPAN_DAYS", False),
        ("USER_NAME", False),
        ("*", False),
    ],
)
def test_is_secret_column(name, secret):
    from sql_guard import is_secret_column

    assert is_secret_column(name) is secret


# --------------------------------------------------------------------------- #
# Rule 7b: secret profile option rows
# --------------------------------------------------------------------------- #

def _filtered_refs(sql: str) -> int:
    """How many times the secret-row filter was inserted into the query."""
    return len(re.findall(r"NOT\s+EXISTS\s*\(\s*SELECT\s+1\s+FROM", sql, re.I))


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM applsys.fnd_profile_option_values",
        "SELECT profile_option_value FROM fnd_profile_option_values WHERE level_id = 10001",
        "SELECT v.profile_option_value FROM apps.fnd_profile_option_values v",
        "SELECT o.profile_option_name, v.profile_option_value FROM applsys.fnd_profile_options o "
        "JOIN applsys.fnd_profile_option_values v ON v.profile_option_id = o.profile_option_id "
        "AND v.application_id = o.application_id WHERE o.profile_option_name = 'GUEST_USER_PWD'",
        "SELECT COUNT(*) FROM (SELECT * FROM FND_PROFILE_OPTION_VALUES)",
        "SELECT user_name FROM fnd_user WHERE user_id IN "
        "(SELECT level_value FROM fnd_profile_option_values WHERE level_id = 10004)",
    ],
)
def test_profile_values_are_always_filtered(sql):
    out = validate(sql)
    assert _filtered_refs(out) >= 1
    assert "REGEXP_LIKE(po.profile_option_name, 'PASSWORD|PASSWD|PWD|SECRET|CREDENTIAL|TOKEN|WALLET', 'i')" in out
    wrap(out)  # still a single plain SELECT once the row cap is added


def test_profile_filter_keeps_schema_and_alias():
    out = validate("SELECT v.profile_option_value FROM apps.fnd_profile_option_values v WHERE v.level_id = 10001")
    assert "FROM apps.FND_PROFILE_OPTION_VALUES pv" in out
    assert "FROM apps.FND_PROFILE_OPTIONS po" in out
    assert ") v WHERE v.level_id = 10001" in out


def test_profile_filter_without_alias_keeps_table_name():
    out = validate("SELECT fnd_profile_option_values.level_id FROM fnd_profile_option_values")
    assert ") fnd_profile_option_values" in out


def test_every_reference_is_filtered():
    out = validate(
        "SELECT a.level_id FROM fnd_profile_option_values a "
        "JOIN fnd_profile_option_values b ON a.profile_option_id = b.profile_option_id"
    )
    assert _filtered_refs(out) == 2


def test_other_queries_are_not_rewritten():
    sql = "SELECT user_name FROM fnd_user WHERE user_id = 1"
    assert validate(sql) == sql
