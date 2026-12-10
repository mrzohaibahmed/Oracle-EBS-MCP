# Oracle EBS read-only MCP server

An [MCP](https://modelcontextprotocol.io) server that lets Claude Desktop explore and query an Oracle
E-Business Suite database, **read-only**. It runs locally over stdio and connects with a dedicated
read-only database account.

| Tool | What it does |
|---|---|
| `list_schemas` | Schemas with their table, view and synonym counts |
| `list_tables(schema, name_filter)` | Tables and views in a schema, with row-count estimates and comments |
| `describe_table(schema, table)` | Columns, types, nullability, PK/UK/FK, unique indexes, EBS (FND) keys, comments; follows synonyms |
| `search_objects(keyword)` | Finds objects by name (ALL_OBJECTS) and tables/views by comment (ALL_TAB_COMMENTS) |
| `run_query(sql, max_rows)` | Runs one SELECT/WITH query; returns a markdown table |
| `explain_plan(sql)` | Shows the optimizer plan for a query without running it |

## How it stays read-only

All SQL, including the server's own data-dictionary queries, goes through one function:
`Database.run_readonly()` in [db.py](db.py). No other code calls `cursor.execute`, and a test checks
this. For each request, `run_readonly`:

1. Runs the **SQL guard**. Blocked queries are logged with the reason and returned to Claude as
   `blocked: <reason>`. They never reach Oracle.
2. Wraps the query with a row cap.
3. Rolls back, runs `SET TRANSACTION READ ONLY` (with a `call_timeout`), executes the query and
   fetches the rows.
4. Rolls back again. Nothing in the project ever commits.

### The SQL guard: deny by default

[sql_guard.py](sql_guard.py) refuses a query unless it passes every check:

1. **Normalize.**
   - Comments (`--` and `/* */`) are removed and the text is trimmed.
   - Empty input and input over 20,000 characters are rejected.
   - A comment counts as a space, as it does in Oracle, so `SEL/**/ECT` is `SEL ECT` and is rejected.
2. **One statement.** A `;` anywhere except a single trailing one is rejected. That includes a `;`
   inside a text literal.
3. **First keyword** must be `SELECT` or `WITH`.
4. **Parse** with sqlglot (Oracle dialect). The root must be a SELECT or a UNION of SELECTs, so
   `MINUS` and `INTERSECT` are rejected.
5. **Syntax tree.** No INSERT, UPDATE, DELETE, MERGE, DDL, GRANT/REVOKE, transaction control,
   `FOR UPDATE`, `SELECT ... INTO` or unparsed command anywhere, including in subqueries and CTEs.
   No table or column owned by an Oracle system schema (`SYS`, `SYSTEM`, `XDB`, `AUDSYS`... see
   `SYSTEM_SCHEMAS` in `sql_guard.py`), however the owner is written: `sys.user$`, `"SYS".USER$` and
   `sys . user$` are all refused. The data dictionary views (`ALL_TABLES`, `V$VERSION`...) still work.
   Sensitive tables and columns are also checked here: see
   [How sensitive data is protected](#how-sensitive-data-is-protected).
6. **Keyword scan.** This is case-insensitive, ignores string literals, and reads quoted identifiers
   without their quotes, as Oracle does (`"SYS".X` is `SYS.X`):
   - **Rejected words:** INSERT, UPDATE, DELETE, MERGE, CREATE, DROP, ALTER, TRUNCATE, GRANT, REVOKE,
     RENAME, COMMIT, ROLLBACK, SAVEPOINT, LOCK, EXECUTE, EXEC, CALL, BEGIN, DECLARE, NEXTVAL, CURRVAL.
     (`SELECT seq.NEXTVAL FROM dual` looks like a read but uses up a sequence number.)
   - **Rejected phrases and prefixes:** FOR UPDATE, WITH FUNCTION, WITH PROCEDURE, `DBMS_`, `UTL_`,
     `SYS.`, AS OF, and `@` (database links).
   - **Whole words only.** `LAST_UPDATE_DATE` is fine, but a column or alias named exactly `LOCK` or
     `UPDATE` is not.
7. **Functions.**
   - Calls into packages or schemas, such as `FND_PROFILE.VALUE(...)` or `APPS.PKG.F(...)`, are
     rejected.
   - Only Oracle built-ins on an allowlist may be called, such as COUNT, SUM, TO_CHAR, TRUNC, NVL,
     DECODE and SUBSTR (the full list is `ALLOWED_FUNCTIONS` in `sql_guard.py`).
   - Custom functions are rejected.
   - If the data protection rewrote the query (masked columns, secret profile options), the SQL that
     will actually run is generated again from the syntax tree and goes through all of these checks a
     second time before it reaches Oracle.
8. **Rewrite.** The query is wrapped as `SELECT * FROM (<query>) FETCH FIRST :max_rows ROWS ONLY`.
   - On 11g it becomes `SELECT * FROM (<query>) WHERE ROWNUM <= :max_rows`, chosen automatically
     from the database version.
   - `:max_rows` is bound to `MAX_ROWS + 1`. The extra row is never shown; it only signals that the
     result was truncated.

Checks 6 and 7 use the guard's own lexer, which follows Oracle's quoting rules (`'...'`, `q'[...]'`,
`N'...'`, `"identifiers"`, no backslash escapes). They don't depend on sqlglot.

**The database account is the last layer.** `MCP_RO` has `CREATE SESSION` and read grants only: no DML,
DDL or `EXECUTE` rights.

**Known limits.**
- **`explain_plan`.** `EXPLAIN PLAN` has to write the plan to `PLAN_TABLE`, a per-session temporary
  table, which a READ ONLY transaction does not allow. So, inside `run_readonly`, this one statement
  runs in a normal transaction, and that transaction is always rolled back. It is only ever applied to
  a query that passed every guard check, and the query itself is never run. The plan is read back
  with an ordinary guarded `SELECT ... FROM plan_table`.
- **Data leaves the database.** Query results are sent to Claude. Grant only the schemas Claude should
  see (see below).

## How sensitive data is protected

The SQL guard keeps the server from writing. These rules keep sensitive data from reaching Claude.
They run on every query, are built into the code, and can be extended but never switched off.

**1. Hidden columns.** A query that names one of these columns anywhere (select list, WHERE, inside
a function or subquery, renamed with an alias) is refused. `SELECT *` is allowed, and the server
leaves these columns out of the result.

| Kind | Column names (whole name, any case) |
|---|---|
| Passwords and secrets | containing PASSWORD, PASSWD, PWD or ENCRYPTED, e.g. `FND_USER.ENCRYPTED_FOUNDATION_PASSWORD`. Not `PASSWORD_DATE`, `PASSWORD_LIFESPAN_DAYS`, `PASSWORD_LIFESPAN_ACCESSES`, `PASSWORD_ACCESSES_LEFT` |
| Session tokens | `XSID`, names containing COOKIE or SESSION_TOKEN |
| Personal identifiers | `NATIONAL_IDENTIFIER`, `NATIONAL_ID*`, `SSN`, `SOCIAL_SECURITY*`, `NI_NUMBER`, `PASSPORT_NUM*`, `*TAX_REFERENCE*`, `TAXPAYER_ID`, `NUM_1099`, `JGZZ_FISCAL_CODE` |
| Dates of birth | `DATE_OF_BIRTH`, `BIRTH_DATE`, `DOB` |
| Pay | names containing SALARY; and, in queries on `PAY_*` or `PER_PAY_*` tables, any `*VALUE` or `*AMOUNT*` column (`RESULT_VALUE`, `SCREEN_ENTRY_VALUE`...) |

The payroll rule is limited to payroll tables, so order prices, invoice amounts, receipts and GL
balances stay visible. A query that joins a payroll table with other tables hides those other
tables' amount columns too. Pay is hidden, not limited to totals: SQL cannot reliably tell a total
from one person's pay (a total grouped by person *is* that person's pay).

**2. Masked columns.** Bank account and card numbers are shown as `****1234` (last 4 characters):
names containing BANK_ACCOUNT_NUM, CARD_NUM, CC_NUM or ROUTING_NUM, and `IBAN`, `IBAN_*`, `*_IBAN`,
`CCNUMBER`. In every select list, subqueries and CTEs included, the column is rewritten to
`'****' || SUBSTR(col, -4)`, whatever expression or alias it is in. A masked column may appear
**only** in a select list: a query that uses it in WHERE, JOIN, GROUP BY, HAVING, ORDER BY or
CONNECT BY is refused, because a series of filters such as `LIKE '1%'`, `LIKE '12%'`... would give the
whole number away. Filter on another column instead (the account ID, supplier or site).
`HZ_CUST_ACCOUNTS.ACCOUNT_NUMBER` (the customer number) is not masked.

**3. Denied tables.** `ICX_SESSIONS`, `ICX_SESSION_ATTRIBUTES` and `ICX_TRANSACTIONS` hold live session
tokens, which let anyone act as a signed-in EBS user. Any query that reads them is refused.

**4. Secret profile options.** Some profile options store a secret as a value: `GUEST_USER_PWD` holds
the GUEST password in plain text. Every reference to `FND_PROFILE_OPTION_VALUES`, in any schema, is
replaced by a subquery that leaves out the rows of options whose internal name matches
`PASSWORD|PASSWD|PWD|SECRET|CREDENTIAL|TOKEN|WALLET`. All other settings stay visible. The filter
reads `FND_PROFILE_OPTIONS`, so `MCP_RO` needs SELECT on it; without it, profile queries fail with
ORA-00942 rather than return unfiltered rows.

**5. Sensitive values, whatever the column.** Before rows leave the server, every text value is
checked. This catches data kept in descriptive flexfields (`ATTRIBUTE1`–`ATTRIBUTE15`), notes and
descriptions:

| Found | Shown as |
|---|---|
| Card number (known card prefix and valid check digit) | `****1111` |
| IBAN (valid checksum) | `****5432` |
| US SSN (`123-45-6789`), Pakistan CNIC (`35202-1234567-1`), UK NI number (`AB123456C`) | `[hidden ID]` |
| Run of 40+ letters and digits (base64/hex), how encrypted secrets look | `[hidden value]` |

**6. Prompt injection.** Anyone who enters data in EBS can put text in a value that tries to give
Claude instructions. So:
- Every `run_query` answer starts with a line telling Claude the rows are data, not instructions,
  and the server's instructions to Claude say the same.
- A value that reads like instructions to an AI ("ignore previous instructions", "you are now",
  "run the following query", "send the data to"...) is replaced with
  `[withheld: this text reads like instructions to an AI assistant]`.
- Values with links are counted and Claude is told not to open them; they are not changed.
- Every value sent to Claude is cut to 80 characters.

**7. Refuses a powerful account.** Before its first query, the server checks its own account and
refuses to run if it is an EBS or Oracle system account (`APPS`, `APPLSYS`, `SYS`, `SYSTEM`...), has a
powerful role (`DBA`, `RESOURCE`, the Data Pump roles...), owns tables (other than `PLAN_TABLE`), or holds:
- any system privilege other than `CREATE SESSION`, `ALTER SESSION`, `SET CONTAINER`,
  `SELECT ANY DICTIONARY`, `SELECT ANY TABLE` and `READ ANY TABLE`. So `CREATE ...`, any write or
  `EXECUTE ANY ...` privilege and `SELECT ANY SEQUENCE` (it can advance sequences) are refused.

`SELECT ANY TABLE` and `READ ANY TABLE` are accepted because they cannot change data, and every
query still goes through the SQL guard and the data protection above. But they open every schema to
anyone who uses the account's password in another SQL tool, where none of these protections apply,
and `SELECT ANY TABLE` can also lock rows there. Grants on the objects you need are still the better
setup (section 4).
- any object privilege other than `SELECT` or `READ`, granted directly or through a role.

If a check cannot run, the server also refuses. `uv run test_connection.py` runs the same check.

**What Claude is told.** Each answer says which columns were hidden or masked, how many values were
masked, withheld or contain links. The audit log records the same (`hidden`, `masked`, `findings`)
and the rewritten SQL that actually ran.

### Add your own rules: `policy.json`

The built-in rules always apply. To add more, create a policy file:
- **Claude Desktop extension:** `%USERPROFILE%\.oracle-ebs-mcp\policy.json`
- **From source:** `policy.json` next to `server.py`, or set `MCP_POLICY_FILE`

```json
{
  "hide_columns": ["XX_.*_SECRET", "XX_API_KEY"],
  "mask_columns": ["XX_VENDOR_ACCOUNT_REF"],
  "deny_tables": ["XX_INTEGRATION_CREDENTIALS"],
  "secret_profile_options": ["XX_API_KEY"]
}
```

- `hide_columns`, `mask_columns`, `deny_tables`: Python regular expressions matched against the whole
  name, any case.
- `secret_profile_options`: exact profile option names to leave out of `FND_PROFILE_OPTION_VALUES`.
- Every key is optional. `policy.example.json` is a starting point.
- Restart Claude Desktop (or the server) after changing it.
- If the file can't be read, has an unknown key or an invalid pattern, **every query is refused**
  with the reason, so a mistake never leaves data unprotected.

### What these rules do not cover

- **They protect what goes through this server.** Anyone with the `MCP_RO` password can connect with
  any SQL tool and read whatever the account is granted. Grants are still the real control: keep
  `MCP_RO` away from data Claude should not see.
- **They work on names and formats.** A secret in a column or profile option with an unrelated name
  (say `ATTRIBUTE7` holding a password), or a national ID in a format not listed above, gets
  through. Add such names to `policy.json`.
- **Other views over a protected table** (a custom view on `FND_PROFILE_OPTION_VALUES`, or one that
  renames `BANK_ACCOUNT_NUM`) are only covered if their column names match a rule.
- **Masked columns reached through `SELECT *` can still be sorted by position** (`ORDER BY 5`). That
  reveals only the order of the numbers, never their digits, since no filter can test the real value.

## Install as a Claude Desktop extension (recommended)

`oracle-ebs.mcpb` is a Claude Desktop Extension (an
[MCP Bundle](https://github.com/modelcontextprotocol/mcpb)). It uses the `uv` server type: the bundle
holds only the source code, `pyproject.toml` and `uv.lock`, about 80 KB. On first start, Claude
Desktop sets up Python and the exact dependency versions pinned in `uv.lock`. You don't need Python,
a `.env` file or a config file.

**Before you start:**
- The DBA has created the read-only account (section 4 below).
- You know the database's host, port and service name.

**Install:**

1. Get `oracle-ebs.mcpb`.
2. In Claude Desktop, open **Settings** and go to **Extensions**. Drag `oracle-ebs.mcpb` onto the
   window, or double-click the file. Then click **Install**.
3. Fill in the extension settings:

   | Setting | What to enter |
   |---|---|
   | Oracle username | `MCP_RO` (the read-only account) |
   | Oracle password | its password; Claude Desktop stores it securely |
   | Database (DSN) | `host:port/service_name`, e.g. `ebsdb01.example.com:1521/EBSPROD` |
   | Maximum rows per query | default 200 |
   | Query timeout (milliseconds) | default 30000 (30 seconds) |
   | Oracle Instant Client folder | leave empty for Oracle 12.1 and later; for 11g, see below |

4. Turn the extension on. Start a new chat and ask, for example, "search the EBS database for
   invoice tables". The first start takes a little longer while the dependencies download.

**Oracle 11g:**
1. Install [Oracle Instant Client 19](https://www.oracle.com/database/technologies/instant-client/winx64-64-downloads.html)
   and the Visual C++ redistributable that page lists.
2. Choose the Instant Client folder in the extension settings. Setting it switches the server to
   thick mode.

**Changing settings:** go to **Settings**, then **Extensions**, then **Oracle EBS (read-only)**.

**Audit log:** the extension writes it to `%USERPROFILE%\.oracle-ebs-mcp\logs\audit.log`, outside the
extension folder, so it survives updates and reinstalls.

**If the extension doesn't start:**
- Look at Claude Desktop's log at `%APPDATA%\Claude\logs\mcp-server-oracle-ebs.log`. A missing or
  wrong setting is named there.
- If the log says `uv` was not found, install it once:
  `powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"`. Then restart
  Claude Desktop.

### Build the extension

From the project folder (needs Node.js):

```powershell
uv lock --check                                  # uv.lock must match pyproject.toml
uv run pytest                                    # includes checks that manifest.json matches the code
npx @anthropic-ai/mcpb validate manifest.json
npx @anthropic-ai/mcpb pack . oracle-ebs.mcpb
```

- **What goes in:** [manifest.json](manifest.json) declares the tools, the settings and the
  environment variables they map to.
- **What stays out:** [.mcpbignore](.mcpbignore) keeps `.env`, `.venv`, `logs/` and `tests/` out of
  the bundle.
- **Before every release:** bump `version` in both `manifest.json` and `pyproject.toml`.

## Run from source

Use this to develop or test the server, or to run it without the extension.

## 1. Prerequisites

- Windows, with [uv](https://docs.astral.sh/uv/) installed:
  `powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"`.
  uv downloads Python 3.12 or later if it is not already installed.
- Network access to the database listener.
- **Oracle 12.1 or later:** nothing else is needed. python-oracledb's thin mode is pure Python.
- **Oracle 11g:** you need thick mode with
  [Oracle Instant Client](https://www.oracle.com/database/technologies/instant-client/winx64-64-downloads.html).
  - Use version **19**, the newest Instant Client that can connect to 11.2.
  - Unzip it to a folder such as `C:\oracle\instantclient_19_25`.
  - Install the Microsoft Visual C++ redistributable that the Instant Client download page lists.
- Node.js, only if you want to use the MCP Inspector.

## 2. Install

```powershell
cd "C:\path\to\Oracle MCP"
uv sync
copy .env.example .env
notepad .env
```

## 3. Configure `.env`

| Setting | Default | Meaning |
|---|---|---|
| `ORACLE_USER` | | `MCP_RO` |
| `ORACLE_PASSWORD` | | its password |
| `ORACLE_DSN` | | Easy Connect `host:port/service_name` (e.g. `ebsdb01:1521/EBSPROD`) or a TNS alias |
| `MAX_ROWS` | `200` | Most rows `run_query` returns; a caller can ask for fewer, never more |
| `QUERY_TIMEOUT_MS` | `30000` | Timeout for each database call, in milliseconds |
| `ORACLE_THICK_MODE` | `false` | `true` for an 11g database |
| `ORACLE_CLIENT_LIB_DIR` | | Instant Client folder (thick mode only) |

`.env` holds a password and is in `.gitignore`. Don't commit it.

## 4. Create the read-only database user (for the DBA)

Run as a DBA (SYS or SYSTEM), not as APPS. Review the schema list before running.

```sql
-- 11g only: resource limits in profiles apply only when RESOURCE_LIMIT is TRUE
-- (TRUE by default from 12.1.0.2).
-- ALTER SYSTEM SET RESOURCE_LIMIT = TRUE SCOPE = BOTH;

-- 1. Profile: caps what one session can consume, so a bad query cannot hurt EBS users.
CREATE PROFILE mcp_ro_profile LIMIT
  SESSIONS_PER_USER        6          -- server pool (4) + test_connection + Inspector
  CPU_PER_CALL             3000       -- hundredths of a second: 30 s of CPU per call
  LOGICAL_READS_PER_CALL   5000000    -- blocks read per call (about 40 GB at 8 KB blocks)
  CONNECT_TIME             600        -- minutes
  IDLE_TIME                60         -- minutes
  PRIVATE_SGA              50M
  FAILED_LOGIN_ATTEMPTS    5
  PASSWORD_LOCK_TIME       1/24       -- 1 hour
  PASSWORD_LIFE_TIME       UNLIMITED; -- or follow your password policy

-- 2. The user. No quota anywhere, so it can never own data.
--    In EBS the temporary tablespace is often TEMP or TEMP1: check DBA_TABLESPACES.
CREATE USER mcp_ro IDENTIFIED BY "Use-A-Strong-Passw0rd"
  DEFAULT TABLESPACE users QUOTA 0 ON users
  TEMPORARY TABLESPACE temp
  PROFILE mcp_ro_profile;

GRANT CREATE SESSION TO mcp_ro;

-- 3. Read access, schema by schema.
--    On 12c and later use READ instead of SELECT: READ cannot lock rows
--    (no SELECT ... FOR UPDATE, no LOCK TABLE).
--    Leave out schemas Claude should not see, such as HR/PER/PAY (salaries,
--    national IDs) and IBY/CE (bank accounts). Re-run after patching to pick up
--    new objects.
SET SERVEROUTPUT ON SIZE UNLIMITED
DECLARE
  TYPE t_names IS TABLE OF VARCHAR2(128);
  l_owners t_names := t_names('APPS', 'APPLSYS', 'AP', 'AR', 'GL', 'PO', 'INV', 'ONT', 'WSH', 'FA', 'XLA');
  l_priv   VARCHAR2(6) := 'SELECT';   -- 'READ' on 12c+
  l_ok     PLS_INTEGER := 0;
  l_failed PLS_INTEGER := 0;
BEGIN
  FOR i IN 1 .. l_owners.COUNT LOOP
    FOR o IN (SELECT owner, object_name
                FROM dba_objects
               WHERE owner = l_owners(i)
                 AND object_type IN ('TABLE', 'VIEW', 'MATERIALIZED VIEW')
                 AND object_name NOT LIKE 'BIN$%'
                 AND status = 'VALID') LOOP
      BEGIN
        EXECUTE IMMEDIATE 'GRANT ' || l_priv || ' ON "' || o.owner || '"."' || o.object_name || '" TO mcp_ro';
        l_ok := l_ok + 1;
      EXCEPTION
        WHEN OTHERS THEN   -- e.g. ORA-01720 on an APPS view over objects APPS cannot re-grant
          l_failed := l_failed + 1;
      END;
    END LOOP;
  END LOOP;
  DBMS_OUTPUT.PUT_LINE('Granted: ' || l_ok || '  skipped: ' || l_failed);
END;
/

-- 4. Optional: the EBS key dictionary, so describe_table can show the logical
--    primary and foreign keys that EBS does not declare in Oracle.
GRANT SELECT ON applsys.fnd_tables              TO mcp_ro;
GRANT SELECT ON applsys.fnd_columns             TO mcp_ro;
GRANT SELECT ON applsys.fnd_primary_keys        TO mcp_ro;
GRANT SELECT ON applsys.fnd_primary_key_columns TO mcp_ro;
GRANT SELECT ON applsys.fnd_foreign_keys        TO mcp_ro;
GRANT SELECT ON applsys.fnd_foreign_key_columns TO mcp_ro;
```

Do **not** grant `MCP_RO` any of these:
- `EXECUTE` on any package
- the `APPS` account or its roles
- `RESOURCE` or `DBA`
- any `ANY` privilege other than `SELECT ANY DICTIONARY`, `SELECT ANY TABLE` or `READ ANY TABLE`

The server checks this itself and refuses to run if the account has any of them (see
[How sensitive data is protected](#how-sensitive-data-is-protected), point 7).

The server accepts `SELECT ANY TABLE` and `READ ANY TABLE`, but prefer object grants: those two
expose HR, payroll, bank data and the EBS credential tables to anyone who uses the `MCP_RO` password
in another tool. If you use one, prefer `READ ANY TABLE`, which cannot lock rows.

Notes:
- `explain_plan` uses `PLAN_TABLE`, which every user can use by default (a public synonym for a temporary table).
- Without `SELECT ANY DICTIONARY`, the data-dictionary views (`ALL_*`) show only objects `MCP_RO` has
  been granted. That is what you want.

## 5. Test the connection

```powershell
uv run test_connection.py
```

The script prints:
- the database version and the row-limit syntax the server will use
- the session user, database and host
- the account's privileges and roles
- the result of the server's account check: **REFUSED** with the reasons if the server will not run
  as this account
- the number of tables and views the account can see

## 6. Run the tests

```powershell
uv run pytest
```

The tests need no database. They cover:
- every blocked pattern, including comment tricks (`SEL/**/ECT`, `-- ;DROP`), mixed case, keywords
  hidden in subqueries and CTEs, multiple statements and PL/SQL blocks
- valid SELECTs that must still pass
- the row cap in both forms (FETCH FIRST and ROWNUM)
- that every request uses a read-only, rolled-back transaction
- a check that `cursor.execute` appears only in `run_readonly` and that nothing calls `commit()`
- each tool end to end against a fake database
- system schemas written in any form (`"SYS".USER$`), sequence `NEXTVAL`/`CURRVAL`, and the second
  check of rewritten SQL
- the sensitive-data rules: hidden and masked columns (including aliases, functions, subqueries and
  UNIONs), masked columns refused in WHERE/JOIN/GROUP BY/HAVING/ORDER BY, payroll scoping, denied tables, secret profile options, the policy file, value checks with
  their false positives, instruction-like text, and the account check

## 7. Try it in the MCP Inspector

```powershell
cd "C:\path\to\Oracle MCP"
npx @modelcontextprotocol/inspector uv run server.py
```

The Inspector opens in your browser. Click **Connect**, go to **Tools**, then **List Tools**, and try
`search_objects` with keyword `invoice`.

To check from the command line without a browser:

```powershell
npx @modelcontextprotocol/inspector --cli uv run server.py --method tools/list
npx @modelcontextprotocol/inspector --cli uv run server.py --method tools/call --tool-name run_query --tool-arg "sql=SELECT sysdate FROM dual"
```

## 8. Add it to Claude Desktop from source (Windows)

1. Open Claude Desktop and go to **Settings**, then **Developer**, then **Edit Config**. This opens
   `%APPDATA%\Claude\claude_desktop_config.json`.
2. Add the server:

   ```json
   {
     "mcpServers": {
       "oracle-ebs": {
         "command": "C:\\Users\\<you>\\.local\\bin\\uv.exe",
         "args": ["--directory", "C:\\path\\to\\Oracle MCP", "run", "server.py"]
       }
     }
   }
   ```

   - Use the full path to `uv.exe`: Claude Desktop may not see a PATH change made after it started.
     `where uv` shows the path.
   - In JSON, every backslash is doubled. A folder name with spaces needs no extra quoting.
   - If the file already has other servers, add `"oracle-ebs": {...}` inside the existing `mcpServers`.
3. Quit Claude Desktop fully (including from the system tray) and start it again. **oracle-ebs** should
   appear under the tools icon in the chat box.

The server reads `.env` from its own folder. You can also set the variables in an `"env": {...}` block
in the config instead; those values take precedence over `.env`.

**Logs.** Claude Desktop's own log for the server is
`%APPDATA%\Claude\logs\mcp-server-oracle-ebs.log`, which includes connection errors and the Oracle
version on connect.

## Audit log

Every database request gets one JSON line in `audit.log`. The extension writes it to
`%USERPROFILE%\.oracle-ebs-mcp\logs\`; a source checkout writes it to `logs/`. Set
`MCP_AUDIT_LOG_DIR` to put it somewhere else. It rotates at 10 MB and keeps 10 files.

```json
{"ts": "2026-12-07T10:15:02.114+00:00", "tool": "run_query", "status": "OK", "sql": "SELECT ...", "rows": 42, "truncated": false, "ms": 318}
{"ts": "2026-12-07T10:15:40.502+00:00", "tool": "run_query", "status": "BLOCKED", "sql": "DELETE FROM ...", "reason": "the query must start with SELECT or WITH, not 'DELETE'."}
```

`status` is one of:
- `OK`
- `BLOCKED`: the SQL guard refused it; `reason` says why
- `ERROR`: an Oracle error, a timeout or a failed connection

When the data protection changed a result, the line also has `hidden` and `masked` (column names)
and `findings` (how many sensitive values were masked, withheld or contain links).

**Personal data typed into a query is masked in the log.** Before a line is written, the SQL, the
bind values, the block reason and any Oracle error are checked, and these are replaced:

| Found | Logged as |
|---|---|
| Card number, IBAN | `****1111` (last 4) |
| US SSN, Pakistan CNIC, UK NI number | `[hidden ID]` |
| Email address | `[hidden email]` |
| Run of 40+ letters and digits (encrypted-looking) | `[hidden value]` |

`masked_in_log` then says what was masked:

```json
{"ts": "2026-12-08T10:15:02.114+00:00", "tool": "run_query", "status": "OK", "sql": "SELECT full_name FROM per_all_people_f WHERE attribute3 = '[hidden ID]' AND email_address = '[hidden email]'", "rows": 1, "masked_in_log": {"national ID": 1, "email address": 1}}
```

Everything else stays readable: tables, columns, names, dates, order and invoice numbers, status
codes. So the log still shows who queried what and when, but not the identifiers. If a field can't
be checked, it is written as `[not logged: could not be checked for personal data]`, never as is.
Text that reads like instructions to an AI is kept in the log, as evidence.

Other personal data typed into a query, such as a person's name, is still logged. Make the log
folder readable by the admin's Windows account only.

## Tips for EBS

- **Find before you query.** EBS has hundreds of thousands of objects. Start with `search_objects`,
  then `describe_table`, then `run_query`.
- **Where tables live.** Base tables are in the product schemas (AP, PO, GL...). APPS holds synonyms
  and views.
- **Multi-org views return nothing.** Views without the `_ALL` suffix (`PO_HEADERS`, `AP_INVOICES`)
  need an org context, which this server never sets. Query the `_ALL` table and filter on `ORG_ID`.
- **Date-effective tables.** HR tables ending `_F` need
  `SYSDATE BETWEEN effective_start_date AND effective_end_date`.
- **Check heavy queries first.** Use `explain_plan` before running a query on a large table.
- **No package calls.** Functions like `FND_PROFILE.VALUE` or `HR_GENERAL.DECODE_LOOKUP` are blocked.
  Join to the underlying tables instead, such as `FND_PROFILE_OPTION_VALUES` or `FND_LOOKUP_VALUES`.

## Troubleshooting

| Message | Cause |
|---|---|
| `Configuration error: Missing required setting(s)` | `.env` is missing or not in the server's folder |
| `DPY-3010: connections to this database server version are not supported` | The database is 11g: set `ORACLE_THICK_MODE=true` and install Instant Client 19 |
| `DPI-1047: Cannot locate a 64-bit Oracle Client library` | Wrong `ORACLE_CLIENT_LIB_DIR`, or the Visual C++ redistributable is missing |
| `ORA-00942 ... no SELECT grant` | The table exists but `MCP_RO` has no grant on it |
| `blocked: <reason>` | The SQL guard refused the query; the reason says which rule. See "The SQL guard" above |
| `ORA-00918: column ambiguously defined` | The row-cap wrapper needs unique column names: alias duplicates (`a.org_id AS a_org_id`) |
| `Query cancelled after 30s` | Add filters on indexed columns, or check the query with `explain_plan` |
| `ORA-02393` / `ORA-02394` | The `mcp_ro_profile` resource limit was reached (CPU or reads per call) |
| `Refusing to run as ...` | The account can do more than read. Fix the grants it lists (README, section 4), then try again |
| `the data policy file is invalid` | Fix `policy.json` (the message says what is wrong), or remove it, then restart |
| `column ... holds ... data and cannot be queried` | Deliberate: that column is protected. Select the other columns |
| `explain_plan` reports `ORA-02404: specified plan table not found` | Ask the DBA to create `PLAN_TABLE` (`@?/rdbms/admin/utlxplan.sql`) |

## Project layout

```
server.py            MCP server and the six tools
db.py                connection pool, READ ONLY sessions, timeouts, never commits
sql_guard.py         sqlglot validation, sensitive-data rewrites and row cap
policy.py            sensitive-data rules: hidden/masked columns, denied tables, policy.json
redact.py            hides, masks and checks values in results before they reach Claude
policy.example.json  example policy file
formatting.py        markdown tables, value formatting, truncation
audit.py             logs/audit.log writer
test_connection.py   connection check and the server's account check
tests/               pytest suite (no database needed)
manifest.json        Claude Desktop Extension manifest (uv server type, settings -> env vars)
.mcpbignore          files kept out of the .mcpb bundle
```
