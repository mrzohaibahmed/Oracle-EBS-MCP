"""Check the database connection and the account's privileges.

    uv run test_connection.py

Prints the Oracle version, the session user, the row-limit style the server
will use, and warns about any privilege beyond read-only. Uses the same
read-only path as the server: Database.run_readonly(). Runs the same account
check as the server (Database.check_account), so it shows whether the server
will refuse this account.
"""

import sys

from db import ConfigError, Database, DatabaseError, Settings
from sql_guard import GuardError


def main() -> int:
    try:
        settings = Settings.from_env()
    except ConfigError as exc:
        print(f"Configuration error: {exc}")
        return 2

    mode = "thick" if settings.thick_mode else "thin"
    print(f"Connecting to {settings.dsn} as {settings.user} ({mode} mode)...")
    db = Database(settings, pool_min=1, pool_max=1)
    try:
        db.open()
        version = db.server_version()
        print(f"Connected. Oracle Database version: {version}")
        print(f"Row limit syntax: {db.row_limit_style.value}")

        def q(sql: str):
            return db.run_readonly(sql, metadata=True, tool="test_connection")

        banner = q("SELECT banner FROM v$version")
        for (line,) in banner.rows:
            print(f"  {line}")
    except (DatabaseError, ConfigError, GuardError) as exc:
        print(f"FAILED: {exc}")
        db.close()
        return 1

    try:
        who = db.describe_session()
        user, db_name, host = who.rows[0]
        print(f"Session user: {user}  database: {db_name}  host: {host}")

        privs = sorted(r[0] for r in q("SELECT privilege FROM session_privs").rows)
        roles = sorted(r[0] for r in q("SELECT role FROM session_roles").rows)
        print(f"System privileges: {', '.join(privs) or '(none)'}")
        print(f"Roles: {', '.join(roles) or '(none)'}")

        problems = db.check_account()  # the same check the server runs before its first query
        if problems:
            print("REFUSED: the server will not run as this account:")
            for problem in problems:
                print(f"  - {problem}")
            print("  Use a read-only account with SELECT grants only (README, section 4).")
        else:
            print("Account check passed: the server will run as this account.")

        objects = q("SELECT COUNT(*) FROM all_objects WHERE object_type IN ('TABLE', 'VIEW')").rows[0][0]
        print(f"Tables and views visible: {objects:,}")
    except (DatabaseError, GuardError) as exc:
        print(f"Connected, but a check failed: {exc}")
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
