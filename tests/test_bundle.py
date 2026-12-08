"""The Claude Desktop extension (manifest.json) matches the code, and the settings
it passes as environment variables are read correctly."""

import asyncio
import json
from pathlib import Path

import pytest

import server
from db import ConfigError, Settings

PROJECT = Path(__file__).resolve().parent.parent
MANIFEST = json.loads((PROJECT / "manifest.json").read_text(encoding="utf-8"))

ENV_VARS = ("ORACLE_USER", "ORACLE_PASSWORD", "ORACLE_DSN", "MAX_ROWS", "QUERY_TIMEOUT_MS",
            "ORACLE_THICK_MODE", "ORACLE_CLIENT_LIB_DIR")


@pytest.fixture
def clean_env(monkeypatch, tmp_path):
    for name in ENV_VARS:
        monkeypatch.setenv(name, "x")  # registers it so monkeypatch restores it afterwards
        monkeypatch.delenv(name)
    return tmp_path / "no.env"  # no .env file: the extension passes env vars only


def test_manifest_tools_match_server():
    registered = {t.name for t in asyncio.run(server.mcp.list_tools())}
    declared = {t["name"] for t in MANIFEST["tools"]}
    assert declared == registered


def test_manifest_is_uv_type_with_entry_point():
    s = MANIFEST["server"]
    assert MANIFEST["manifest_version"] == "0.4" and MANIFEST["name"] == "oracle-ebs"
    assert s["type"] == "uv" and (PROJECT / s["entry_point"]).is_file()
    assert (PROJECT / "pyproject.toml").is_file() and (PROJECT / "uv.lock").is_file()


def test_every_user_config_field_reaches_an_env_var():
    env = MANIFEST["server"]["mcp_config"]["env"]
    used = {v for v in env.values()}
    for key in MANIFEST["user_config"]:
        assert f"${{user_config.{key}}}" in used, f"user_config.{key} is never passed to the server"


def test_password_is_sensitive_and_required_fields():
    uc = MANIFEST["user_config"]
    assert uc["oracle_password"]["sensitive"] is True
    assert all(uc[k]["required"] for k in ("oracle_user", "oracle_password", "oracle_dsn"))
    assert uc["max_rows"]["default"] == 200 and uc["max_rows"]["type"] == "number"


def test_ignore_file_keeps_secrets_and_venv_out():
    patterns = (PROJECT / ".mcpbignore").read_text(encoding="utf-8").split()
    for required in (".env", ".venv/", "logs/", "tests/", "*.mcpb"):
        assert required in patterns


def test_settings_from_extension_env(clean_env, monkeypatch):
    monkeypatch.setenv("ORACLE_USER", "MCP_RO")
    monkeypatch.setenv("ORACLE_PASSWORD", " pa ss ")
    monkeypatch.setenv("ORACLE_DSN", "db:1521/EBS")
    monkeypatch.setenv("MAX_ROWS", "150.0")  # number fields may arrive as floats
    monkeypatch.setenv("QUERY_TIMEOUT_MS", "45000")
    monkeypatch.setenv("ORACLE_CLIENT_LIB_DIR", "${user_config.oracle_client_lib_dir}")  # left empty
    s = Settings.from_env(clean_env)
    assert (s.user, s.password, s.dsn, s.max_rows, s.query_timeout_ms) == ("MCP_RO", " pa ss ", "db:1521/EBS", 150, 45000)
    assert s.thick_mode is False and s.client_lib_dir is None


def test_unfilled_placeholders_count_as_missing(clean_env, monkeypatch):
    monkeypatch.setenv("ORACLE_USER", "${user_config.oracle_user}")
    monkeypatch.setenv("ORACLE_PASSWORD", "x")
    monkeypatch.setenv("ORACLE_DSN", "db/x")
    with pytest.raises(ConfigError, match="ORACLE_USER"):
        Settings.from_env(clean_env)


def test_instant_client_folder_turns_on_thick_mode(clean_env, monkeypatch, tmp_path):
    for name, value in (("ORACLE_USER", "u"), ("ORACLE_PASSWORD", "p"), ("ORACLE_DSN", "d")):
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("ORACLE_CLIENT_LIB_DIR", str(tmp_path))
    s = Settings.from_env(clean_env)
    assert s.thick_mode is True and s.client_lib_dir == str(tmp_path)


def test_fractional_max_rows_rejected(clean_env, monkeypatch):
    for name, value in (("ORACLE_USER", "u"), ("ORACLE_PASSWORD", "p"), ("ORACLE_DSN", "d"), ("MAX_ROWS", "10.5")):
        monkeypatch.setenv(name, value)
    with pytest.raises(ConfigError, match="whole number"):
        Settings.from_env(clean_env)
