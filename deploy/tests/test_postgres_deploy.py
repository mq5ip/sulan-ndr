from __future__ import annotations
import importlib.util, os, sys
from pathlib import Path
from types import SimpleNamespace
import pytest
from sqlalchemy import text as sql_text
DEPLOY = Path(__file__).resolve().parents[1]

def _load(name):
    spec = importlib.util.spec_from_file_location(name + "_t33", DEPLOY / (name + ".py"))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod

def test_setup_provisions_only_loopback_and_writes_private_env(tmp_path, monkeypatch, capsys):
    mod = _load("postgres_setup")
    env = tmp_path / "ndr.env"; env.write_text("NDR_ENV=production\n", encoding="utf-8")
    calls = []
    def fake_run(argv, **kw):
        calls.append((argv, kw.get("input", ""))); return SimpleNamespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    monkeypatch.setattr(mod.shutil, "which", lambda name: "/usr/bin/psql")
    monkeypatch.setattr(mod.os, "geteuid", lambda: 1, raising=False)
    monkeypatch.setattr(mod.secrets, "token_urlsafe", lambda n: "Ab/c+d=")
    assert mod.main(["--env-file", str(env)]) == 0
    out = capsys.readouterr().out
    assert "Ab/c+d=" not in out and "provisioned" in out
    lines = env.read_text(encoding="utf-8").splitlines()
    assert any(line == "NDR_TSDB_ENABLED=1" for line in lines)
    url = next(line.split("=", 1)[1] for line in lines if line.startswith("NDR_DATABASE_URL="))
    assert url == "postgresql+psycopg://sulan_ndr:Ab%2Fc%2Bd%3D@127.0.0.1:5432/sulan_ndr"
    assert len(calls) == 2 and calls[1][1] == "" and calls[1][0][-1] == "CREATE EXTENSION IF NOT EXISTS timescaledb"
    sql = calls[0][1]
    assert "CREATE ROLE" in sql and "CREATE DATABASE" in sql and "psql" not in sql
    # Existing PostgreSQL URL must be preserved without running any SQL or rotating secret.
    calls.clear(); before = env.read_bytes()
    assert mod.main(["--env-file", str(env)]) == 0
    assert calls == [] and env.read_bytes() == before

def test_setup_never_overwrites_sqlite_url_or_claims_remote_provision(tmp_path, monkeypatch, capsys):
    mod = _load("postgres_setup")
    env = tmp_path / "ndr.env"; env.write_text("NDR_DATABASE_URL=sqlite:///old.db\n", encoding="utf-8")
    before = env.read_bytes()
    assert mod.main(["--env-file", str(env)]) == 1
    assert env.read_bytes() == before
    env.write_text("", encoding="utf-8")
    assert mod.main(["--env-file", str(env), "--host", "10.0.0.2"]) == 1
    assert env.read_text(encoding="utf-8") == ""
    assert "拒绝覆盖" in capsys.readouterr().err

def test_migration_timescale_check_is_read_only_and_never_builds_hypertables(monkeypatch):
    mod = _load("migrate_sqlite_to_pg")
    executed = []
    class Conn:
        def __init__(self, installed): self.installed = installed
        def execute(self, stmt):
            raw = str(stmt); executed.append(raw)
            assert "create_hypertable" not in raw.lower() and "alter table" not in raw.lower()
            return SimpleNamespace(scalar=lambda: self.installed)
    args = SimpleNamespace(no_timescale=False, require_timescale=False)
    assert mod._timescale_readiness(Conn(True), args)["status"] == "ready_for_app"
    assert mod._timescale_readiness(Conn(False), args)["status"] == "unavailable_pg_only"
    require = SimpleNamespace(no_timescale=False, require_timescale=True)
    with pytest.raises(mod.MigrationError): mod._timescale_readiness(Conn(False), require)
    disabled = SimpleNamespace(no_timescale=True, require_timescale=False)
    assert mod._timescale_readiness(Conn(False), disabled)["status"] == "disabled"
    assert executed == ["SELECT 1 FROM pg_extension WHERE extname='timescaledb'"] * 3

def test_compose_db_is_health_gated_and_not_exposed_to_public_interface():
    import yaml
    bridge = yaml.safe_load((DEPLOY / "docker-compose.yml").read_text(encoding="utf-8"))
    host = yaml.safe_load((DEPLOY / "docker-compose.host.yml").read_text(encoding="utf-8"))
    db = bridge["services"]["ndr-db"]
    assert db["ports"] == ["127.0.0.1:${NDR_DB_PORT:-5432}:5432"]
    assert "pg_isready" in db["healthcheck"]["test"][-1]
    center = bridge["services"]["ndr-center"]
    assert center["depends_on"]["ndr-db"]["condition"] == "service_healthy"
    assert "@ndr-db:5432/sulan_ndr" in center["environment"]["NDR_DATABASE_URL"]
    assert center["environment"]["NDR_TSDB_ENABLED"] == "1"
    assert host["services"]["ndr-db"]["network_mode"] == "host"
    assert host["services"]["ndr-db"]["command"] == ["postgres", "-c", "listen_addresses=127.0.0.1"]
    assert host["services"]["ndr-center"]["environment"]["NDR_DATABASE_URL"] == "${NDR_DATABASE_URL}"
    assert "tsdb_data" in bridge["volumes"] and "tsdb_data" in host["volumes"]

def test_installer_has_pg_only_fail_closed_and_credential_safe_env_execution():
    script = (DEPLOY.parent / "install.sh").read_text(encoding="utf-8")
    assert "restore_pg_from_backup()" in script and "provision_database_native()" in script
    assert "migrate_legacy_sqlite()" in script
    assert "拒绝回退 SQLite" in script
    assert "NDR_DATABASE_URL=\"$db_url\" NDR_TSDB_ENABLED" not in script
    assert "restore_pg_from_backup \"$safety\"" in script

def test_migration_converters_follow_t31_alert_and_broadcast_type_changes():
    mod = _load("migrate_sqlite_to_pg")
    from app import models as _models  # noqa: F401 -- register metadata
    from app.models import Base
    from sqlalchemy import Float, String
    alerts = Base.metadata.tables["alerts"]
    broadcasts = Base.metadata.tables["broadcasts"]
    deliveries = Base.metadata.tables["notification_deliveries"]
    assert isinstance(alerts.c.rule_id.type, String) and alerts.c.rule_id.type.length == 64
    rule_id = mod._converter(alerts.c.rule_id)
    # Old SQLite INTEGER-affinity IDs must become exact decimal text, not ints.
    assert rule_id(9007199254740993) == "9007199254740993"
    assert rule_id(0) == "0" and rule_id(-1) == "-1" and rule_id(None) is None
    assert rule_id("probe-opaque-rule") == "probe-opaque-rule"
    assert rule_id(b"legacy-utf8") == "legacy-utf8"
    with pytest.raises(ValueError): rule_id(True)
    with pytest.raises(ValueError): rule_id(7.5)
    assert isinstance(broadcasts.c.duration_seconds.type, Float)
    duration = mod._converter(broadcasts.c.duration_seconds)
    assert duration(30) == 30.0 and isinstance(duration(30), float)
    assert duration(7.5) == 7.5 and duration("7.5") == 7.5 and duration(None) is None
    for table in (broadcasts, deliveries):
        assert isinstance(table.c.ref_id.type, String) and table.c.ref_id.type.length == 64
        convert = mod._converter(table.c.ref_id)
        assert convert("alert:42") == "alert:42" and convert(None) is None
