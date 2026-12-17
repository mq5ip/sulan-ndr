"""src/deploy/backup.py 回归测试（t2：排除 PCAP + 备份保留策略）。

运行：
  python -B -m pytest -c src/backend/pytest.ini src/deploy/tests/test_backup.py -q -p no:warnings

除纯 Python 的 create / inspect / prune 用例外，文件末尾还有 shell 级用例：在临时 sysroot +
deploy/tests/mockbin 下真实执行 install.sh 的 backup / restore / 失败回滚（mock 仅限 systemctl/curl）。
若找不到可用的 POSIX bash（Windows 上 system32 的 WSL 占位不算），这些用例自动 skip。
"""
from __future__ import annotations

import importlib.util
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
DEPLOY_DIR = TESTS_DIR.parent
SRC_DIR = DEPLOY_DIR.parent
BACKUP_PY = DEPLOY_DIR / "backup.py"
INSTALL_SH = SRC_DIR / "install.sh"
COMMON_SH = DEPLOY_DIR / "lib" / "common.sh"
MOCKBIN = TESTS_DIR / "mockbin"


def _load_backup():
    spec = importlib.util.spec_from_file_location("deploy_backup_under_test", BACKUP_PY)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


backup = _load_backup()


def _last_json(text: str) -> dict:
    for line in reversed(text.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            return json.loads(line)
    raise AssertionError("no JSON line in output: %r" % text[-2000:])


def _run(capsys, argv):
    rc = backup.main(argv)
    cap = capsys.readouterr()
    return rc, cap.out, cap.err


def _tar_names(archive: Path) -> list:
    with tarfile.open(archive, "r:gz") as tar:
        return tar.getnames()


def _tar_json(archive: Path, member: str = "manifest.json") -> dict:
    with tarfile.open(archive, "r:gz") as tar:
        handle = tar.extractfile(member)
        assert handle is not None
        return json.loads(handle.read().decode("utf-8"))


def _add_bytes(tar: tarfile.TarFile, name: str, payload: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(payload)
    info.mode = 0o644
    tar.addfile(info, io.BytesIO(payload))


@pytest.fixture
def sample_data(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    con = sqlite3.connect(data / "ndr.db")
    try:
        con.execute("create table t (id integer primary key, v text)")
        con.execute("insert into t (v) values ('kept')")
        con.commit()
    finally:
        con.close()
    (data / "evidence.txt").write_text("hello", encoding="utf-8")
    pcap = data / "pcap"
    pcap.mkdir()
    (pcap / "a.pcap").write_bytes(b"PCAPDATA" * 100)
    (pcap / "nested").mkdir()
    (pcap / "nested" / "b.pcap").write_bytes(b"more")
    certs = tmp_path / "certs"
    certs.mkdir()
    (certs / "server.crt").write_text("cert", encoding="utf-8")
    return data, certs


def _make_legacy_archive(path: Path, manifest=None) -> Path:
    with tarfile.open(path, "w:gz") as tar:
        _add_bytes(tar, "data/ndr.db", b"legacy-db-bytes")
        _add_bytes(tar, "data/pcap/old.pcap", b"LEGACYP")
        _add_bytes(tar, "data/old.txt", b"old")
        if manifest is not None:
            _add_bytes(tar, "manifest.json", json.dumps(manifest).encode("utf-8"))
    return path


# ---------------------------------------------------------------------------
# create / inspect
# ---------------------------------------------------------------------------


def test_create_default_excludes_pcap_and_marks_manifest(tmp_path, capsys, sample_data):
    data, certs = sample_data
    archive = tmp_path / "backup_1.0.0_test.tar.gz"
    rc, out, err = _run(capsys, [
        "create", "--data-dir", str(data), "--certs-dir", str(certs), "--output", str(archive),
        "--version", "1.0.0", "--build", "b1", "--label", "manual",
    ])
    assert rc == 0, err
    payload = _last_json(out)
    assert payload["ok"] is True
    assert payload["excluded_pcap"] is True
    assert payload["pcap_included"] is False
    assert payload["pcap_present"] is True

    names = _tar_names(archive)
    assert "data/ndr.db" in names
    assert "data/evidence.txt" in names
    assert "certs/server.crt" in names
    assert "manifest.json" in names
    assert not any(n == "data/pcap" or n.startswith("data/pcap/") for n in names)

    manifest = _tar_json(archive)
    assert manifest["excluded_pcap"] is True
    assert manifest["pcap_included"] is False
    assert manifest["pcap_present"] is True
    assert manifest["excluded"] == ["data/pcap"]
    assert manifest["sqlite_snapshot"] is True

    # 归档内的 ndr.db 是 SQLite 在线快照，可直接打开且数据完整。
    with tarfile.open(archive, "r:gz") as tar:
        snap = tar.extractfile("data/ndr.db")
        assert snap is not None
        snap_bytes = snap.read()
    snap_path = tmp_path / "snapshot.db"
    snap_path.write_bytes(snap_bytes)
    con = sqlite3.connect(snap_path)
    try:
        assert con.execute("select v from t").fetchall() == [("kept",)]
    finally:
        con.close()

    rc, out, err = _run(capsys, ["inspect", str(archive)])
    assert rc == 0, err
    info = _last_json(out)
    assert info["ok"] is True and info["has_data"] is True
    assert info["excluded_pcap"] is True
    assert info["pcap_included"] is False
    assert info["has_pcap"] is False
    assert info["restore_mode"] == "merge"
    assert info["has_sqlite_db"] is True
    assert info["manifest"]["excluded_pcap"] is True


def test_create_include_pcap_marks_full_archive(tmp_path, capsys, sample_data):
    data, certs = sample_data
    archive = tmp_path / "backup_full.tar.gz"
    rc, out, err = _run(capsys, [
        "create", "--data-dir", str(data), "--certs-dir", str(certs), "--output", str(archive),
        "--label", "manual", "--include-pcap",
    ])
    assert rc == 0, err
    payload = _last_json(out)
    assert payload["excluded_pcap"] is False and payload["pcap_included"] is True
    names = _tar_names(archive)
    assert "data/pcap/a.pcap" in names
    assert "data/pcap/nested/b.pcap" in names
    manifest = _tar_json(archive)
    assert manifest["excluded_pcap"] is False
    assert manifest["pcap_included"] is True
    assert manifest["excluded"] == []
    rc, out, err = _run(capsys, ["inspect", str(archive)])
    assert rc == 0
    info = _last_json(out)
    assert info["excluded_pcap"] is False and info["pcap_included"] is True
    assert info["has_pcap"] is True and info["restore_mode"] == "replace"


def test_create_without_pcap_dir_still_marks_exclusion(tmp_path, capsys):
    data = tmp_path / "data"
    data.mkdir()
    (data / "a.txt").write_text("a", encoding="utf-8")
    archive = tmp_path / "b.tar.gz"
    rc, out, err = _run(capsys, ["create", "--data-dir", str(data), "--output", str(archive)])
    assert rc == 0, err
    payload = _last_json(out)
    assert payload["excluded_pcap"] is True and payload["pcap_present"] is False
    manifest = _tar_json(archive)
    assert manifest["excluded_pcap"] is True and manifest["pcap_present"] is False
    rc, out, err = _run(capsys, ["inspect", str(archive)])
    assert rc == 0
    info = _last_json(out)
    assert info["excluded_pcap"] is True and info["has_pcap"] is False and info["restore_mode"] == "merge"


def test_create_missing_data_dir_returns_2(tmp_path, capsys):
    archive = tmp_path / "x.tar.gz"
    rc, out, err = _run(capsys, ["create", "--data-dir", str(tmp_path / "nope"), "--output", str(archive)])
    assert rc == 2
    assert "数据目录不存在" in err
    assert not archive.exists()


@pytest.mark.parametrize("manifest", [
    None,
    {"format": 1, "product": "Sulan NDR", "label": "manual"},
    {"format": 1, "excluded_pcap": False},
    {"format": 1, "pcap_included": True},
])
def test_inspect_legacy_full_archive_is_replace(tmp_path, capsys, manifest):
    archive = _make_legacy_archive(tmp_path / "legacy.tar.gz", manifest)
    rc, out, err = _run(capsys, ["inspect", str(archive)])
    assert rc == 0, err
    info = _last_json(out)
    assert info["ok"] is True
    assert info["excluded_pcap"] is False
    assert info["pcap_included"] is True
    assert info["has_pcap"] is True
    assert info["restore_mode"] == "replace"


def test_inspect_manifest_marker_variants(tmp_path, capsys):
    cases = [
        ({"excluded_pcap": True}, True),
        ({"pcap_included": False}, True),
        ({"excluded": ["data/pcap/"]}, True),
        ({}, False),
        ({"excluded_pcap": False, "pcap_included": False}, False),
        ({"pcap_included": True, "excluded": ["data/pcap"]}, False),
    ]
    for i, (manifest, expected) in enumerate(cases):
        archive = _make_legacy_archive(tmp_path / ("variant_%d.tar.gz" % i), manifest)
        rc, out, err = _run(capsys, ["inspect", str(archive)])
        assert rc == 0, err
        info = _last_json(out)
        assert info["excluded_pcap"] is expected, manifest
        assert info["restore_mode"] == ("merge" if expected else "replace")


def test_inspect_missing_and_corrupt(tmp_path, capsys):
    rc, out, err = _run(capsys, ["inspect", str(tmp_path / "missing.tar.gz")])
    assert rc == 2 and "备份文件不存在" in err
    bad = tmp_path / "bad.tar.gz"
    bad.write_bytes(b"not a gzip archive")
    rc, out, err = _run(capsys, ["inspect", str(bad)])
    assert rc == 1 and "无效的备份文件" in err
    empty = tmp_path / "empty.tar.gz"
    with tarfile.open(empty, "w:gz") as tar:
        _add_bytes(tar, "manifest.json", b"{}")
    rc, out, err = _run(capsys, ["inspect", str(empty)])
    assert rc == 1 and _last_json(out)["ok"] is False


# ---------------------------------------------------------------------------
# prune：数量 / 年龄 / 总大小 / 保护 / 边界
# ---------------------------------------------------------------------------


def _mk(directory: Path, name: str, size: int = 1024, mtime: float | None = None) -> Path:
    path = directory / name
    path.write_bytes(b"x" * size)
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


def _prune(capsys, directory: Path, *extra: str):
    rc, out, err = _run(capsys, ["prune", "--dir", str(directory), *extra])
    return rc, (json.loads(out.strip().splitlines()[-1]) if rc == 0 else None), err


@pytest.mark.parametrize("name,expected", [
    ("pre_upgrade_1.0.0_20260101.tar.gz", "upgrade"),
    ("pre_restore_20260101.tar.gz", "restore"),
    ("backup_1.0.0_20260101-000000.tar.gz", "manual"),
    ("backup_.tar.gz", None),
    ("pre_upgrade_.tar.gz", None),
    ("backup_x.tar.gz.tmp", None),
    ("BACKUP_x.tar.gz", None),
    ("backup_x.tar", None),
    ("xbackup_1.tar.gz", None),
    ("notes.txt", None),
])
def test_backup_category_only_accepts_managed_names(name, expected):
    assert backup._backup_category(name) == expected


def test_prune_empty_and_missing_dir(tmp_path, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()
    rc, result, err = _prune(capsys, empty)
    assert rc == 0, err
    assert result["ok"] is True
    assert result["deleted"] == [] and result["kept"] == [] and result["skipped"] == []
    assert result["total_bytes"] == 0 and result["freed_bytes"] == 0
    assert result["within_limit"] is True
    assert result["dry_run"] is False

    rc, result, err = _prune(capsys, tmp_path / "does-not-exist")
    assert rc == 0, err
    assert result["ok"] is True and result["deleted"] == [] and result["kept"] == []
    assert result["note"] == "backups_dir_missing"

    not_a_dir = tmp_path / "plain.txt"
    not_a_dir.write_text("x", encoding="utf-8")
    rc, _, err = _prune(capsys, not_a_dir)
    assert rc == 2 and "不是目录" in err


def test_prune_never_touches_foreign_files(tmp_path, capsys):
    d = tmp_path / "backups"
    d.mkdir()
    foreign = [
        "notes.txt", "backup_keepme.zip", "backup_.tar.gz", "my_backup_x.tar.gz",
        "pre_upgrade_x.tgz", "backup_x.tar.gz.bak", "manual_backup_1.tar.gz",
    ]
    for name in foreign:
        (d / name).write_bytes(b"foreign")
    (d / "backup_dir.tar.gz").mkdir()  # 像备份名的目录：skipped，绝不删除
    managed = _mk(d, "backup_1.tar.gz", 100)
    rc, result, err = _prune(capsys, d, "--keep-manual", "0", "--keep-upgrade", "0", "--keep-restore", "0")
    assert rc == 0, err
    assert [k["file"] for k in result["kept"]] == ["backup_1.tar.gz"]
    assert result["deleted"] == []
    assert any(s["file"] == "backup_dir.tar.gz" and s["reason"] == "not_regular_file" for s in result["skipped"])
    for name in foreign:
        assert (d / name).exists(), name
    assert managed.exists() and (d / "backup_dir.tar.gz").is_dir()
    listed = {e["file"] for e in result["kept"]} | {e["file"] for e in result["deleted"]}
    assert not (listed & set(foreign))


def test_prune_count_keeps_latest_plus_quota_per_category(tmp_path, capsys):
    d = tmp_path / "backups"
    d.mkdir()
    base = time.time() - 5000
    for i in range(6):
        _mk(d, "backup_m%d.tar.gz" % i, 10, base + i)
    for i in range(4):
        _mk(d, "pre_upgrade_u%d.tar.gz" % i, 10, base + 10 + i)
    for i in range(4):
        _mk(d, "pre_restore_r%d.tar.gz" % i, 10, base + 20 + i)
    newest = _mk(d, "backup_newest.tar.gz", 10, base + 100)
    rc, result, err = _prune(
        capsys, d, "--keep-manual", "2", "--keep-upgrade", "1", "--keep-restore", "1",
        "--max-age-days", "0", "--max-total-mb", "0",
    )
    assert rc == 0, err
    kept = {e["file"]: e for e in result["kept"]}
    deleted = {e["file"]: e for e in result["deleted"]}
    # manual：最新（受保护，不占配额）+ 2 个非受保护
    assert set(k for k in kept if k.startswith("backup_")) == {"backup_newest.tar.gz", "backup_m5.tar.gz", "backup_m4.tar.gz"}
    assert kept["backup_newest.tar.gz"]["protected"] == "latest_backup"
    assert kept["backup_m5.tar.gz"]["protected"] is None
    # upgrade：keep 1
    assert set(k for k in kept if k.startswith("pre_upgrade_")) == {"pre_upgrade_u3.tar.gz"}
    # restore：最新一份恢复安全备份受保护 + keep 1
    assert set(k for k in kept if k.startswith("pre_restore_")) == {"pre_restore_r3.tar.gz", "pre_restore_r2.tar.gz"}
    assert kept["pre_restore_r3.tar.gz"]["protected"] == "latest_restore_safety"
    assert set(deleted) == {
        "backup_m0.tar.gz", "backup_m1.tar.gz", "backup_m2.tar.gz", "backup_m3.tar.gz",
        "pre_upgrade_u0.tar.gz", "pre_upgrade_u1.tar.gz", "pre_upgrade_u2.tar.gz",
        "pre_restore_r0.tar.gz", "pre_restore_r1.tar.gz",
    }
    assert all(e["reason"] == "count" for e in deleted.values())
    assert newest.exists()
    for name in deleted:
        assert not (d / name).exists(), name

    # 配额为 0：只剩受保护项（最新备份 + 最新恢复安全备份）
    rc, result, err = _prune(
        capsys, d, "--keep-manual", "0", "--keep-upgrade", "0", "--keep-restore", "0",
        "--max-age-days", "0", "--max-total-mb", "0",
    )
    assert rc == 0, err
    assert {e["file"] for e in result["kept"]} == {"backup_newest.tar.gz", "pre_restore_r3.tar.gz"}
    assert {e["file"] for e in result["deleted"]} == {
        "backup_m4.tar.gz", "backup_m5.tar.gz", "pre_upgrade_u3.tar.gz", "pre_restore_r2.tar.gz",
    }
    assert sorted(p.name for p in d.glob("*.tar.gz")) == ["backup_newest.tar.gz", "pre_restore_r3.tar.gz"]


def test_prune_age_deletes_only_unprotected_old_backups(tmp_path, capsys):
    d = tmp_path / "backups"
    d.mkdir()
    now = time.time()
    fresh = _mk(d, "backup_fresh.tar.gz", 10, now - 3600)
    old_manual = _mk(d, "backup_old.tar.gz", 10, now - 40 * 86400)
    old_upgrade = _mk(d, "pre_upgrade_old.tar.gz", 10, now - 50 * 86400)
    old_restore = _mk(d, "pre_restore_old.tar.gz", 10, now - 60 * 86400)
    boundary = _mk(d, "backup_boundary.tar.gz", 10, now - 30 * 86400 + 300)
    rc, result, err = _prune(capsys, d, "--max-age-days", "30")
    assert rc == 0, err
    kept = {e["file"]: e for e in result["kept"]}
    deleted = {e["file"]: e for e in result["deleted"]}
    assert set(deleted) == {"backup_old.tar.gz", "pre_upgrade_old.tar.gz"}
    assert all(e["reason"] == "age" for e in deleted.values())
    assert "backup_fresh.tar.gz" in kept and kept["backup_fresh.tar.gz"]["protected"] == "latest_backup"
    # 旧的恢复安全备份仍然受保护，不会因年龄被删
    assert "pre_restore_old.tar.gz" in kept and kept["pre_restore_old.tar.gz"]["protected"] == "latest_restore_safety"
    assert "backup_boundary.tar.gz" in kept  # 未超过 30 天
    assert fresh.exists() and boundary.exists() and old_restore.exists()
    assert not old_manual.exists() and not old_upgrade.exists()


def test_prune_total_size_evicts_oldest_unprotected_first(tmp_path, capsys):
    d = tmp_path / "backups"
    d.mkdir()
    now = time.time()
    paths = [_mk(d, "backup_%d.tar.gz" % i, 4000, now - 100 + i) for i in range(1, 6)]
    rc, result, err = _prune(capsys, d, "--keep-manual", "10", "--max-total-mb", "0.01")
    assert rc == 0, err
    deleted = {e["file"]: e for e in result["deleted"]}
    assert set(deleted) == {"backup_1.tar.gz", "backup_2.tar.gz", "backup_3.tar.gz"}
    assert all(e["reason"] == "total_size" for e in deleted.values())
    assert {e["file"] for e in result["kept"]} == {"backup_4.tar.gz", "backup_5.tar.gz"}
    assert result["total_bytes"] == 8000 and result["freed_bytes"] == 12000
    assert result["within_limit"] is True
    assert [p.name for p in paths if p.exists()] == ["backup_4.tar.gz", "backup_5.tar.gz"]


def test_prune_total_size_never_deletes_protected_and_reports_over_limit(tmp_path, capsys):
    d = tmp_path / "backups"
    d.mkdir()
    only = _mk(d, "backup_only.tar.gz", 20000)
    rc, result, err = _prune(capsys, d, "--max-total-mb", "0.01")
    assert rc == 0, err
    assert result["deleted"] == []
    assert [e["file"] for e in result["kept"]] == ["backup_only.tar.gz"]
    assert result["kept"][0]["protected"] == "latest_backup"
    assert result["within_limit"] is False
    assert "note" in result and result["total_bytes"] == 20000
    assert only.exists()


def test_prune_dry_run_reports_without_deleting(tmp_path, capsys):
    d = tmp_path / "backups"
    d.mkdir()
    now = time.time()
    paths = [_mk(d, "backup_%d.tar.gz" % i, 100, now - 100 + i) for i in range(4)]
    rc, result, err = _prune(capsys, d, "--keep-manual", "1", "--max-age-days", "0", "--max-total-mb", "0", "--dry-run")
    assert rc == 0, err
    assert result["dry_run"] is True
    assert {e["file"] for e in result["deleted"]} == {"backup_0.tar.gz", "backup_1.tar.gz"}
    assert {e["file"] for e in result["kept"]} == {"backup_2.tar.gz", "backup_3.tar.gz"}
    assert all(p.exists() for p in paths)
    assert result["freed_bytes"] == 200

    rc, result, err = _prune(capsys, d, "--keep-manual", "1", "--max-age-days", "0", "--max-total-mb", "0")
    assert rc == 0 and result["dry_run"] is False
    assert {e["file"] for e in result["deleted"]} == {"backup_0.tar.gz", "backup_1.tar.gz"}
    assert [p.name for p in paths if p.exists()] == ["backup_2.tar.gz", "backup_3.tar.gz"]


def test_prune_explicit_protect_overrides_count_and_age(tmp_path, capsys):
    d = tmp_path / "backups"
    d.mkdir()
    now = time.time()
    old = _mk(d, "backup_oldest.tar.gz", 10, now - 100 * 86400)
    for i in range(3):
        _mk(d, "backup_n%d.tar.gz" % i, 10, now - 1000 + i)
    rc, result, err = _prune(
        capsys, d, "--keep-manual", "0", "--max-age-days", "30", "--protect", str(old),
    )
    assert rc == 0, err
    kept = {e["file"]: e for e in result["kept"]}
    assert "backup_oldest.tar.gz" in kept
    assert kept["backup_oldest.tar.gz"]["protected"] == "explicit_protect"
    assert old.exists()
    assert "backup_n2.tar.gz" in kept and kept["backup_n2.tar.gz"]["protected"] == "latest_backup"
    assert {e["file"] for e in result["deleted"]} == {"backup_n0.tar.gz", "backup_n1.tar.gz"}


def test_prune_negative_keep_means_unlimited(tmp_path, capsys):
    d = tmp_path / "backups"
    d.mkdir()
    now = time.time()
    for i in range(6):
        _mk(d, "backup_n%d.tar.gz" % i, 10, now - 100 + i)
    rc, result, err = _prune(capsys, d, "--keep-manual", "-1", "--max-age-days", "0", "--max-total-mb", "0")
    assert rc == 0, err
    assert result["deleted"] == [] and len(result["kept"]) == 6


# ---------------------------------------------------------------------------
# 真实 CLI 子进程 roundtrip（入口 main / exit code / stdout JSON）
# ---------------------------------------------------------------------------


def _cli(*args, timeout: int = 120):
    proc = subprocess.run(
        [sys.executable, "-B", str(BACKUP_PY), *[str(a) for a in args]],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
    )
    return proc.returncode, proc.stdout, proc.stderr


def test_cli_subprocess_roundtrip(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    (data / "note.txt").write_text("n", encoding="utf-8")
    (data / "pcap").mkdir()
    (data / "pcap" / "x.pcap").write_bytes(b"PCAP")
    archive = tmp_path / "backup_1.tar.gz"
    rc, out, err = _cli("create", "--data-dir", data, "--output", archive, "--label", "manual")
    assert rc == 0, err
    assert json.loads(out.strip().splitlines()[-1])["excluded_pcap"] is True
    rc, out, err = _cli("inspect", archive)
    assert rc == 0, err
    assert json.loads(out.strip().splitlines()[-1])["restore_mode"] == "merge"
    backups = tmp_path / "backups"
    backups.mkdir()
    for i in range(4):
        f = backups / ("backup_%d.tar.gz" % i)
        f.write_bytes(b"x")
        os.utime(f, (time.time() - 100 + i, time.time() - 100 + i))
    (backups / "keep.me").write_text("keep", encoding="utf-8")
    rc, out, err = _cli("prune", "--dir", backups, "--keep-manual", "1", "--max-age-days", "0", "--max-total-mb", "0")
    assert rc == 0, err
    result = json.loads(out.strip().splitlines()[-1])
    assert result["ok"] is True and len(result["deleted"]) == 2 and len(result["kept"]) == 2
    assert (backups / "keep.me").exists()


def test_create_compresslevel_is_recorded_and_validated(tmp_path, capsys, sample_data):
    data, certs = sample_data
    fast = tmp_path / "fast.tar.gz"
    rc, out, err = _run(capsys, [
        "create", "--data-dir", str(data), "--certs-dir", str(certs),
        "--output", str(fast), "--label", "pre-upgrade", "--compresslevel", "1",
    ])
    assert rc == 0, err
    result = _last_json(out)
    assert result["compresslevel"] == 1
    assert _tar_json(fast)["compresslevel"] == 1

    default_archive = tmp_path / "default.tar.gz"
    rc, out, err = _run(capsys, [
        "create", "--data-dir", str(data), "--certs-dir", str(certs),
        "--output", str(default_archive), "--label", "manual",
    ])
    assert rc == 0, err
    assert _last_json(out)["compresslevel"] == 6
    assert _tar_json(default_archive)["compresslevel"] == 6

    bad = tmp_path / "bad.tar.gz"
    rc, out, err = _run(capsys, [
        "create", "--data-dir", str(data), "--output", str(bad), "--compresslevel", "10",
    ])
    assert rc == 2
    assert "--compresslevel" in err
    assert not bad.exists()


# ---------------------------------------------------------------------------
# install.sh / common.sh 接线（静态）
# ---------------------------------------------------------------------------


def test_install_sh_wires_default_exclusion_and_retention():
    text = INSTALL_SH.read_text(encoding="utf-8")
    assert "INCLUDE_PCAP=0" in text
    assert "--include-pcap) INCLUDE_PCAP=1" in text
    upgrade_line = next(l for l in text.splitlines() if 'backup_create "$backup_file" "pre-upgrade"' in l)
    assert "INCLUDE_PCAP" not in upgrade_line and "--include-pcap" not in upgrade_line
    assert upgrade_line.rstrip().endswith("&")
    assert "升级前备份失败，已中止升级；旧服务未停止、旧版本与数据未改动" in text
    assert 'backup_create "$out" "manual" "$STATE_VERSION" "$STATE_BUILD" "$INCLUDE_PCAP"' in text
    assert 'prune_backups "$BACKUPS_DIR" "$(backup_tool)" "$backup_file"' in text
    assert 'prune_backups "$BACKUPS_DIR" "$(backup_tool)" "$out"' in text
    assert 'prune_backups "$BACKUPS_DIR" "$tool" "$safety" "$archive"' in text
    assert "excluded_pcap" in text
    common = COMMON_SH.read_text(encoding="utf-8")
    assert "prune --dir" in common
    assert 'python3 "$tool" "${args[@]}"' in common
    assert "--protect" in common


def test_install_sh_upgrade_stages_parallelize_before_stopping_service():
    text = INSTALL_SH.read_text(encoding="utf-8")
    body = text[text.index("do_upgrade() {"):text.index("cmd_upgrade() {")]
    assert "install_dependencies upgrade" in body
    assert "system_deps_ready" in text
    # 备份与新版本发布准备必须在停旧服务之前并行完成；等待两者结束后才进入停机窗口。
    backup_start = body.index('backup_create "$backup_file" "pre-upgrade" "$OLD_VERSION" "$OLD_BUILD" &')
    prepare = body.index('prepare_release "$SRC_DIR" "$rel_name"')
    wait_backup = body.index('wait "$backup_pid"')
    stop_old = body.index('  if ! stop_service_native; then')
    assert backup_start < prepare < wait_backup < stop_old
    assert 'wait "$backup_pid"' in body
    # 升级前备份优先速度：默认 6 级压缩仅用于手动备份，pre-upgrade 自动使用 1 级。
    assert "--compresslevel 1" in text
    assert '--compresslevel' in text[text.index("backup_create() {"):text.index("restore_db_from_backup() {")]


# ---------------------------------------------------------------------------
# shell 级：临时 sysroot + mockbin（systemctl/curl）真实执行 install.sh
# ---------------------------------------------------------------------------


def _usable_bash():
    candidates = []
    which = shutil.which("bash")
    if which:
        candidates.append(which)
    candidates += [
        "C:/Program Files/Git/bin/bash.exe",
        "C:/Program Files/Git/usr/bin/bash.exe",
        "/bin/bash",
        "/usr/bin/bash",
    ]
    tried = set()
    for cand in candidates:
        if cand in tried:
            continue
        tried.add(cand)
        try:
            proc = subprocess.run([cand, "-c", "printf ok"], capture_output=True, timeout=30)
        except (OSError, subprocess.SubprocessError):
            continue
        if proc.returncode == 0 and proc.stdout.strip() == b"ok":
            return cand
    return None


BASH = _usable_bash()
needs_bash = pytest.mark.skipif(BASH is None, reason="no usable POSIX bash found")


def _msys(path) -> str:
    text = Path(path).as_posix()
    if len(text) > 2 and text[1] == ":" and text[2] == "/":
        return "/" + text[0].lower() + text[2:]
    return text


def _shell_setup(tmp_path):
    sysroot = tmp_path / "sysroot"
    ihome = sysroot / "opt" / "sulan-ndr"
    data = ihome / "data"
    certs = ihome / "deploy" / "certs"
    data.mkdir(parents=True)
    certs.mkdir(parents=True)
    (ihome / "current").mkdir()
    (ihome / "current" / "VERSION").write_text("1.0.0\n", encoding="utf-8")
    (ihome / "ndr.env").write_text("NDR_BUILD=build.t1\nNDR_GIT_COMMIT=abc1234\n", encoding="utf-8")
    state = {
        "installed": True,
        "mode": "native",
        "https_port": "9443",
        "data_dir": _msys(data),
        "certs_dir": _msys(certs),
        "version": "1.0.0",
        "build": "build.t1",
    }
    (ihome / "install.json").write_text(json.dumps(state), encoding="utf-8")
    mockstate = tmp_path / "mockstate"
    mockstate.mkdir()
    (mockstate / "systemd.state").write_text("active\n", encoding="utf-8")
    env = os.environ.copy()
    # Git Bash 需要 POSIX 形式的 PATH；Windows 风格的首条目会让 curl 命中 system32/curl.exe 而不是 mock。
    env["PATH"] = _msys(MOCKBIN) + ":" + ":".join(
        _msys(p) for p in env.get("PATH", "").split(os.pathsep) if p
    )
    env["NDR_TEST_REAL_PYTHON"] = _msys(sys.executable)
    env["MOCK_STATE_DIR"] = _msys(mockstate)
    env["MOCK_LOG"] = _msys(tmp_path / "mock.log")
    env["NDR_MOCK_INSTALL_HOME"] = _msys(ihome)
    env["NDR_HEALTH_TIMEOUT"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    # Git Bash on Windows prepends its own /ucrt64/bin (which has a real curl) ahead of
    # PATH, shadowing mockbin/curl. Source a tiny BASH_ENV at shell startup so the mocks
    # (curl/systemctl/python3) always win regardless of the host's bash installation.
    bashenv = tmp_path / "mock_bashenv.sh"
    bashenv.write_text('export PATH="' + _msys(MOCKBIN) + ':$PATH"\n', encoding="utf-8")
    env["BASH_ENV"] = _msys(bashenv)
    return {"env": env, "sysroot": sysroot, "ihome": ihome, "data": data, "certs": certs}


def _run_install(env, *args, extra_env=None, timeout: int = 300):
    e = env.copy()
    if extra_env:
        e.update(extra_env)
    return subprocess.run(
        [BASH, "install.sh", *args],
        cwd=str(SRC_DIR), env=e, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=timeout,
    )


def _common_args(s):
    return ["--sysroot", _msys(s["sysroot"]), "--install-dir", _msys(s["ihome"]), "--yes"]


@needs_bash
def test_shell_backup_default_excludes_pcap_and_include_flag(tmp_path):
    s = _shell_setup(tmp_path)
    data, certs, ihome = s["data"], s["certs"], s["ihome"]
    (data / "marker.txt").write_text("hello", encoding="utf-8")
    (data / "pcap").mkdir()
    (data / "pcap" / "keep.pcap").write_bytes(b"PCAPDATA")
    (certs / "server.crt").write_text("cert", encoding="utf-8")

    proc = _run_install(s["env"], "backup", *_common_args(s))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "备份完成" in proc.stdout
    archives = sorted((ihome / "backups").glob("backup_*.tar.gz"))
    assert len(archives) == 1
    rc, out, err = _cli("inspect", archives[0])
    assert rc == 0, err
    info = json.loads(out.strip().splitlines()[-1])
    assert info["excluded_pcap"] is True and info["pcap_included"] is False and info["has_pcap"] is False
    assert "data/pcap/keep.pcap" not in _tar_names(archives[0])

    # 移走第一份归档（避免同一秒内同名覆盖），再验证 --include-pcap 仍可显式带 PCAP。
    shutil.move(str(archives[0]), str(tmp_path / "default_excluded.tar.gz"))
    proc = _run_install(s["env"], "backup", "--include-pcap", *_common_args(s))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    archives = sorted((ihome / "backups").glob("backup_*.tar.gz"))
    assert len(archives) == 1
    rc, out, err = _cli("inspect", archives[0])
    assert rc == 0, err
    info = json.loads(out.strip().splitlines()[-1])
    assert info["excluded_pcap"] is False and info["has_pcap"] is True and info["restore_mode"] == "replace"
    assert "data/pcap/keep.pcap" in _tar_names(archives[0])


@needs_bash
def test_shell_restore_excluded_archive_merges_and_keeps_pcap(tmp_path):
    s = _shell_setup(tmp_path)
    data, certs = s["data"], s["certs"]
    (data / "marker.txt").write_text("from-archive", encoding="utf-8")
    (data / "only-in-archive.txt").write_text("from-archive", encoding="utf-8")
    (data / "pcap").mkdir()
    (data / "pcap" / "archived.pcap").write_bytes(b"ARCHIVED")
    (certs / "server.crt").write_text("cert-archived", encoding="utf-8")
    archive = tmp_path / "excluded.tar.gz"
    rc, out, err = _cli("create", "--data-dir", data, "--certs-dir", certs, "--output", archive, "--label", "manual")
    assert rc == 0, err
    assert json.loads(out.strip().splitlines()[-1])["excluded_pcap"] is True

    (data / "marker.txt").write_text("current-marker", encoding="utf-8")
    (data / "only-in-archive.txt").unlink()
    (data / "only-current.txt").write_text("keep-me", encoding="utf-8")
    (data / "pcap" / "current.pcap").write_bytes(b"CURRENTPCAP")
    (data / "pcap" / "archived.pcap").unlink()
    (certs / "server.crt").write_text("cert-current", encoding="utf-8")

    proc = _run_install(s["env"], "restore", _msys(archive), *_common_args(s))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "恢复完成" in proc.stdout

    assert (data / "marker.txt").read_text(encoding="utf-8") == "from-archive"
    assert (data / "only-in-archive.txt").read_text(encoding="utf-8") == "from-archive"
    assert (data / "only-current.txt").read_text(encoding="utf-8") == "keep-me"
    assert (data / "pcap" / "current.pcap").read_bytes() == b"CURRENTPCAP"
    assert not (data / "pcap" / "archived.pcap").exists()
    assert (certs / "server.crt").read_text(encoding="utf-8") == "cert-archived"

    safety = list((s["ihome"] / "backups").glob("pre_restore_*.tar.gz"))
    assert len(safety) == 1
    rc, out, err = _cli("inspect", safety[0])
    assert rc == 0, err
    sinfo = json.loads(out.strip().splitlines()[-1])
    assert sinfo["excluded_pcap"] is True and sinfo["has_pcap"] is False
    assert not list(s["ihome"].glob("data.pre_restore_*"))


@needs_bash
def test_shell_restore_legacy_full_archive_replaces_whole_data_dir(tmp_path):
    s = _shell_setup(tmp_path)
    data, certs = s["data"], s["certs"]
    (data / "marker.txt").write_text("current-marker", encoding="utf-8")
    (data / "only-current.txt").write_text("keep-me", encoding="utf-8")
    (data / "pcap").mkdir()
    (data / "pcap" / "current.pcap").write_bytes(b"CURRENTPCAP")
    (certs / "server.crt").write_text("cert-current", encoding="utf-8")
    # Legacy full archive: no excluded_pcap marker, contains its own data/ + certs/.
    archive = tmp_path / "legacy.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        _add_bytes(tar, "data/ndr.db", b"legacy-db-bytes")
        _add_bytes(tar, "data/marker.txt", b"legacy-marker")
        _add_bytes(tar, "data/only-legacy.txt", b"legacy")
        _add_bytes(tar, "data/pcap/legacy.pcap", b"LEGACYP")
        _add_bytes(tar, "certs/server.crt", b"cert-legacy")
        _add_bytes(tar, "manifest.json", json.dumps({
            "product": "Sulan NDR", "format": 1, "label": "manual",
            "created_at": "2026-01-01T00:00:00Z", "version": "0.9.0", "build": "old",
        }).encode("utf-8"))
    rc, out, err = _cli("inspect", archive)
    assert rc == 0, err
    info = json.loads(out.strip().splitlines()[-1])
    assert info["excluded_pcap"] is False and info["restore_mode"] == "replace" and info["has_pcap"] is True

    proc = _run_install(s["env"], "restore", _msys(archive), *_common_args(s))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "恢复完成" in proc.stdout
    assert (data / "marker.txt").read_text(encoding="utf-8") == "legacy-marker"
    assert (data / "only-legacy.txt").exists()
    assert not (data / "only-current.txt").exists()
    assert (data / "pcap" / "legacy.pcap").read_bytes() == b"LEGACYP"
    assert not (data / "pcap" / "current.pcap").exists()
    assert (certs / "server.crt").read_text(encoding="utf-8") == "cert-legacy"


@needs_bash
def test_shell_restore_health_failure_rolls_back_and_keeps_pcap(tmp_path):
    s = _shell_setup(tmp_path)
    data, certs = s["data"], s["certs"]
    (data / "marker.txt").write_text("from-archive", encoding="utf-8")
    (data / "pcap").mkdir()
    (data / "pcap" / "archived.pcap").write_bytes(b"ARCHIVED")
    (certs / "server.crt").write_text("cert-archived", encoding="utf-8")
    archive = tmp_path / "excluded.tar.gz"
    rc, out, err = _cli("create", "--data-dir", data, "--certs-dir", certs, "--output", archive, "--label", "manual")
    assert rc == 0, err
    assert json.loads(out.strip().splitlines()[-1])["excluded_pcap"] is True

    (data / "marker.txt").write_text("current-marker", encoding="utf-8")
    (data / "only-current.txt").write_text("keep-me", encoding="utf-8")
    (data / "pcap" / "current.pcap").write_bytes(b"CURRENTPCAP")
    (data / "pcap" / "archived.pcap").unlink()
    (certs / "server.crt").write_text("cert-current", encoding="utf-8")

    proc = _run_install(
        s["env"], "restore", _msys(archive), *_common_args(s),
        extra_env={"MOCK_HEALTH_FAIL": "1"},
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "已回退到恢复前状态" in (proc.stdout + proc.stderr)
    assert (data / "marker.txt").read_text(encoding="utf-8") == "current-marker"
    assert (data / "only-current.txt").read_text(encoding="utf-8") == "keep-me"
    assert (data / "pcap" / "current.pcap").read_bytes() == b"CURRENTPCAP"
    assert not (data / "pcap" / "archived.pcap").exists()
    assert (certs / "server.crt").read_text(encoding="utf-8") == "cert-current"
    assert not list(s["ihome"].glob("data.pre_restore_*"))
    assert list((s["ihome"] / "backups").glob("pre_restore_*.tar.gz"))


@needs_bash
def test_shell_prune_backups_delegates_to_backup_tool(tmp_path):
    s = _shell_setup(tmp_path)
    backups = tmp_path / "backups"
    backups.mkdir()
    now = time.time()
    for i in range(8):
        f = backups / ("backup_%d.tar.gz" % i)
        f.write_bytes(b"x")
        os.utime(f, (now - 1000 + i, now - 1000 + i))
    (backups / "keep.txt").write_text("not-a-backup", encoding="utf-8")
    script = tmp_path / "run_prune.sh"
    script.write_text(
        "set -u\n"
        'source "' + _msys(COMMON_SH) + '"\n'
        'prune_backups "' + _msys(backups) + '" "' + _msys(BACKUP_PY) + '"\n'
        'echo "RC=$?"\n',
        encoding="utf-8",
    )
    proc = subprocess.run(
        [BASH, _msys(script)], cwd=str(SRC_DIR), env=s["env"], capture_output=True,
        text=True, encoding="utf-8", errors="replace", timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "RC=0" in proc.stdout
    assert "备份保留清理" in proc.stdout
    remaining = sorted(p.name for p in backups.glob("backup_*.tar.gz"))
    assert remaining == [
        "backup_2.tar.gz", "backup_3.tar.gz", "backup_4.tar.gz",
        "backup_5.tar.gz", "backup_6.tar.gz", "backup_7.tar.gz",
    ]
    assert (backups / "keep.txt").exists()
