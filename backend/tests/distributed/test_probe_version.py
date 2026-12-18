"""Release version propagation from the unpacked probe tree to the center."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from probe import agent as agent_module
from probe import ProbeAgent


def _source_tree_version() -> str:
    return (Path(agent_module.__file__).resolve().parents[2] / "VERSION").read_text(encoding="utf-8").strip()


def test_probe_module_version_matches_shipped_version_file():
    expected = _source_tree_version()
    assert expected
    assert agent_module.VERSION == expected
    assert expected != agent_module._FALLBACK_VERSION


@pytest.mark.parametrize("content", ["9.8.7\n", " 9.8.7-rc.1 "])
def test_version_reader_accepts_release_file(tmp_path, content):
    version_file = tmp_path / "VERSION"
    version_file.write_text(content, encoding="utf-8")
    assert agent_module._read_probe_version(version_file) == content.strip()


@pytest.mark.parametrize("content", [None, "", "   ", "not-a-version", "9.8.7\n9.8.8", "9.8.7; import os", "9.8.7\x00", "1.2.3-" + "x" * 40])
def test_version_reader_falls_back_for_missing_or_malformed_file(tmp_path, content):
    version_file = tmp_path / "VERSION"
    if content is not None:
        version_file.write_text(content, encoding="utf-8")
    assert agent_module._read_probe_version(version_file) == agent_module._FALLBACK_VERSION


def test_unpacked_package_reports_its_own_version_file(tmp_path):
    """The installed layout is <root>/app/backend/probe/agent.py + <root>/app/VERSION."""
    app = tmp_path / "app"
    backend = app / "backend"
    shutil.copytree(
        Path(agent_module.__file__).resolve().parent, backend / "probe",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    (app / "VERSION").write_text("9.8.7\n", encoding="utf-8")
    env = os.environ.copy()
    env["PYTHONPATH"] = str(backend)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    completed = subprocess.run(
        [sys.executable, "-B", "-c", "import json, probe; print(json.dumps({'version': probe.VERSION, 'path': probe.agent.__file__}))"],
        cwd=tmp_path, env=env, capture_output=True, text=True, encoding="utf-8", timeout=30,
    )
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert payload["version"] == "9.8.7"
    assert Path(payload["path"]).resolve() == (backend / "probe" / "agent.py").resolve()


def test_live_enroll_and_heartbeat_report_real_version(live_center, live_admin_headers, tmp_path):
    expected = _source_tree_version()
    token = httpx.post(
        f"{live_center}/api/v1/distributed/enrollment-tokens",
        json={"description": "probe-version", "group_name": "edge", "max_uses": 1, "expires_in_hours": 1},
        headers=live_admin_headers, timeout=15,
    )
    assert token.status_code == 201, token.text
    agent = ProbeAgent.enroll(tmp_path / "probe-version", live_center, token.json()["token"], "probe-version")
    try:
        assert agent_module.VERSION == expected
        detail = httpx.get(
            f"{live_center}/api/v1/distributed/nodes/{agent.node_id}", headers=live_admin_headers, timeout=20,
        )
        assert detail.status_code == 200, detail.text
        assert detail.json()["status"] == "online"
        assert detail.json()["version"] == expected
        hb = agent.send_heartbeat()
        assert hb["ack"] is True
        assert agent_module.VERSION == expected
        again = httpx.get(
            f"{live_center}/api/v1/distributed/nodes/{agent.node_id}", headers=live_admin_headers, timeout=20,
        )
        assert again.status_code == 200, again.text
        assert again.json()["version"] == expected
    finally:
        agent.close()
