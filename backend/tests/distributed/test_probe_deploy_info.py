"""Read-only probe deployment metadata endpoint tests (T52)."""
from __future__ import annotations

import json
import re

from sqlalchemy import select

from app.core.version import get_version_info
from app.models.auth import AuditLog

API = "/api/v1/distributed"

PACKAGE_RE = re.compile(r"^sulan-probe-\d+\.\d+\.\d+-linux-(x86_64|aarch64)\.zip$")


def _get(client, headers=None):
    return client.get(f"{API}/probe-deploy-info", headers=headers or {})


def test_probe_deploy_info_requires_login(client):
    r = _get(client)
    assert r.status_code == 401, r.text
    body = r.json()
    assert body["error"]["code"] == "UNAUTHENTICATED"


def test_probe_deploy_info_viewer_and_above(client, admin_headers, analyst_headers, viewer_headers):
    for headers in (viewer_headers, analyst_headers, admin_headers):
        r = _get(client, headers)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["product"] == "Sulan NDR Probe"
        assert body["packages"]


def test_probe_deploy_info_contract_fields_match_build(client, viewer_headers):
    info = get_version_info()
    r = _get(client, viewer_headers)
    assert r.status_code == 200, r.text
    data = r.json()

    assert data["version"] == info["version"]
    assert data["build"] == info["build"]
    assert data["token_endpoint"] == "/api/v1/distributed/enrollment-tokens"
    assert data["docs_path"] == "deploy/probe/README.md"
    assert data["install_script"] == "install-probe.sh"
    assert isinstance(data["notes"], list) and data["notes"]
    assert isinstance(data["options"], dict) and data["options"]
    # Stable additive keys for T53 console rendering.
    for key in (
        "product", "version", "build", "packages", "center_url_placeholder",
        "unpack_command_template", "install_command", "install_command_template",
        "install_script", "requirements", "token_endpoint", "docs_path",
        "options", "notes",
    ):
        assert key in data, key

    arches = [p["arch"] for p in data["packages"]]
    assert arches == ["x86_64", "aarch64"]
    version = info["version"]
    for pkg in data["packages"]:
        assert pkg["filename"] == f"sulan-probe-{version}-linux-{pkg['arch']}.zip"
        assert PACKAGE_RE.match(pkg["filename"]), pkg["filename"]
        assert pkg["format"] == "zip"
        assert pkg["unpack_dir"] == f"sulan-probe-{version}"
        assert pkg["installer"] == "install-probe.sh"

    # Command templates use placeholders, never embedded credentials or center credentials.
    cmd = data["install_command"]
    assert cmd.startswith("sudo ./install-probe.sh --center https://")
    assert "<center-host>:9443" in cmd
    assert "--token-file <token-file>" in cmd
    assert "--name <probe-name>" in cmd
    tmpl = data["install_command_template"]
    for placeholder in ("{center_url}", "{token_file}", "{probe_name}", "{interface}", "--ca-cert {ca_cert}", "--insecure"):
        assert placeholder in tmpl, placeholder
    assert f"sulan-probe-{version}-linux-{{arch}}.zip" in data["unpack_command_template"]
    assert "python3 -m zipfile -e" in data["unpack_command_template"]
    assert f"cd sulan-probe-{version}" in data["unpack_command_template"]

    # Self-signed certificate handling, outbound direction and minimum requirements are documented.
    req = data["requirements"]
    assert "openEuler 24.03" in req["os"]
    assert "x86_64" in req["os"] and "aarch64" in req["os"]
    assert "3.11" in req["python"]
    assert "root" in req["privilege"]
    assert "9443" in req["network"]
    assert data["options"]["tls"].find("--ca-cert") >= 0
    assert any("9443" in n for n in data["notes"])
    assert any("自签证书" in n for n in data["notes"])


def test_probe_deploy_info_has_no_credentials_or_secrets(client, admin_headers, viewer_headers, db_session):
    # Create an enrollment token and a node so real secrets exist in the DB.
    tok = client.post(f"{API}/enrollment-tokens", json={"max_uses": 1}, headers=admin_headers)
    assert tok.status_code == 201, tok.text
    plain_token = tok.json()["token"]
    enroll = client.post(
        "/api/v1/probe/enroll",
        json={"name": "t52-deploy-info-node"},
        headers={"X-Enrollment-Token": plain_token},
    )
    assert enroll.status_code == 201, enroll.text
    node_secret = enroll.json()["node_secret"]

    db_session.expire_all()
    before = len(db_session.scalars(select(AuditLog)).all())
    r = _get(client, viewer_headers)
    assert r.status_code == 200, r.text
    text = r.text
    dumped = json.dumps(r.json(), ensure_ascii=False)
    assert plain_token not in text
    assert node_secret not in text
    assert "secret" not in dumped.lower()
    assert "password" not in dumped.lower()
    assert "Bearer " not in text
    # No data mutation / audit row from this read-only endpoint.
    assert _get(client, viewer_headers).status_code == 200
    db_session.expire_all()
    after = len(db_session.scalars(select(AuditLog)).all())
    assert after == before
