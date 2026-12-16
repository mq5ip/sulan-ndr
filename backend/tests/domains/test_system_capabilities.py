import sys
from types import SimpleNamespace

from app.domains.system import info

API = "/api/v1"


def test_system_info_capabilities_real_environment(client, viewer_headers):
    resp = client.get(f"{API}/system/info", headers=viewer_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    caps = body["capabilities"]
    features = body["features"]
    assert set(caps) == {"tls_cert_parse", "ssh_cli"}
    for name, module in (("tls_cert_parse", "cryptography"), ("ssh_cli", "paramiko")):
        entry = caps[name]
        assert entry["module"] == module
        assert isinstance(entry["available"], bool)
        assert isinstance(features[name], bool)
        assert features[name] is entry["available"]
        if entry["available"]:
            assert entry["reason"] is None
            assert "version" not in entry or isinstance(entry["version"], str)
        else:
            assert entry["reason"] in ("missing", "import_error")
            assert isinstance(entry.get("detail"), str) and entry["detail"]


def test_capabilities_available_branch(monkeypatch):
    def fake_import(name):
        return SimpleNamespace(__version__=f"{name}-1.2.3")

    monkeypatch.setattr(info, "importlib", SimpleNamespace(import_module=fake_import))
    caps = info._capabilities()
    assert caps["tls_cert_parse"] == {
        "available": True,
        "module": "cryptography",
        "reason": None,
        "version": "cryptography-1.2.3",
    }
    assert caps["ssh_cli"]["available"] is True
    assert caps["ssh_cli"]["version"] == "paramiko-1.2.3"


def test_capabilities_missing_and_import_error_branches(monkeypatch):
    calls = []

    def fake_import(name):
        calls.append(name)
        if name == "cryptography":
            raise ModuleNotFoundError("No module named cryptography", name="cryptography")
        raise RuntimeError("broken paramiko install with secret /path")

    monkeypatch.setattr(info, "importlib", SimpleNamespace(import_module=fake_import))
    caps = info._capabilities()
    assert calls == ["cryptography", "paramiko"]
    assert caps["tls_cert_parse"]["available"] is False
    assert caps["tls_cert_parse"]["reason"] == "missing"
    assert "cryptography" in caps["tls_cert_parse"]["detail"]
    assert caps["ssh_cli"]["available"] is False
    assert caps["ssh_cli"]["reason"] == "import_error"
    assert "RuntimeError" in caps["ssh_cli"]["detail"]
    # Exception detail must be summarized without leaking the raw message/path.
    assert "secret" not in caps["ssh_cli"]["detail"]


def test_system_info_degrades_when_optional_dependency_import_fails(
    client, viewer_headers, monkeypatch
):
    def fake_import(name):
        raise RuntimeError(f"{name} exploded")

    monkeypatch.setattr(info, "importlib", SimpleNamespace(import_module=fake_import))
    resp = client.get(f"{API}/system/info", headers=viewer_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    for name in ("tls_cert_parse", "ssh_cli"):
        assert body["capabilities"][name]["available"] is False
        assert body["capabilities"][name]["reason"] == "import_error"
        assert body["features"][name] is False
