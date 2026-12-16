"""Domain router auto-discovery and loading (docs/OWNERSHIP.md section 2)."""
from __future__ import annotations

import sys
import textwrap
import uuid

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.routing import discover_domain_modules, load_domain_routers


def _write(base, rel: str, text: str) -> None:
    path = base / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text), encoding="utf-8")


@pytest.fixture()
def temp_package(tmp_path):
    """Factory that creates a throwaway top-level package on sys.path."""
    created: list[str] = []

    def _make(modules: dict[str, dict[str, str]], extra_dirs: tuple[str, ...] = ()) -> str:
        name = "ndr_tmpdom_" + uuid.uuid4().hex[:8]
        root = tmp_path / name
        root.mkdir()
        (root / "__init__.py").write_text("", encoding="utf-8")
        for mod, files in modules.items():
            (root / mod).mkdir()
            (root / mod / "__init__.py").write_text("", encoding="utf-8")
            for fn, src in files.items():
                _write(root / mod, fn, src)
        for d in extra_dirs:
            (root / d).mkdir()
        sys.path.insert(0, str(tmp_path))
        created.append(name)
        return name

    yield _make
    for name in created:
        sys.path[:] = [p for p in sys.path if p != str(tmp_path)]
        for key in [k for k in sys.modules if k == name or k.startswith(name + ".")]:
            sys.modules.pop(key, None)


GOOD_ROUTER = """
from fastapi import APIRouter

router = APIRouter(prefix="/good", tags=["good"])

@router.get("/ping")
def ping():
    return {"pong": True, "hook": None}


def on_startup(app):
    app.state.good_started = True
"""


def test_discover_app_domains_includes_auth_and_system():
    names = discover_domain_modules()
    assert "auth" in names and "system" in names
    assert names == sorted(names)
    assert all(not n.startswith("_") for n in names)


def test_load_single_router_and_startup_hook(temp_package):
    pkg = temp_package(
        {"good": {"router.py": GOOD_ROUTER}},
        extra_dirs=("_hidden", "nodir"),
    )
    # _hidden has no router.py; nodir neither -> only good is discovered.
    assert discover_domain_modules(pkg) == ["good"]

    app = FastAPI()
    loaded = load_domain_routers(app, package=pkg)
    assert loaded == ["good"]

    # route mounted under /api/v1/<router prefix>
    c = TestClient(app)
    r = c.get("/api/v1/good/ping")
    assert r.status_code == 200
    assert r.json() == {"pong": True, "hook": None}
    # not mounted at root
    assert c.get("/good/ping").status_code == 404

    # startup hook collected (not executed by load)
    assert len(app.state.startup_hooks) == 1
    assert callable(app.state.startup_hooks[0])
    app.state.startup_hooks[0](app)
    assert app.state.good_started is True


def test_load_multiple_routers_in_order(temp_package):
    multi = """
from fastapi import APIRouter

a = APIRouter(prefix="/a")
b = APIRouter(prefix="/b")

@a.get("/x")
def ax():
    return {"r": "a"}

@b.post("/y")
def by():
    return {"r": "b"}

routers = [a, b]
"""
    single_router_in_routers = """
from fastapi import APIRouter
router = APIRouter(prefix="/zz")
routers = [router]
"""
    pkg = temp_package({"multi": {"router.py": multi}, "zz_single": {"router.py": single_router_in_routers}})
    app = FastAPI()
    loaded = load_domain_routers(app, package=pkg)
    assert loaded == ["multi", "zz_single"]  # sorted
    c = TestClient(app)
    assert c.get("/api/v1/a/x").json() == {"r": "a"}
    assert c.post("/api/v1/b/y").json() == {"r": "b"}
    # routers list takes precedence over router
    assert c.get("/api/v1/zz/x").status_code == 404
    assert hasattr(app.state, "startup_hooks")


def test_broken_router_raises_runtime_error(temp_package):
    pkg = temp_package({"broken": {"router.py": "import definitely_not_a_real_module_xyz\n"}})
    with pytest.raises(RuntimeError) as excinfo:
        load_domain_routers(FastAPI(), package=pkg)
    assert "broken" in str(excinfo.value)


def test_router_missing_exports_raises_runtime_error(temp_package):
    pkg = temp_package({"empty": {"router.py": "VALUE = 1\n"}})
    with pytest.raises(RuntimeError) as excinfo:
        load_domain_routers(FastAPI(), package=pkg)
    assert "router" in str(excinfo.value)

    pkg2 = temp_package({"wrong": {"router.py": "router = object()\n"}})
    with pytest.raises(RuntimeError):
        load_domain_routers(FastAPI(), package=pkg2)


def test_dirs_without_router_are_skipped(temp_package):
    from pathlib import Path

    pkg = temp_package({"helper": {"__init__.py": ""}}, extra_dirs=("_private",))
    _write(Path(sys.path[0]) / pkg, "_private/router.py", GOOD_ROUTER)
    # _private has a router.py but starts with underscore -> ignored
    assert discover_domain_modules(pkg) == []
    app = FastAPI()
    assert load_domain_routers(app, package=pkg) == []
    assert list(getattr(app.state, "startup_hooks", [])) == []
