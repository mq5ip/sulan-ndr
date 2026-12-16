"""Domain router auto-discovery and loading (docs/OWNERSHIP.md section 2).

Each directory app/domains/<module>/ containing router.py is loaded in sorted
order. router.py exports either `routers: list[APIRouter]` or `router: APIRouter`
(with the domain's own prefix, e.g. prefix="/capture", never "/api/v1"); an
optional `on_startup(app)` hook is collected and run during lifespan startup.
"""
from __future__ import annotations

import importlib
import logging
from pathlib import Path

from fastapi import APIRouter, FastAPI

logger = logging.getLogger("ndr.routing")


def discover_domain_modules(package: str = "app.domains") -> list[str]:
    """Return sorted names of domain packages that expose a router.py."""
    pkg = importlib.import_module(package)
    found: set[str] = set()
    for entry in getattr(pkg, "__path__", []):
        root = Path(entry)
        if not root.is_dir():
            continue
        for child in root.iterdir():
            name = child.name
            if not child.is_dir():
                continue
            if name.startswith("_") or not name.isidentifier():
                continue
            if (child / "router.py").is_file():
                found.add(name)
    return sorted(found)


def load_domain_routers(
    app: FastAPI, package: str = "app.domains", prefix: str = "/api/v1"
) -> list[str]:
    """Import and mount every domain router. Raises RuntimeError on failure."""
    hooks = getattr(app.state, "startup_hooks", None)
    if hooks is None:
        hooks = []
        app.state.startup_hooks = hooks
    loaded: list[str] = []
    for name in discover_domain_modules(package):
        module_name = f"{package}.{name}.router"
        try:
            module = importlib.import_module(module_name)
        except Exception as exc:
            logger.exception("failed to import domain router %s", module_name)
            raise RuntimeError(f"无法装载域路由 {module_name}: {exc}") from exc
        routers = getattr(module, "routers", None)
        if routers is None:
            single = getattr(module, "router", None)
            if single is None:
                raise RuntimeError(
                    f"域路由 {module_name} 必须导出 router 或 routers"
                )
            routers = [single]
        if not isinstance(routers, (list, tuple)):
            routers = [routers]
        for r in routers:
            if not isinstance(r, APIRouter):
                raise RuntimeError(f"域路由 {module_name} 导出的不是 APIRouter")
            app.include_router(r, prefix=prefix)
        hook = getattr(module, "on_startup", None)
        if callable(hook):
            hooks.append(hook)
        loaded.append(name)
    logger.info("loaded domain routers: %s", ", ".join(loaded) or "(none)")
    return loaded
