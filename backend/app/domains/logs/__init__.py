"""Logs domain: ingestion, normalization, log source management and search.

Public entry points:
- router: APIRouter mounted under /api/v1/logs (see app.main.load_domain_routers)
- on_startup(app): called by app lifespan; stops stale listeners, registers scheduler
  jobs and auto-starts enabled log sources.
"""
from __future__ import annotations

from . import listeners, parser, service
from .router import router
from .service import on_startup

__all__ = ["router", "on_startup", "service", "parser", "listeners"]
