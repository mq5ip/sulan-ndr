"""Incidents domain: alerts, incidents, attack chains and correlation rules."""
from .router import router, routers, on_startup

__all__ = ["router", "routers", "on_startup"]
