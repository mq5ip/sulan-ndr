"""Seed step: simulated firewall device and two response policies.

Policies are enabled before the demo traffic replay so that the real alert
pipeline (alert.created -> response policy handler) creates the demo response
actions: pending approvals for C2 alerts and already-executed dry-run actions
for the remaining high/critical alerts. No action state is written by hand."""
from __future__ import annotations

from sqlalchemy import select

from app.core.db import session_scope
from app.models import FirewallDevice, ResponsePolicy

from .common import seed_user
from .data import DEMO_FIREWALL_DEVICE, DEMO_POLICIES


def seed_response() -> dict:
    from app.domains.response import service as response_service

    device_created = False
    policies_created = 0
    policies_existing = 0
    with session_scope() as db:
        user = seed_user(db)
        device = db.scalar(select(FirewallDevice).where(FirewallDevice.name == DEMO_FIREWALL_DEVICE["name"]))
        if device is None:
            device = response_service.create_device(db, dict(DEMO_FIREWALL_DEVICE), user=user)
            db.commit()
            device_created = True
        device_id = int(device.id)
        device_name = device.name
        for spec in DEMO_POLICIES:
            existing = db.scalar(select(ResponsePolicy).where(ResponsePolicy.name == spec["name"]))
            if existing is not None:
                policies_existing += 1
                continue
            payload = dict(spec)
            payload["device_id"] = device_id
            response_service.create_policy(db, payload, user=user)
            db.commit()
            policies_created += 1
    return {
        "device_id": device_id,
        "device_name": device_name,
        "device_created": device_created,
        "policies_created": policies_created,
        "policies_existing": policies_existing,
    }
