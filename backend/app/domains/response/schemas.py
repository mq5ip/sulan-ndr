"""Pydantic schemas for the response domain (request bodies)."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict


class _In(BaseModel):
    model_config = ConfigDict(extra="ignore")


class FirewallDeviceCreate(_In):
    name: Any = None
    vendor: Any = None
    model: Any = None
    adapter_type: Any = None
    mode: Any = None
    base_url: Any = None
    host: Any = None
    port: Any = None
    username: Any = None
    password: Any = None
    api_key: Any = None
    verify_tls: Any = True
    timeout_seconds: Any = 10
    field_mapping: Any = None
    command_templates: Any = None
    device_group: Any = None
    enabled: Any = True


class FirewallDeviceUpdate(_In):
    name: Any = None
    model: Any = None
    adapter_type: Any = None
    mode: Any = None
    base_url: Any = None
    host: Any = None
    port: Any = None
    username: Any = None
    password: Any = None
    api_key: Any = None
    verify_tls: Any = None
    timeout_seconds: Any = None
    field_mapping: Any = None
    command_templates: Any = None
    device_group: Any = None
    enabled: Any = None


class ResponsePolicyCreate(_In):
    name: Any = None
    description: Any = None
    enabled: Any = None
    mode: Any = None
    conditions: Any = None
    action_type: Any = None
    device_id: Any = None
    dry_run: Any = None
    priority: Any = None


class ResponsePolicyUpdate(_In):
    name: Any = None
    description: Any = None
    enabled: Any = None
    mode: Any = None
    conditions: Any = None
    action_type: Any = None
    device_id: Any = None
    dry_run: Any = None
    priority: Any = None


class ResponseActionCreate(_In):
    action_type: Any = None
    target_value: Any = None
    target_asset_id: Any = None
    target_type: Any = None
    firewall_device_id: Any = None
    incident_id: Any = None
    alert_id: Any = None
    policy_id: Any = None
    parameters: Any = None
    dry_run: Any = None
    reason: Any = None
    confirm_token: Any = None


class ActionApproveIn(_In):
    note: Any = None


class ActionRejectIn(_In):
    reason: Any = None
