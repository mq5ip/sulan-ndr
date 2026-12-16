"""HTTP client used by the probe agent to talk to the NDR center (/api/v1/probe)."""
from __future__ import annotations

import gzip as _gzip
from typing import Any

import httpx

DEFAULT_TIMEOUT = 30.0


class ProbeHTTPError(RuntimeError):
    def __init__(self, message: str, *, status_code: int | None = None, code: str | None = None,
                 payload: Any = None, retryable: bool | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.payload = payload
        if retryable is None:
            retryable = status_code is None or status_code >= 500 or status_code in (408, 425, 429)
        self.retryable = retryable


def normalize_center_url(center_url: str) -> str:
    """Return the API base URL (always ends with /api/v1, no trailing slash)."""
    url = (center_url or "").strip().rstrip("/")
    if not url:
        raise ValueError("center_url is required")
    if not url.startswith("http://") and not url.startswith("https://"):
        # Default to TLS: credentials (probe secret / enrollment token) must not
        # travel in cleartext unless the operator explicitly chooses http://
        # (e.g. a loopback demo center).
        url = "https://" + url
    if not url.endswith("/api/v1"):
        url = url + "/api/v1"
    return url


def _error_from_response(resp: httpx.Response) -> ProbeHTTPError:
    code = None
    message = f"center returned HTTP {resp.status_code}"
    payload: Any = None
    try:
        payload = resp.json()
        if isinstance(payload, dict):
            err = payload.get("error") if isinstance(payload.get("error"), dict) else payload
            code = err.get("code")
            msg = err.get("message")
            if msg:
                message = f"{msg} (HTTP {resp.status_code})"
    except Exception:  # noqa: BLE001
        payload = resp.text[:500] if resp.text else None
    return ProbeHTTPError(message, status_code=resp.status_code, code=code, payload=payload)


class ProbeClient:
    """Thin synchronous client. Pass transport= for tests."""

    def __init__(self, center_url: str, *, probe_id: str | None = None, probe_secret: str | None = None,
                 timeout: float = DEFAULT_TIMEOUT, transport: httpx.BaseTransport | None = None):
        self.base_url = normalize_center_url(center_url)
        self.timeout = timeout
        self._transport = transport
        self._client = httpx.Client(base_url=self.base_url, timeout=timeout, transport=transport)
        self._probe_id = probe_id
        self._probe_secret = probe_secret

    # ------------------------------------------------------------- lifecycle
    def close(self) -> None:
        try:
            self._client.close()
        except Exception:  # noqa: BLE001
            pass

    def __enter__(self) -> "ProbeClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def set_credentials(self, probe_id: str, probe_secret: str) -> None:
        self._probe_id = probe_id
        self._probe_secret = probe_secret

    @property
    def auth_headers(self) -> dict[str, str]:
        return {"X-Probe-Id": self._probe_id or "", "X-Probe-Secret": self._probe_secret or ""}

    def _request(self, method: str, path: str, **kwargs) -> httpx.Response:
        headers = dict(kwargs.pop("headers", None) or {})
        if not path.startswith("/probe/enroll"):
            headers.update(self.auth_headers)
        try:
            resp = self._client.request(method, path, headers=headers, **kwargs)
        except httpx.HTTPError as exc:
            raise ProbeHTTPError(f"无法连接中心: {exc}", status_code=None, code="NETWORK_ERROR", retryable=True) from exc
        if resp.status_code >= 400:
            raise _error_from_response(resp)
        return resp

    # -------------------------------------------------------------- protocol
    def enroll(self, enrollment_token: str, payload: dict[str, Any]) -> dict[str, Any]:
        resp = self._request("POST", "/probe/enroll", headers={"X-Enrollment-Token": enrollment_token}, json=payload)
        return resp.json()

    def heartbeat(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/probe/heartbeat", json=payload).json()

    def get_config(self) -> dict[str, Any]:
        return self._request("GET", "/probe/config").json()

    def get_commands(self) -> list[dict[str, Any]]:
        data = self._request("GET", "/probe/commands").json()
        return list(data.get("items") or []) if isinstance(data, dict) else []

    def ack_command(self, command_id: int, *, status: str, result: dict[str, Any] | None = None,
                    error: str | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"status": status}
        if result is not None:
            body["result"] = result
        if error is not None:
            body["error"] = error
        return self._request("POST", f"/probe/commands/{int(command_id)}/ack", json=body).json()

    def ingest(self, data_type: str, raw: bytes, *, use_gzip: bool = False) -> dict[str, Any]:
        headers = {"Content-Type": "application/json"}
        body = raw
        if use_gzip:
            body = _gzip.compress(raw)
            headers["Content-Encoding"] = "gzip"
        resp = self._request("POST", f"/probe/ingest/{data_type}", content=body, headers=headers)
        return resp.json()

    def ingest_pcap(self, raw: bytes, filename: str, batch_id: str, sha256: str) -> dict[str, Any]:
        import urllib.parse

        encoded = urllib.parse.quote(filename or "capture.pcap", safe="")
        headers = {
            "Content-Type": "application/vnd.tcpdump.pcap",
            "X-File-Name": encoded,
            "X-Batch-Id": batch_id,
            "X-File-Sha256": sha256,
        }
        resp = self._request("POST", "/probe/ingest/pcap", content=raw, headers=headers)
        return resp.json()
