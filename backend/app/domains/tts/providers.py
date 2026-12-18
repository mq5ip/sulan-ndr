"""External text-to-speech request builders and a bounded binary transport.

Only HTTPS endpoints are accepted. Every send re-checks the final URL through
app.core.outbound (send-time DNS resolution), redirects are never followed and
response bodies are bounded. Error objects carry only stable codes / HTTP
status, never credentials, request headers or upstream response bodies.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from xml.sax.saxutils import escape as xml_escape

import requests

from app.core.errors import AppError
from app.core.outbound import check_outbound_url

MAX_AUDIO_BYTES = 8 * 1024 * 1024
PROVIDER_LOCAL = "local"
PROVIDER_OPENAI = "openai_compatible"
PROVIDER_AZURE = "azure_speech"
EXTERNAL_PROVIDERS = (PROVIDER_OPENAI, PROVIDER_AZURE)
ALL_PROVIDERS = (PROVIDER_LOCAL, *EXTERNAL_PROVIDERS)

DEFAULT_VOICES = {
    PROVIDER_OPENAI: "alloy",
    PROVIDER_AZURE: "zh-CN-XiaoxiaoNeural",
}
DEFAULT_MODELS = {PROVIDER_OPENAI: "tts-1", PROVIDER_AZURE: ""}

_RESERVED_OPENAI_FIELDS = frozenset({"model", "input", "voice", "speed", "response_format"})
AZURE_FORMATS = {
    "mp3": "audio-24khz-48kbitrate-mono-mp3",
    "wav": "riff-24khz-16bit-mono-pcm",
}
_AUDIO_CONTENT_TYPES = frozenset({"application/ogg", "application/octet-stream"})


class ProviderError(Exception):
    """A safe, credential-free synthesis failure."""

    def __init__(self, code: str, *, status_code: int | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.status_code = status_code


@dataclass(frozen=True)
class PreparedSpeech:
    provider: str
    method: str
    url: str
    headers: dict[str, str]
    json_body: dict[str, Any] | None
    data: bytes | None
    timeout: float
    max_bytes: int = MAX_AUDIO_BYTES


@dataclass(frozen=True)
class AudioResult:
    audio: bytes
    content_type: str


def _append_path(base_url: str, suffix: str) -> str:
    parts = urlsplit(base_url)
    path = parts.path.rstrip("/")
    if not path.endswith(suffix):
        path += suffix
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))


def _openai_payload(
    *, text: str, model: str, voice: str, speed: float, audio_format: str, extra_params: dict[str, Any]
) -> dict[str, Any]:
    if set(extra_params) & _RESERVED_OPENAI_FIELDS:
        raise ProviderError("invalid_configuration")
    payload: dict[str, Any] = {
        "model": model,
        "input": text,
        "voice": voice,
        "speed": speed,
        "response_format": audio_format,
    }
    for key, value in extra_params.items():
        payload[key] = value
    return payload


def _azure_ssml(text: str, *, voice: str, speed: float) -> str:
    match = re.match(r"^([a-z]{2,3}-[A-Z]{2})", voice)
    lang = match.group(1) if match else "en-US"
    safe_voice = xml_escape(voice, {'"': "&quot;", "'": "&apos;"})
    safe_text = xml_escape(text)
    # SSML prosody rate accepts a relative numeric multiplier (1.0 = baseline).
    rate = format(speed, "g")
    return (
        "<speak version=\"1.0\" xml:lang=\"" + lang + "\" xmlns=\"http://www.w3.org/2001/10/synthesis\">"
        "<voice name=\"" + safe_voice + "\">"
        "<prosody rate=\"" + rate + "\">" + safe_text + "</prosody>"
        "</voice></speak>"
    )


def prepare_speech(
    cfg: Any, api_key: str | None, text: str, *, voice: str | None = None, speed: float | None = None
) -> PreparedSpeech:
    """Build the provider-native request without performing network I/O."""
    provider = cfg.provider
    if provider not in EXTERNAL_PROVIDERS:
        raise ProviderError("invalid_configuration")
    if not api_key:
        raise ProviderError("credentials_missing")
    if not cfg.base_url:
        raise ProviderError("configuration_incomplete")
    chosen_voice = voice if voice is not None else cfg.voice
    chosen_speed = float(speed if speed is not None else cfg.speed)
    if provider == PROVIDER_OPENAI:
        url = _append_path(cfg.base_url, "/audio/speech")
        payload = _openai_payload(
            text=text, model=cfg.model, voice=chosen_voice, speed=chosen_speed,
            audio_format=cfg.audio_format, extra_params=dict(cfg.extra_params or {}),
        )
        return PreparedSpeech(
            provider=provider, method="POST", url=url,
            headers={
                "Authorization": "Bearer " + api_key,
                "Content-Type": "application/json",
                "Accept": "audio/*",
                "User-Agent": "sulan-ndr-tts/1.0",
            },
            json_body=payload, data=None, timeout=float(cfg.timeout_seconds),
        )
    output_format = AZURE_FORMATS.get(cfg.audio_format)
    if output_format is None or (cfg.extra_params or {}):
        raise ProviderError("invalid_configuration")
    url = _append_path(cfg.base_url, "/cognitiveservices/v1")
    ssml = _azure_ssml(text, voice=chosen_voice, speed=chosen_speed)
    return PreparedSpeech(
        provider=provider, method="POST", url=url,
        headers={
            "Ocp-Apim-Subscription-Key": api_key,
            "Content-Type": "application/ssml+xml",
            "X-Microsoft-OutputFormat": output_format,
            "Accept": "audio/*",
            "User-Agent": "sulan-ndr-tts/1.0",
        },
        json_body=None, data=ssml.encode("utf-8"), timeout=float(cfg.timeout_seconds),
    )


def _request(method: str, url: str, **kwargs: Any) -> Any:
    """Single transport seam (tests replace this symbol; production uses requests)."""
    return requests.request(method, url, **kwargs)


def send(prepared: PreparedSpeech) -> AudioResult:
    """Perform one send. Caller already decrypted the credential for this attempt."""
    try:
        check_outbound_url(prepared.url, field="base_url", require_https=True)
    except AppError as exc:
        raise ProviderError("outbound_blocked") from exc
    resp: Any = None
    try:
        resp = _request(
            prepared.method,
            prepared.url,
            headers=dict(prepared.headers),
            json=prepared.json_body,
            data=prepared.data,
            timeout=prepared.timeout,
            allow_redirects=False,
            stream=True,
            verify=True,
        )
        status = int(getattr(resp, "status_code", 0) or 0)
        if 300 <= status < 400:
            raise ProviderError("redirect_blocked", status_code=status)
        if not 200 <= status < 300:
            raise ProviderError("upstream_http_error", status_code=status)
        raw_headers = getattr(resp, "headers", None)
        content_type_raw = ""
        if raw_headers is not None:
            # Supports requests' CaseInsensitiveDict and plain test dicts.
            content_type_raw = str(raw_headers.get("Content-Type") or raw_headers.get("content-type") or "")
        content_type = content_type_raw.split(";", 1)[0].strip().lower()
        if not (content_type.startswith("audio/") or content_type in _AUDIO_CONTENT_TYPES):
            raise ProviderError("invalid_content_type", status_code=status)
        chunks: list[bytes] = []
        total = 0
        for chunk in resp.iter_content(chunk_size=8192):
            if not chunk:
                continue
            if isinstance(chunk, str):
                chunk = chunk.encode("utf-8")
            total += len(chunk)
            if total > prepared.max_bytes:
                raise ProviderError("response_too_large", status_code=status)
            chunks.append(chunk)
        if total == 0:
            raise ProviderError("empty_audio", status_code=status)
        return AudioResult(audio=b"".join(chunks), content_type=content_type)
    except ProviderError:
        raise
    except requests.Timeout as exc:
        raise ProviderError("timeout") from exc
    except requests.RequestException as exc:
        raise ProviderError("network_error") from exc
    finally:
        if resp is not None:
            close = getattr(resp, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass


SAFE_MESSAGES = {
    "invalid_configuration": "TTS 服务配置无效",
    "credentials_missing": "未配置外部 TTS 凭据",
    "credentials_unreadable": "外部 TTS 凭据无法解密，请重新保存凭据",
    "configuration_incomplete": "外部 TTS 配置不完整",
    "outbound_blocked": "出站地址被安全策略拒绝",
    "redirect_blocked": "外部 TTS 返回重定向，已拒绝跟随",
    "timeout": "外部 TTS 请求超时",
    "network_error": "无法连接外部 TTS 服务",
    "invalid_content_type": "外部 TTS 未返回受支持的音频类型",
    "empty_audio": "外部 TTS 返回空音频",
    "response_too_large": "外部 TTS 音频超过大小上限",
    "upstream_http_error": "外部 TTS 服务返回错误",
}


def safe_message(exc: ProviderError) -> str:
    base = SAFE_MESSAGES.get(exc.code, "外部 TTS 服务不可用")
    if exc.code == "upstream_http_error" and exc.status_code is not None:
        return f"{base}（HTTP {exc.status_code}）"
    return base
