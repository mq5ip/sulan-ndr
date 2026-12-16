"""One-time SVG CAPTCHA with server-side HMAC-bound verification."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from html import escape

from app.core.config import settings

CAPTCHA_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
CAPTCHA_LENGTH = 5
CAPTCHA_TTL_SECONDS = 120
CAPTCHA_MAX_ENTRIES = 5000

_GLYPHS: dict[str, tuple[str, ...]] = {
    "A": ("01110", "10001", "10001", "11111", "10001", "10001", "10001"),
    "B": ("11110", "10001", "10001", "11110", "10001", "10001", "11110"),
    "C": ("01110", "10001", "10000", "10000", "10000", "10001", "01110"),
    "D": ("11110", "10001", "10001", "10001", "10001", "10001", "11110"),
    "E": ("11111", "10000", "10000", "11110", "10000", "10000", "11111"),
    "F": ("11111", "10000", "10000", "11110", "10000", "10000", "10000"),
    "G": ("01110", "10001", "10000", "10111", "10001", "10001", "01111"),
    "H": ("10001", "10001", "10001", "11111", "10001", "10001", "10001"),
    "J": ("00111", "00010", "00010", "00010", "00010", "10010", "01100"),
    "K": ("10001", "10010", "10100", "11000", "10100", "10010", "10001"),
    "L": ("10000", "10000", "10000", "10000", "10000", "10000", "11111"),
    "M": ("10001", "11011", "10101", "10101", "10001", "10001", "10001"),
    "N": ("10001", "11001", "10101", "10011", "10001", "10001", "10001"),
    "P": ("11110", "10001", "10001", "11110", "10000", "10000", "10000"),
    "Q": ("01110", "10001", "10001", "10001", "10101", "10010", "01101"),
    "R": ("11110", "10001", "10001", "11110", "10100", "10010", "10001"),
    "S": ("01111", "10000", "10000", "01110", "00001", "00001", "11110"),
    "T": ("11111", "00100", "00100", "00100", "00100", "00100", "00100"),
    "U": ("10001", "10001", "10001", "10001", "10001", "10001", "01110"),
    "V": ("10001", "10001", "10001", "10001", "10001", "01010", "00100"),
    "W": ("10001", "10001", "10001", "10101", "10101", "10101", "01010"),
    "X": ("10001", "10001", "01010", "00100", "01010", "10001", "10001"),
    "Y": ("10001", "10001", "01010", "00100", "00100", "00100", "00100"),
    "Z": ("11111", "00001", "00010", "00100", "01000", "10000", "11111"),
    "2": ("01110", "10001", "00001", "00010", "00100", "01000", "11111"),
    "3": ("11110", "00001", "00001", "01110", "00001", "00001", "11110"),
    "4": ("00010", "00110", "01010", "10010", "11111", "00010", "00010"),
    "5": ("11111", "10000", "11110", "00001", "00001", "10001", "01110"),
    "6": ("00110", "01000", "10000", "11110", "10001", "10001", "01110"),
    "7": ("11111", "00001", "00010", "00100", "01000", "01000", "01000"),
    "8": ("01110", "10001", "10001", "01110", "10001", "10001", "01110"),
    "9": ("01110", "10001", "10001", "01111", "00001", "00010", "01100"),
}
assert set(_GLYPHS) == set(CAPTCHA_ALPHABET)


def generate_captcha_answer(length: int = CAPTCHA_LENGTH) -> str:
    """Generate a random answer using the unambiguous CAPTCHA alphabet."""
    if length < 4 or length > 8:
        raise ValueError("unsupported captcha length")
    return "".join(secrets.choice(CAPTCHA_ALPHABET) for _ in range(length))


def _secret_bytes() -> bytes:
    secret = getattr(settings, "secret_key", "") or ""
    if not secret:
        raise RuntimeError("服务端密钥未配置，无法签发验证码")
    return secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)


def _answer_digest(salt: str, answer: str) -> str:
    return hmac.new(_secret_bytes(), f"captcha:{salt}:{answer}".encode("utf-8"), hashlib.sha256).hexdigest()


def render_captcha_svg(answer: str, *, width: int = 150, height: int = 50) -> str:
    """Render the answer as distorted vector glyphs (never as SVG text)."""
    rng = secrets.SystemRandom()
    cell = 4
    glyph_w = 5 * cell
    glyph_h = 7 * cell
    gap = 24
    total_w = gap * (len(answer) - 1) + glyph_w
    start_x = max(4.0, (width - total_w) / 2.0)
    base_y = (height - glyph_h) / 2.0
    palette = ("#8fe9ff", "#d6b468", "#f2f7fb", "#5fd0e8", "#f0a28c")
    parts: list[str] = []
    parts.append(
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-label="图形验证码">'
    )
    grad_id = "bg" + secrets.token_hex(3)
    parts.append("<title>图形验证码</title>")
    parts.append(
        f'<defs><linearGradient id="{grad_id}" x1="0" y1="0" x2="1" y2="1">'
        '<stop offset="0%" stop-color="#0b1c2e"/><stop offset="100%" stop-color="#153149"/>'
        "</linearGradient></defs>"
    )
    parts.append(f'<rect width="{width}" height="{height}" rx="6" fill="url(#{grad_id})"/>')
    for _ in range(5):
        x1 = rng.uniform(0, width)
        y1 = rng.uniform(0, height)
        x2 = rng.uniform(0, width)
        y2 = rng.uniform(0, height)
        color = rng.choice(("#2fb6d9", "#d6b468", "#6f8fa8"))
        parts.append(
            f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
            f'stroke="{color}" stroke-width="{rng.uniform(1.0, 1.8):.2f}" opacity="{rng.uniform(0.25, 0.5):.2f}"/>'
        )
    for idx, ch in enumerate(answer):
        glyph = _GLYPHS[ch]
        segs: list[str] = []
        for row, bits in enumerate(glyph):
            for col, bit in enumerate(bits):
                if bit == "1":
                    x = col * cell
                    y = row * cell
                    segs.append(f"M{x} {y}h{cell}v{cell}h-{cell}z")
        path_d = " ".join(segs)
        cx = start_x + idx * gap + glyph_w / 2.0 + rng.uniform(-1.2, 1.2)
        cy = base_y + glyph_h / 2.0 + rng.uniform(-2.0, 2.0)
        angle = rng.uniform(-13.0, 13.0)
        skew = rng.uniform(-6.0, 6.0)
        tx = cx - glyph_w / 2.0
        ty = cy - glyph_h / 2.0
        color = palette[idx % len(palette)]
        parts.append(
            f'<g transform="translate({tx:.2f} {ty:.2f}) rotate({angle:.1f} {glyph_w / 2:.1f} {glyph_h / 2:.1f}) '
            f'skewX({skew:.1f})"><path d="{path_d}" fill="{color}"/></g>'
        )
    for _ in range(28):
        cx = rng.uniform(2, width - 2)
        cy = rng.uniform(2, height - 2)
        r = rng.uniform(0.5, 1.4)
        color = rng.choice(("#8fe9ff", "#d6b468", "#f2f7fb", "#2fb6d9"))
        parts.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r:.1f}" fill="{color}" opacity="{rng.uniform(0.25, 0.55):.2f}"/>')
    parts.append("</svg>")
    # Defensive: never embed the answer as text content or attributes.
    svg = "".join(parts)
    if ">" + escape(answer) in svg or "\"" + escape(answer) + "\"" in svg:  # pragma: no cover
        raise RuntimeError("captcha rendering must not embed the answer")
    return svg


class CaptchaStore:
    """In-memory one-time CAPTCHA store bound to HMAC digests."""

    def __init__(self, ttl_seconds: int = CAPTCHA_TTL_SECONDS, max_entries: int = CAPTCHA_MAX_ENTRIES, clock=None):
        self.ttl_seconds = int(ttl_seconds)
        self.max_entries = int(max_entries)
        self._clock = clock if clock is not None else time.monotonic
        self._items: dict[str, dict] = {}
        self._lock = threading.Lock()

    def clear(self) -> None:
        with self._lock:
            self._items.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)

    def issue(self, *, ip: str = "", length: int = CAPTCHA_LENGTH) -> dict:
        answer = generate_captcha_answer(length)
        salt = secrets.token_hex(8)
        digest = _answer_digest(salt, answer)
        captcha_id = "cap_" + secrets.token_urlsafe(18)
        now = float(self._clock())
        entry = {"digest": digest, "salt": salt, "expires_at": now + self.ttl_seconds, "created_at": now, "ip": ip or ""}
        with self._lock:
            self._prune_locked(now)
            while len(self._items) >= self.max_entries:
                oldest = next(iter(self._items))
                self._items.pop(oldest, None)
            self._items[captcha_id] = entry
        return {
            "captcha_id": captcha_id,
            "image_svg": render_captcha_svg(answer),
            "expires_in": self.ttl_seconds,
            "length": len(answer),
        }

    def verify(self, captcha_id: str, code: str) -> str:
        """Consume a CAPTCHA atomically. Returns ok|invalid|expired|not_found."""
        if not isinstance(captcha_id, str) or not captcha_id or not isinstance(code, str):
            return "invalid"
        now = float(self._clock())
        with self._lock:
            entry = self._items.pop(captcha_id, None)
            self._prune_locked(now)
        if entry is None:
            return "not_found"
        if now >= float(entry["expires_at"]):
            return "expired"
        normalized = " ".join(code.split()).upper()
        if not normalized:
            return "invalid"
        expected = _answer_digest(entry["salt"], normalized)
        if not hmac.compare_digest(expected, entry["digest"]):
            return "invalid"
        return "ok"

    def _prune_locked(self, now: float) -> None:
        expired = [key for key, entry in self._items.items() if now >= float(entry["expires_at"])]
        for key in expired:
            self._items.pop(key, None)


captcha_store = CaptchaStore()
