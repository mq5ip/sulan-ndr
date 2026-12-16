"""Pure-Python feature/score helpers for behavioural detection.

Everything here is deterministic and side-effect free so the detectors can be
unit-tested directly (DGA scoring, beacon periodicity, entropy, robust
statistics, internal-IP classification, URL/domain parsing helpers).
"""
from __future__ import annotations

import ipaddress
import math
import re
import statistics
from collections import Counter
from datetime import datetime
from typing import Any, Iterable, Sequence


# ---------------------------------------------------------------------------
# basic math helpers
# ---------------------------------------------------------------------------

def shannon_entropy(text: str) -> float:
    """Shannon entropy (bits/char) of a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def byte_entropy(data: bytes) -> float:
    """Shannon entropy (bits/byte) of raw bytes, 0.0-8.0."""
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def mean(values: Sequence[float]) -> float:
    return float(statistics.fmean(values)) if values else 0.0


def stdev(values: Sequence[float]) -> float:
    """Population standard deviation (0 for n<=1)."""
    if len(values) <= 1:
        return 0.0
    return float(statistics.pstdev(values))


def percentile(values: Sequence[float], pct: float) -> float:
    """Linear-interpolated percentile (pct in 0-100)."""
    if not values:
        return 0.0
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return ordered[0]
    k = (len(ordered) - 1) * (max(0.0, min(100.0, pct)) / 100.0)
    lo = int(math.floor(k))
    hi = int(math.ceil(k))
    if lo == hi:
        return ordered[lo]
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (k - lo)


def median_mad(values: Sequence[float]) -> tuple[float, float]:
    """Return (median, MAD). MAD is the raw median absolute deviation."""
    if not values:
        return 0.0, 0.0
    med = float(statistics.median(values))
    mad = float(statistics.median([abs(float(v) - med) for v in values]))
    return med, mad


def robust_z(value: float, values: Sequence[float]) -> float:
    """Robust z-score using median/MAD (0.6745 scaling), falling back to mean/std.

    Returns 0.0 when there is no spread and value does not exceed the location.
    """
    if not values:
        return 0.0
    med, mad = median_mad(values)
    if mad > 0:
        return 0.6745 * (value - med) / mad
    sd = stdev(values)
    if sd > 0:
        return (value - med) / sd
    if value > med:
        return 10.0
    return 0.0


def zscore(value: float, values: Sequence[float]) -> float:
    """Classic z-score against mean/population stddev (0 when no spread and no exceedance)."""
    if not values:
        return 0.0
    m = mean(values)
    sd = stdev(values)
    if sd > 0:
        return (value - m) / sd
    if value > m:
        return 10.0
    return 0.0


def ewma(values: Sequence[float], alpha: float = 0.3) -> list[float]:
    """Exponentially weighted moving average series."""
    if not values:
        return []
    if not (0.0 < alpha <= 1.0):
        raise ValueError("alpha must be in (0, 1]")
    out: list[float] = []
    current = float(values[0])
    for i, v in enumerate(values):
        v = float(v)
        current = v if i == 0 else alpha * v + (1 - alpha) * current
        out.append(current)
    return out


# ---------------------------------------------------------------------------
# network helpers
# ---------------------------------------------------------------------------

_INTERNAL_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]


def parse_ip(value: str | None) -> ipaddress._BaseAddress | None:
    if not value:
        return None
    try:
        return ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None


def is_internal_ip(value: str | None) -> bool:
    """RFC1918 / loopback / link-local / CGNAT / ULA.  Documentation ranges are
    treated as *external* (useful for synthetic tests/demo data)."""
    ip = parse_ip(value)
    if ip is None:
        return False
    v4 = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped else ip
    for net in _INTERNAL_NETS:
        try:
            if v4 in net:
                return True
        except TypeError:
            continue
    return False


SECOND_LEVEL_TLDS = {
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "com.hk", "com.tw", "com.sg", "com.au", "co.uk", "org.uk", "ac.uk",
    "co.jp", "ne.jp", "or.jp", "co.kr", "com.br", "co.in", "co.za",
    "com.mx", "com.tr", "com.ru", "co.nz", "com.ar",
}

COMMON_TLDS = {
    "com", "net", "org", "cn", "io", "co", "gov", "edu", "info", "biz", "me",
    "tv", "cc", "ru", "de", "uk", "jp", "fr", "us", "app", "dev", "cloud",
    "site", "online", "tech", "top", "xyz", "vip", "club", "shop", "ai",
}
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "buzz", "click", "link",
    "work", "review", "date", "loan", "racing", "win", "bid", "stream",
    "download", "men", "party", "trade", "icu", "monster", "rest", "quest",
}

# Common English bigrams (used as a cheap n-gram plausibility check).
COMMON_BIGRAMS = {
    "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es",
    "or", "te", "of", "ed", "is", "it", "al", "ar", "st", "to", "nt", "ng",
    "se", "ha", "as", "ou", "io", "le", "ve", "co", "me", "de", "hi", "ri",
    "ro", "ic", "ne", "ea", "ra", "ce", "li", "ch", "ll", "be", "ma", "si",
    "om", "ur", "ca", "el", "ta", "la", "ns", "di", "fo", "ho", "pe", "ec",
    "pr", "no", "ct", "us", "ac", "ot", "il", "tr", "ly", "nc", "et", "ut",
    "ss", "so", "rs", "un", "lo", "wa", "ge", "ie", "wh", "ee", "wi", "em",
    "ad", "ol", "rt", "po", "ew", "na", "ul", "ni", "ck", "ph", "sh", "br",
    "gh", "da", "ay", "ck", "fi", "up", "au", "ck", "sp", "cr", "gr", "pl",
}

# Small dictionary of tokens that strongly indicate a human-readable domain.
COMMON_WORDS = {
    "www", "mail", "smtp", "imap", "pop", "web", "api", "cdn", "static", "img",
    "image", "images", "video", "videos", "login", "auth", "account", "accounts",
    "admin", "portal", "shop", "store", "pay", "payment", "payments", "bank",
    "news", "blog", "forum", "docs", "doc", "help", "support", "service",
    "services", "cloud", "app", "apps", "dev", "test", "staging", "prod",
    "update", "updates", "download", "downloads", "secure", "security", "vpn",
    "remote", "office", "drive", "calendar", "meet", "chat", "message", "sms",
    "mobile", "m", "time", "weather", "map", "maps", "search", "google",
    "youtube", "facebook", "twitter", "instagram", "linkedin", "apple",
    "microsoft", "windows", "office365", "outlook", "live", "msn", "bing",
    "amazon", "aws", "azure", "github", "gitlab", "git", "npm", "pypi",
    "docker", "k8s", "kubernetes", "slack", "zoom", "teams", "dropbox",
    "adobe", "oracle", "salesforce", "servicenow", "workday", "atlassian",
    "cloudflare", "akamai", "gstatic", "googleapis", "qq", "wechat", "weixin",
    "baidu", "alipay", "taobao", "tmall", "jd", "weibo", "bilibili", "zhihu",
    "douyin", "bytedance", "tencent", "aliyun", "huawei", "xiaomi", "netease",
    "sina", "sohu", "163", "126", "gov", "edu", "org", "net", "com", "local",
}

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_VOWELS = set("aeiou")


def normalize_domain(name: str) -> str:
    return (name or "").strip().lower().rstrip(".")


def split_domain(name: str) -> tuple[list[str], str, str]:
    """Return (labels, base_domain, main_label) for a hostname.

    main_label is the registrable label immediately before the public suffix
    (handles common second-level ccTLDs like com.cn / co.uk).
    """
    labels = [l for l in normalize_domain(name).split(".") if l]
    if len(labels) < 2:
        return labels, normalize_domain(name), (labels[-1] if labels else "")
    last2 = ".".join(labels[-2:])
    if last2 in SECOND_LEVEL_TLDS and len(labels) >= 3:
        suffix_len = 2
    else:
        suffix_len = 1
    base = ".".join(labels[-(suffix_len + 1):])
    main_label = labels[-(suffix_len + 1)]
    return labels, base, main_label


def domain_in_list(domain: str, suffixes: Iterable[str]) -> bool:
    d = normalize_domain(domain)
    if not d:
        return False
    for s in suffixes:
        s = normalize_domain(s)
        if not s:
            continue
        if d == s or d.endswith("." + s):
            return True
    return False


def dga_features(domain: str) -> dict[str, Any]:
    """Compute interpretable DGA features for a domain name."""
    labels, base, main = split_domain(domain)
    tld = labels[-1] if labels else ""
    L = len(main)
    entropy = shannon_entropy(main)
    digits = sum(1 for c in main if c.isdigit())
    hyphens = main.count("-")
    vowels = sum(1 for c in main if c in _VOWELS)
    digit_ratio = digits / L if L else 0.0
    vowel_ratio = vowels / L if L else 0.0
    # longest run of consonants
    max_run = 0
    run = 0
    for c in main:
        if c.isalpha() and c not in _VOWELS:
            run += 1
            max_run = max(max_run, run)
        else:
            run = 0
    # bigram plausibility
    bigrams = [main[i:i + 2] for i in range(L - 1)] if L > 1 else []
    if bigrams:
        known = sum(1 for b in bigrams if b in COMMON_BIGRAMS)
        bigram_score = known / len(bigrams)
    else:
        bigram_score = 0.0
    # dictionary hit: whole label or a token inside it (split on '-' and digits)
    tokens = [t for t in re.split(r"[^a-z]+", main) if len(t) >= 3]
    dict_hit = main in COMMON_WORDS or any(t in COMMON_WORDS for t in tokens)
    # common prefixes/suffixes of real domains ("...ing", "...er" etc.) are
    # captured by the bigram/dictionary signals.
    return {
        "domain": normalize_domain(domain),
        "main_label": main,
        "tld": tld,
        "label_length": L,
        "entropy": round(entropy, 3),
        "digit_count": digits,
        "digit_ratio": round(digit_ratio, 3),
        "vowel_ratio": round(vowel_ratio, 3),
        "max_consonant_run": max_run,
        "hyphen_count": hyphens,
        "bigram_score": round(bigram_score, 3),
        "dictionary_hit": dict_hit,
    }


def dga_score(domain: str, features: dict[str, Any] | None = None) -> dict[str, Any]:
    """Score a domain 0..1 for DGA-likeness with additive feature contributions."""
    f = features or dga_features(domain)
    L = f["label_length"]
    entropy = f["entropy"]
    contributions: list[dict[str, Any]] = []

    def add(feature: str, weight: float, reason: str) -> None:
        contributions.append({"feature": feature, "weight": round(weight, 3), "reason": reason})

    if L >= 20:
        add("label_length", 0.35, f"主标签长度 {L} ≥ 20")
    elif L >= 16:
        add("label_length", 0.27, f"主标签长度 {L} ≥ 16")
    elif L >= 12:
        add("label_length", 0.18, f"主标签长度 {L} ≥ 12")
    elif L >= 10:
        add("label_length", 0.08, f"主标签长度 {L} ≥ 10")

    if entropy >= 4.0:
        add("entropy", 0.30, f"信息熵 {entropy} ≥ 4.0")
    elif entropy >= 3.5:
        add("entropy", 0.22, f"信息熵 {entropy} ≥ 3.5")
    elif entropy >= 3.0:
        add("entropy", 0.12, f"信息熵 {entropy} ≥ 3.0")

    if f["digit_ratio"] >= 0.35:
        add("digit_ratio", 0.22, f"数字占比 {f['digit_ratio']} ≥ 0.35")
    elif f["digit_ratio"] >= 0.20:
        add("digit_ratio", 0.12, f"数字占比 {f['digit_ratio']} ≥ 0.20")

    if f["max_consonant_run"] >= 5:
        add("consonant_run", 0.16, f"最长连续辅音 {f['max_consonant_run']} ≥ 5")
    elif f["max_consonant_run"] >= 4:
        add("consonant_run", 0.09, f"最长连续辅音 {f['max_consonant_run']} ≥ 4")

    if L >= 8 and f["vowel_ratio"] < 0.15:
        add("vowel_ratio", 0.10, f"元音占比 {f['vowel_ratio']} < 0.15")

    if L > 1:
        if f["bigram_score"] < 0.10:
            add("bigram_score", 0.16, f"常见二元组占比 {f['bigram_score']} < 0.10")
        elif f["bigram_score"] < 0.20:
            add("bigram_score", 0.09, f"常见二元组占比 {f['bigram_score']} < 0.20")
        elif f["bigram_score"] >= 0.45:
            add("bigram_score", -0.20, f"常见二元组占比 {f['bigram_score']} ≥ 0.45")
        elif f["bigram_score"] >= 0.32:
            add("bigram_score", -0.10, f"常见二元组占比 {f['bigram_score']} ≥ 0.32")

    if f["dictionary_hit"]:
        add("dictionary", -0.40, "命中常用词典")
    if f["tld"] in SUSPICIOUS_TLDS:
        add("suspicious_tld", 0.08, f"可疑顶级域 .{f['tld']}")
    elif f["tld"] in COMMON_TLDS:
        add("common_tld", -0.05, f"常见顶级域 .{f['tld']}")

    raw = sum(c["weight"] for c in contributions)
    score = max(0.0, min(1.0, raw))
    return {"score": round(score, 4), "features": f, "contributions": contributions}


# ---------------------------------------------------------------------------
# beacon periodicity
# ---------------------------------------------------------------------------

def beacon_analysis(
    times: Sequence[datetime],
    min_interval_seconds: float = 30.0,
    max_interval_seconds: float = 3600.0,
) -> dict[str, Any]:
    """Analyse connection timestamps for periodic (beacon) behaviour."""
    ts = sorted(t for t in times if t is not None)
    result: dict[str, Any] = {
        "count": len(ts),
        "intervals": [],
        "interval_count": 0,
        "mean_interval": None,
        "median_interval": None,
        "stddev_interval": None,
        "cv": None,
        "min_interval": None,
        "max_interval": None,
        "is_periodic": False,
    }
    if len(ts) < 2:
        return result
    intervals = [round((ts[i + 1] - ts[i]).total_seconds(), 3) for i in range(len(ts) - 1)]
    # drop near-zero/duplicate timestamps that would distort periodicity
    usable = [i for i in intervals if i >= 0.5]
    result["intervals"] = intervals
    result["interval_count"] = len(usable)
    if len(usable) < 2:
        return result
    m = mean(usable)
    sd = stdev(usable)
    cv = sd / m if m > 0 else 0.0
    result.update({
        "mean_interval": round(m, 3),
        "median_interval": round(float(statistics.median(usable)), 3),
        "stddev_interval": round(sd, 3),
        "cv": round(cv, 4),
        "min_interval": round(min(usable), 3),
        "max_interval": round(max(usable), 3),
    })
    if min_interval_seconds <= m <= max_interval_seconds:
        result["is_periodic"] = True
    return result


def is_weak_tls_version(version: str | None) -> bool:
    v = (version or "").strip().lower().replace("_", "").replace("-", "")
    if not v:
        return False
    if v in {"sslv2", "sslv3", "tlsv1", "tlsv10", "tlsv11", "tls10", "tls11", "1.0", "1.1", "ssl3", "ssl2"}:
        return True
    return any(tok in v for tok in ("sslv2", "sslv3", "tlsv1.0", "tlsv1.1", "tlsv10", "tlsv11")) and not any(
        tok in v for tok in ("tlsv1.2", "tlsv1.3")
    )


_WEAK_CIPHER_TOKENS = (
    "RC4", "3DES", "DES_", "DES-", "_DES", "-DES", "EXPORT", "NULL", "MD5",
    "ADH", "AECDH", "ANON", "RC2", "IDEA", "SEED",
)


def is_weak_cipher(cipher: str | None) -> bool:
    c = (cipher or "").upper()
    if not c:
        return False
    return any(tok in c for tok in _WEAK_CIPHER_TOKENS)


# ---------------------------------------------------------------------------
# sliding-window helpers (used by the detectors)
# ---------------------------------------------------------------------------

def best_distinct_window(
    events: Sequence[tuple[datetime, Any, Any]],
    window_seconds: float,
) -> dict[str, Any]:
    """Find the sub-window with the most distinct values.

    events: sorted list of (timestamp, value, payload). Returns best window
    (start, end, distinct_count, distinct_values, events_in_window).
    """
    left = 0
    counts: Counter = Counter()
    best = {"count": 0, "start": None, "end": None, "values": [], "events": []}
    for right, (ts, value, payload) in enumerate(events):
        counts[value] += 1
        while left <= right and (ts - events[left][0]).total_seconds() > window_seconds:
            old = events[left][1]
            counts[old] -= 1
            if counts[old] <= 0:
                del counts[old]
            left += 1
        if len(counts) > best["count"]:
            best = {
                "count": len(counts),
                "start": events[left][0],
                "end": ts,
                "values": list(counts.keys()),
                "events": list(events[left:right + 1]),
            }
    return best


def best_sum_window(
    events: Sequence[tuple[datetime, float, Any]],
    window_seconds: float,
) -> dict[str, Any]:
    """Find the sub-window with the largest sum of numeric values."""
    left = 0
    total = 0.0
    best = {"sum": 0.0, "start": None, "end": None, "events": []}
    for right, (ts, value, payload) in enumerate(events):
        total += float(value or 0)
        while left <= right and (ts - events[left][0]).total_seconds() > window_seconds:
            total -= float(events[left][1] or 0)
            left += 1
        if total > best["sum"]:
            best = {"sum": total, "start": events[left][0], "end": ts, "events": list(events[left:right + 1])}
    return best


def best_count_window(
    events: Sequence[tuple[datetime, Any]],
    window_seconds: float,
) -> dict[str, Any]:
    """Find the sub-window with the most events."""
    left = 0
    best = {"count": 0, "start": None, "end": None, "events": []}
    for right, (ts, payload) in enumerate(events):
        while left <= right and (ts - events[left][0]).total_seconds() > window_seconds:
            left += 1
        n = right - left + 1
        if n > best["count"]:
            best = {"count": n, "start": events[left][0], "end": ts, "events": list(events[left:right + 1])}
    return best


def extract_host_from_url(url: str | None) -> str | None:
    """Return lowercase hostname from a URL-ish string (no external imports)."""
    if not url:
        return None
    text = str(url).strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    elif text.startswith("//"):
        text = text[2:]
    host = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in host:
        host = host.rsplit("@", 1)[1]
    if host.startswith("["):  # ipv6 literal
        host = host[1:].split("]", 1)[0]
    elif ":" in host:
        host = host.rsplit(":", 1)[0]
    return normalize_domain(host) or None


def utc_timestamp(dt: datetime) -> float:
    """Epoch seconds for an aware datetime (naive is assumed UTC)."""
    return dt.timestamp()
