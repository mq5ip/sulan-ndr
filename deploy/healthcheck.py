#!/usr/bin/env python3
"""溯澜 NDR 健康检查（容器 HEALTHCHECK 与 doctor 使用，仅标准库）。

用法：healthcheck.py [--host 127.0.0.1] [--port 9443] [--timeout 5] [--insecure] [--http] [--expected-version 1.0.0]
退出码：0 健康（status=ok，且 version 匹配如指定）；1 不健康/请求失败。
"""

from __future__ import annotations

import sys as _sys
_sys.dont_write_bytecode = True  # never leave .pyc in the source tree or release

import argparse
import json
import os
import ssl
import sys
import urllib.request
from datetime import datetime, timezone


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Sulan NDR health check")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=int(os.environ.get("NDR_HTTPS_PORT", "9443")))
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--insecure", action="store_true", help="跳过 TLS 证书校验（自签证书）")
    parser.add_argument("--http", action="store_true", help="使用 http 而不是 https（本机开发端口）")
    parser.add_argument("--expected-version", default="", help="期望的 /api/v1/health version 字段")
    args = parser.parse_args(argv)

    scheme = "http" if args.http else "https"
    url = "%s://%s:%d/api/v1/health" % (scheme, args.host, args.port)
    ctx = None
    if scheme == "https":
        ctx = ssl._create_unverified_context() if args.insecure else ssl.create_default_context()
    req = urllib.request.Request(
        url, headers={"Accept": "application/json", "User-Agent": "sulan-ndr-healthcheck/1.0"}
    )
    try:
        with urllib.request.urlopen(req, timeout=args.timeout, context=ctx) as resp:
            status = resp.status
            body = resp.read().decode("utf-8", "replace")
    except Exception as exc:
        print("[healthcheck] 请求失败 %s: %s" % (url, exc), file=sys.stderr)
        return 1
    try:
        data = json.loads(body)
    except ValueError:
        print("[healthcheck] 响应不是 JSON（HTTP %s）: %s" % (status, body[:200]), file=sys.stderr)
        return 1
    version = str(data.get("version", ""))
    ok = status == 200 and str(data.get("status", "")).lower() == "ok"
    if ok and args.expected_version and version != args.expected_version:
        ok = False
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if ok:
        print("[%s] OK version=%s status=ok url=%s" % (ts, version, url))
        return 0
    print("[%s] UNHEALTHY HTTP %s body=%s url=%s" % (ts, status, body[:300], url), file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
