#!/bin/sh
# 溯澜 NDR 容器入口：准备数据/证书目录；缺少 TLS 证书时尝试用 openssl 生成自签证书，然后 exec 主进程。
set -eu
export PYTHONDONTWRITEBYTECODE=1

DATA_DIR="${NDR_DATA_DIR:-/app/data}"
CERT="${NDR_TLS_CERT:-/app/certs/server.crt}"
KEY="${NDR_TLS_KEY:-/app/certs/server.key}"

mkdir -p "$DATA_DIR" 2>/dev/null || true

if [ ! -s "$CERT" ] || [ ! -s "$KEY" ]; then
  if command -v openssl >/dev/null 2>&1; then
    echo "[ndr] 未找到 TLS 证书，生成自签证书: $CERT"
    openssl req -x509 -nodes -newkey rsa:2048 -days 825 -sha256 \
      -keyout "$KEY" -out "$CERT" -subj "/CN=sulan-ndr" \
      -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" || {
        echo "[ndr] 自签证书生成失败（证书目录可能为只读挂载）" >&2
        exit 1
      }
    chmod 600 "$KEY" 2>/dev/null || true
  else
    echo "[ndr] 缺少 TLS 证书（$CERT / $KEY），且容器内没有 openssl。" >&2
    echo "[ndr] 请先在宿主机执行 install.sh --mode docker（会自动生成证书），或手工生成后挂载到 /app/certs；" >&2
    echo "[ndr] 手工命令示例：" >&2
    echo "[ndr]   openssl req -x509 -nodes -newkey rsa:2048 -days 825 -keyout deploy/certs/server.key -out deploy/certs/server.crt -subj '/CN=sulan-ndr' -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1'" >&2
    exit 1
  fi
fi

exec "$@"
