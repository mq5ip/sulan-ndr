# syntax=docker/dockerfile:1
# 溯澜 NDR 运行镜像（Python 3.11 + 单容器 uvicorn HTTPS 9443 + DNS/后端一体）
# 构建参数：
#   NDR_ARCH    x86_64（仅支持 x86_64；留空时按容器架构自动推导并拒绝非 amd64）
#   NDR_OFFLINE 0=在线 pip 安装 | 1=仅使用 deploy/wheelhouse/<arch>（需上下文内含 Linux wheelhouse）
# 说明：容器内默认 root 运行（需要访问挂载的 data/certs，并可选 CAP_NET_RAW 做旁路采集）；
#       不修改宿主机网卡/路由/防火墙；仅对外暴露 9443（HTTPS）、5514/udp+tcp（Syslog 接入）。

FROM python:3.11-slim-bookworm

ARG NDR_ARCH=
ARG NDR_OFFLINE=0
ARG NDR_VERSION=1.0.0
ARG NDR_BUILD=dev
ARG NDR_GIT_COMMIT=nogit

LABEL org.opencontainers.image.title="Sulan NDR" \
      org.opencontainers.image.description="溯澜 NDR 流量分析与威胁检测系统" \
      org.opencontainers.image.version="${NDR_VERSION}" \
      org.opencontainers.image.revision="${NDR_GIT_COMMIT}"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    NDR_ENV=production \
    NDR_DEMO_MODE=false \
    NDR_SEED_DEMO=false \
    NDR_DATA_DIR=/app/data \
    NDR_TLS_CERT=/app/certs/server.crt \
    NDR_TLS_KEY=/app/certs/server.key \
    NDR_HTTP_HOST=0.0.0.0 \
    NDR_HTTPS_PORT=9443 \
    NDR_LOG_LEVEL=INFO \
    NDR_VERSION="${NDR_VERSION}" \
    NDR_BUILD="${NDR_BUILD}" \
    NDR_GIT_COMMIT="${NDR_GIT_COMMIT}"

WORKDIR /app

# 1) 依赖安装：在线或离线（仅 Linux manylinux wheelhouse；Windows/macOS wheel 不可用）
COPY backend/requirements.txt /app/backend/requirements.txt
COPY deploy/wheelhouse/ /tmp/wheelhouse/
RUN set -eux; \
    arch="${NDR_ARCH}"; \
    if [ -z "$arch" ]; then \
        case "$(dpkg --print-architecture)" in \
            amd64) arch=x86_64 ;; \
            *) echo "不支持的容器架构: $(dpkg --print-architecture)（仅支持 amd64/x86_64）" >&2; exit 1 ;; \
        esac; \
    fi; \
    if [ "$arch" != "x86_64" ]; then \
        echo "不支持的容器架构: $arch（仅支持 amd64/x86_64）" >&2; exit 1; \
    fi; \
    echo "Sulan NDR image arch=$arch offline=${NDR_OFFLINE}"; \
    if [ "${NDR_OFFLINE}" = "1" ]; then \
        test -d "/tmp/wheelhouse/$arch" || { echo "离线构建需要 deploy/wheelhouse/$arch（Linux manylinux wheel），请使用 scripts/build-wheelhouse.sh 生成或使用完整离线包" >&2; exit 1; }; \
        if ls "/tmp/wheelhouse/$arch"/*.whl 2>/dev/null | grep -Eq '(win_amd64|win32|win_arm64|macosx)'; then \
            echo "wheelhouse 含 Windows/macOS wheel，不能用于 Linux 镜像构建" >&2; exit 1; \
        fi; \
        python -m pip install --no-index --find-links "/tmp/wheelhouse/$arch" --only-binary=:all: -r /app/backend/requirements.txt; \
    else \
        python -m pip install -r /app/backend/requirements.txt; \
    fi; \
    rm -rf /tmp/wheelhouse

# 2) 应用代码、预构建前端、版本与部署脚本
COPY backend/app /app/backend/app
COPY frontend/dist /app/frontend/dist
COPY VERSION /app/VERSION
COPY install.sh /app/install.sh
COPY deploy /app/deploy

RUN set -eux; \
    find /app/backend -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true; \
    rm -rf /app/deploy/tests /app/deploy/images /app/deploy/certs/server.crt /app/deploy/certs/server.key; \
    chmod 755 /app/install.sh /app/deploy/docker-entrypoint.sh /app/deploy/healthcheck.py /app/deploy/migrate.py /app/deploy/backup.py; \
    mkdir -p /app/data /app/certs

VOLUME ["/app/data", "/app/certs"]
EXPOSE 9443 5514/udp 5514/tcp

HEALTHCHECK --interval=30s --timeout=8s --start-period=25s --retries=3 \
    CMD ["python", "/app/deploy/healthcheck.py", "--port", "9443", "--insecure", "--timeout", "4"]

ENTRYPOINT ["/app/deploy/docker-entrypoint.sh"]
CMD ["python", "-m", "uvicorn", "app.main:app", "--app-dir", "/app/backend", "--host", "0.0.0.0", "--port", "9443", "--ssl-certfile", "/app/certs/server.crt", "--ssl-keyfile", "/app/certs/server.key", "--proxy-headers", "--forwarded-allow-ips", "127.0.0.1"]
