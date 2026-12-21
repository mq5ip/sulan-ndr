# 溯澜 NDR 离线 Python 依赖 wheelhouse（Linux x86_64）

本目录供 CPython 3.11 离线部署使用，仅包含 Linux wheel，不含 sdist、Windows/macOS wheel 或可执行样本。目标基线：x86_64 `manylinux2014`（glibc ≥ 2.17）。**v2.0.1 起仅支持 x86_64，aarch64 wheelhouse 已移除。**

## 当前状态（v2.0.1，PostgreSQL/TimescaleDB）

- `requirements.lock` 包含 `psycopg==3.3.10`（纯 Python）、`psycopg-binary==3.3.10`（原生 libpq）、`tzdata==2026.6`（纯 Python）。应用使用 SQLAlchemy URL `postgresql+psycopg://`；离线环境不再依赖 SQLite。
- x86_64：**39 个 wheel**（32 个纯 Python、7 个原生），总大小 21,097,965 字节；MANIFEST/SHA256SUMS 已重生成。
- lock 为 39 个固定版本、无未声明 wheel。下列命令实跑 `RESULT: PASS`（退出码 0）：

```bash
python -B src/deploy/wheelhouse/verify_wheelhouse.py --lock src/backend/requirements.lock
# [ OK ] x86_64: 39 wheels (32 pure, 7 native), 21097965 bytes, all tags valid for cp311/manylinux2014_x86_64, requirements satisfied
# RESULT: PASS
```

## 目录与清单

- `x86_64/`：39 个 wheel + `MANIFEST.txt` + `SHA256SUMS`；`MANIFEST.txt` 是 TSV（`#` 为元信息），`SHA256SUMS` 为 `sha256sum -c` 兼容格式。
- `verify_wheelhouse.py`：按 lock 对 x86_64 目录检查固定版本、数量、平台标签与 SHA-256，并重写 `MANIFEST.txt` 与 `SHA256SUMS`。
- 新增原生 wheel：x86_64 `psycopg_binary-3.3.10-cp311-cp311-manylinux2014_x86_64.manylinux_2_17_x86_64.whl`。另有 `psycopg-3.3.10-py3-none-any.whl`、`tzdata-2026.6-py2.py3-none-any.whl`。

## 直接依赖说明

`requirements.lock` 包含运行时/测试的全部固定版本（fastapi、uvicorn、websockets、SQLAlchemy、pydantic、pydantic-settings、python-multipart、PyJWT、httpx、requests、psutil、cryptography、pytest，以及本次数据库依赖）；具体版本及全部传递依赖以 lock、每架构 MANIFEST 为准，不再在本文件手抄一份会漂移的完整表。

`colorama` 是 pytest/click 的 Windows 标记依赖，在 Windows 宿主交叉下载/dry-run 时收入；Linux 安装不会选中。`pytest` 属测试工具随 lock 收入，生产运行不导入测试。

## 本次验证边界

- 已实跑：`verify_wheelhouse.py --lock src/backend/requirements.lock` 对 x86_64 校验与清单生成；新增部署单元测试仅验证脚本契约，不等同于 Linux 离线安装实测。
- 2026-12-18 另以目标 cp311 范围完成交叉 `pip --dry-run --ignore-installed --no-index --only-binary=:all: --find-links deploy/wheelhouse/x86_64 -r backend/requirements.txt`，解析 39 个包（包含 psycopg 3.3.10 / psycopg-binary / tzdata）。Windows 宿主 dry-run 会列出 colorama（Linux 上不安装），仍是 39 个名称。
- 未在本任务完成：真实 Linux 主机安装/导入 psycopg、TimescaleDB 镜像/扩展包下载、Docker 启动。必须由目标机或容器验收；dry-run 不等同真实安装。
