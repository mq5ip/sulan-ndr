# 溯澜 NDR 离线 Python 依赖 wheelhouse（Linux x86_64 / aarch64）

本目录是溯澜 NDR 离线部署使用的 CPython 3.11 依赖 wheels，由本机（Windows）通过 pip 从 PyPI 交叉下载，目标为 **Linux manylinux2014（glibc ≥ 2.17）**。目录内只有 wheel，不含 sdist、Windows/macOS wheel，也不含任何可执行样本或病毒测试文件。

> 更新记录（2026-12-15，T43/T56/T58）：新增 `websockets 15.0.1`（生产 WebSocket 服务端实现）与 `cryptography 51.0.1`（TLS 证书解析 / TLS 会话密钥被动解密）及其传递依赖 `cffi 2.1.1`、`pycparser 3.12`。当前双架构各 **36 个 wheel**（30 纯 Python + 6 原生扩展）。本 README 的版本/数量/校验结果为当前状态；更早的 32/33 wheel 记录已由本次替换。

## 1. 目录结构

```
deploy/wheelhouse/
├── README.md                  # 本文件
├── verify_wheelhouse.py       # 校验脚本（同时生成 MANIFEST.txt / SHA256SUMS）
├── x86_64/                    # 36 个 wheel + MANIFEST.txt + SHA256SUMS
├── aarch64/                   # 36 个 wheel + MANIFEST.txt + SHA256SUMS
└── logs/                      # 历史 T14 的 pip download / dry-run 日志（仅供参考）
```

每套目录的 `MANIFEST.txt` 列出包名、版本、文件名、WHEEL 平台标签（TSV，`#` 开头为元信息注释）；`SHA256SUMS` 为 `sha256sum -c` 兼容格式。`logs/` 中的文件是 T14 旧构建产物，当前校验结果以本 README、各架构 `MANIFEST.txt` / `SHA256SUMS` 为准。

## 2. 当前构建结果

| 架构 | wheel 数 | 纯 Python | 原生扩展 wheel | wheel 总大小 | 状态 |
|---|---|---|---|---|---|
| x86_64 | 36 | 30 | 6 | 16,568,746 字节（约 15.8 MiB） | 全部校验通过 |
| aarch64 | 36 | 30 | 6 | 16,384,185 字节（约 15.6 MiB） | 全部校验通过 |

两套包名/版本完全一致（13 个直接依赖 + 23 个传递依赖）；**无失败项**，无因缺少 aarch64 wheel 而降级的包。

### 2.1 直接依赖（backend/requirements.txt 解析结果）

| 包 | 版本 | wheel 类型 |
|---|---|---|
| fastapi | 0.168.1 | py3-none-any |
| uvicorn | 0.57.0 | py3-none-any |
| websockets | 15.0.1 | py3-none-any |
| SQLAlchemy | 2.1.10 | cp311-cp311 原生（manylinux2014/2_17/2_28） |
| pydantic | 2.14.4 | py3-none-any |
| pydantic-settings | 2.16.4 | py3-none-any |
| python-multipart | 0.0.34 | py3-none-any |
| PyJWT | 2.15.1 | py3-none-any |
| httpx | 0.29.0 | py3-none-any |
| requests | 2.34.2 | py3-none-any |
| psutil | 7.2.2 | cp36-abi3 原生（x86_64: manylinux2010/2_12/2_28；aarch64: manylinux2014/2_17/2_28） |
| cryptography | 51.0.1 | cp311-abi3 原生（manylinux2014/2_17） |
| pytest | 9.2.0 | py3-none-any |

### 2.2 传递依赖（23 个）

`annotated-doc 0.0.7`、`annotated-types 0.8.0`、`anyio 4.16.0`、`certifi 2026.11.20`、`cffi 2.1.1（原生，cp311-cp311，manylinux2014/2_17）`、`charset_normalizer 3.5.3（原生，cp311-cp311，x86_64: manylinux1/2_5/2_28；aarch64: manylinux2014/2_17/2_28）`、`click 8.5.1`、`colorama 0.4.6`、`h11 0.16.0`、`httpcore 1.0.9`、`idna 3.22`、`iniconfig 2.3.1`、`opentelemetry-api 1.46.1`、`packaging 26.4`、`pluggy 1.7.0`、`pydantic_core 2.50.5（原生，cp311-cp311，manylinux2014/2_17）`、`Pygments 2.21.0`、`pycparser 3.12`、`python-dotenv 1.2.4`、`starlette 1.10.0`、`typing_extensions 4.16.0`、`typing-inspection 0.4.5`、`urllib3 2.8.0`。

> 6 个原生 wheel 为 `SQLAlchemy`、`psutil`、`cryptography`、`cffi`、`pydantic_core`、`charset_normalizer`；其余为 `py3-none-any` 或 `py2.py3-none-any`。每个包的确切文件名与平台标签见 `x86_64/MANIFEST.txt` / `aarch64/MANIFEST.txt`。
> `colorama` 是 `pytest`/`click` 的 Windows 专用环境标记依赖（`platform_system == "Windows"`）。交叉下载时 pip 用宿主（Windows）环境求值环境标记，因此把它一并下载；在 Linux 上该标记为假，**不会安装**，保留它只是让 Windows 上的离线 dry-run 校验也能通过。
> `cryptography` 在非 PyPy 的 Linux 上依赖 `cffi`，`cffi` 依赖 `pycparser`；`typing_extensions` 已是既有依赖，满足 cryptography 对 Python < 3.11 的约束（目标为 3.11）。

## 3. 生成命令（当前批次实际执行）

宿主环境：Windows AMD64，CPython 3.14.3（仅用于交叉下载与静态校验），pip 26.1.1，数据源 PyPI。T58 对 `cryptography==51.0.1` 及其传递依赖分别下载 x86_64 / aarch64：

```bash
python -m pip download --only-binary=:all: \
  --platform manylinux2014_x86_64 --platform manylinux_2_17_x86_64 --platform manylinux_2_28_x86_64 \
  --implementation cp --python-version 3.11 --dest deploy/wheelhouse/x86_64 cryptography==51.0.1
python -m pip download --only-binary=:all: \
  --platform manylinux2014_aarch64 --platform manylinux_2_17_aarch64 --platform manylinux_2_28_aarch64 \
  --implementation cp --python-version 3.11 --dest deploy/wheelhouse/aarch64 cryptography==51.0.1
```

- `--only-binary=:all:` 禁止源码包；任何没有合适 wheel 的依赖会让命令直接失败，不会静默降级。
- 新增 wheel：`cryptography-51.0.1-cp311-abi3-manylinux2014_<arch>.manylinux_2_17_<arch>.whl`、`cffi-2.1.1-cp311-cp311-manylinux2014_<arch>.manylinux_2_17_<arch>.whl`、`pycparser-3.12-py3-none-any.whl`。
- 既有依赖版本保持不变（`websockets 15.0.1` 等）；`backend/requirements.lock` 已补入 3 个精确 pin，与 wheelhouse 双向一致。

## 4. 校验

### 4.1 结构校验 + 生成 MANIFEST/SHA256SUMS

```bash
PYTHONDONTWRITEBYTECODE=1 python deploy/wheelhouse/verify_wheelhouse.py --lock backend/requirements.lock
# 期望输出：
# [ OK ] x86_64: 36 wheels (30 pure, 6 native), 16568746 bytes, all tags valid for cp311/manylinux2014_x86_64, requirements satisfied
#         lock: 36 pinned packages verified (exact versions present, no undeclared wheels)
# [ OK ] aarch64: 36 wheels (30 pure, 6 native), 16384185 bytes, all tags valid for cp311/manylinux2014_aarch64, requirements satisfied
#         lock: 36 pinned packages verified (exact versions present, no undeclared wheels)
# RESULT: PASS
```

`verify_wheelhouse.py` 逐项检查：

1. 目录内除 `MANIFEST.txt`/`SHA256SUMS` 外全部是 `.whl`，无 sdist、无临时文件、无 `.exe`/`.com`/病毒样本类命名文件；
2. wheel 文件名可解析，且标签集合与 CPython 3.11 + `manylinux2014_<arch>`（含 pip 展开的旧 manylinux 别名）有交集；
3. 文件名与内嵌 `.dist-info/WHEEL` 中所有平台标签必须为 `any` 或本架构 Linux 标签（`*_x86_64` / `*_aarch64`），出现 `win*`/`macosx`/异构架构标签即失败；
4. ZIP 完整性、`METADATA` Name/Version 与文件名一致、无重复包；
5. `backend/requirements.txt` 每一项存在且版本满足约束；`backend/requirements.lock` 每个 pin 存在且版本精确一致，且目录内没有未在 lock 声明的 wheel（双向一致）。

校验通过后会重写两套目录的 `MANIFEST.txt` 与 `SHA256SUMS`。

### 4.2 离线可解析性验证（pip dry-run，不联网）

```bash
TMPD=$(mktemp -d)
python -m pip install --dry-run --ignore-installed --no-index \
  --find-links deploy/wheelhouse/x86_64 --only-binary=:all: \
  --platform manylinux2014_x86_64 --platform manylinux_2_17_x86_64 \
  --implementation cp --python-version 3.11 \
  --target "$TMPD/x86" -r backend/requirements.lock
# 同样对 aarch64 执行，预期 Would install 36 个包
rm -rf "$TMPD"
```

本次两套架构 `--no-index` dry-run 退出码均为 0，`Would install` 均为 36 个包（直接 + 传递依赖闭包完整）。注意：Windows 宿主求值环境标记时仍会把 colorama 计入（Linux 上不会安装）。

### 4.3 校验和

```bash
(cd deploy/wheelhouse/x86_64 && sha256sum -c SHA256SUMS)
(cd deploy/wheelhouse/aarch64 && sha256sum -c SHA256SUMS)
```

## 5. openEuler 离线安装示例

把整个 `deploy/wheelhouse/<arch>/` 随离线包拷贝到目标机（安装脚本实际路径为发布目录 `deploy/wheelhouse/<arch>`）：

```bash
(cd deploy/wheelhouse/x86_64 && sha256sum -c SHA256SUMS)
python3.11 -m pip install \
  --no-index --find-links deploy/wheelhouse/x86_64 --only-binary=:all: \
  -r backend/requirements.lock
```

- 目标机原生安装不要带 `--platform` / `--python-version`（那会让 pip 进入交叉安装模式并强制要求 `--target`）。
- 离线环境可设置 `PIP_NO_INDEX=1`；安装后不需要编译工具链（6 个原生 wheel 覆盖 SQLAlchemy、psutil、cryptography、cffi、pydantic_core、charset_normalizer 的扩展）。
- 若目标机 pip 版本过旧导致解析异常，需升级 pip 或使用随离线包提供的 pip wheel（本 wheelhouse 不包含 pip/setuptools/wheel 本身）。

## 6. 版本升级 / 重建流程

1. 修改 `backend/requirements.txt` 并同步 `backend/requirements.lock` 的精确 pin。
2. 清空旧 wheel 再下载（避免新旧版本并存导致重复包校验失败）：
   ```bash
   rm -rf deploy/wheelhouse/x86_64 deploy/wheelhouse/aarch64
   mkdir -p deploy/wheelhouse/x86_64 deploy/wheelhouse/aarch64
   ```
3. 使用 `scripts/build-wheelhouse.sh`（基于 requirements.txt 跨平台下载到两套架构目录）或在联网环境执行等价 `pip download --only-binary=:all:` 命令。
4. 执行 `verify_wheelhouse.py --lock backend/requirements.lock`（刷新 MANIFEST/SHA256SUMS）与离线 dry-run 校验。
5. 更新本 README 的版本表、包数量与大小，并同步 `deploy/tests/verify_deploy.sh` 中的 wheel 数量断言。
6. 若某包缺少 aarch64 wheel：不要伪造成功；固定到提供 wheel 的版本、替换为纯 Python 等价实现，或在同架构 Linux 构建机用 `pip wheel` 构建并校验。

## 7. 失败项记录

- 当前批次（2026-12-15，T58 新增 `cryptography 51.0.1` + `cffi 2.1.1` + `pycparser 3.12`）：**无失败项**，两套架构各 36/36 均找到 manylinux cp311/abi3/纯 Python wheel。
- 历史：T33 增加 `requests`/`urllib3`/`charset_normalizer`；T43 增加 `websockets 15.0.1`；均无失败项。
- 注意点：交叉下载在 Windows 上进行，`colorama` 被一并下载（Linux 不安装）；`opentelemetry-api 1.46.1` 是 fastapi 传递依赖（纯 Python），请勿误删。

## 8. 边界说明（重要）

- **新增的 cryptography/cffi/pycparser wheel 仅完成静态与解析校验**：ZIP/WHEEL/METADATA 标签、`verify_wheelhouse.py --lock` 双向一致、两架构 `--no-index` pip 3.11 dry-run 全部通过；尚未在真实 Linux/openEuler 主机上执行 `import cryptography` 或 TLS 解密功能冒烟（wheelhouse 为 Windows 交叉下载产物）。T55 实机升级后应补充验证。
- 既有依赖曾在 T33 的 openEuler 24.03 x86_64 主机随离线包完成真实安装与启动验证；aarch64 仍仅为静态与 dry-run 校验。
- 目标兼容性以 wheel 标签声明为准：CPython 3.11（原生 wheel 标签 cp311/cp36-abi3/cp311-abi3）与 glibc ≥ 2.17 的 Linux（manylinux2014 基线；openEuler 24.03 glibc 2.38 兼容）。`cryptography 51.0.1` 与 `cffi 2.1.1` 的 wheel 同时带 `manylinux2014_<arch>` 与 `manylinux_2_17_<arch>` 标签，不依赖 2.28 基线。
- 两套 wheelhouse 是同一批版本号的跨架构副本，但文件与哈希各自独立（见各自 SHA256SUMS/MANIFEST.txt）。
- 安装器 `install.sh` 仅在 `--offline` 下使用本目录；在线模式从配置的 pip 源安装 `requirements.txt`。
