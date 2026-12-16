# 发布清单签名与 Release 发布指南

> 适用范围：溯澜 NDR 1.0.0 及后续正式版（edition=release）。
> 关联实现：`src/backend/app/domains/system/online_upgrade.py`（在线升级验签）、
> `src/scripts/release_manifest.py`（清单构建/签名/校验）、`src/scripts/publish_release.py`（Gitee / GitHub Release 发布）、
> `.github/workflows/release.yml`（tag 触发的发布工作流）。

## 1. 信任模型与产物

- **主发布源**：Gitee Releases — `https://gitee.com/Mr_Zhang1023/sulan-ndr/releases`。
- **镜像与 CI**：GitHub Releases — `https://github.com/zhangxian12191219-commits/sulan-ndr/releases`。
- **在线升级默认源**：`https://gitee.com/api/v5/repos/Mr_Zhang1023/sulan-ndr/releases/latest`；
  可通过环境变量 `NDR_ONLINE_UPGRADE_URL` 覆盖（仅管理员/部署方设置，仍需通过签名校验与 SSRF 守卫）。
- **信任根**：`src/backend/app/domains/system/trusted_release_key.pub`（Ed25519 公钥，随源码与发布包分发）。
  - 后端在任何下载/升级前先用该公钥校验 `update-manifest.json.sig` 对 `update-manifest.json` **精确字节**的签名；
    公钥缺失、格式无效或验签失败均 **fail-closed**（拒绝更新），不会降级为“跳过校验”。
  - 公钥不是秘密，可以入库；私钥只由发布方在本机或 CI Secret 中保管，永远不进仓库、日志、Issue、对话或报告。
- **一次 Release 的 8 个资产**：
  1. `sulan-ndr-<version>-linux-x86_64.zip`（进入在线升级清单，`arch=x86_64`）
  2. `sulan-ndr-<version>-linux-aarch64.zip`（进入在线升级清单，`arch=aarch64`）
  3. `sulan-ndr-<version>-offline-all.zip`（进入在线升级清单，`arch=all`）
  4. `sulan-probe-<version>-linux-x86_64.zip`（独立探针安装包，**不进入**在线升级清单）
  5. `sulan-probe-<version>-linux-aarch64.zip`（独立探针安装包，**不进入**在线升级清单）
  6. `SHA256SUMS`（5 个 ZIP 的 SHA-256 校验清单）
  7. `update-manifest.json`（在线升级清单，严格 JSON）
  8. `update-manifest.json.sig`（Ed25519 分离签名，64 字节原始签名）

## 2. 清单契约

`update-manifest.json` 为紧凑单行 JSON（末尾换行），字段契约与后端 `_validate_manifest` 对齐：

```json
{
  "schema": 1,
  "product": "Sulan NDR",
  "version": "1.0.0",
  "build": "1.0.0.20261216060251.81dbabf",
  "edition": "release",
  "published_at": "2026-12-16T06:02:51Z",
  "assets": [
    { "name": "sulan-ndr-1.0.0-linux-x86_64.zip", "arch": "x86_64", "sha256": "<64位小写十六进制>", "size": 23202442 },
    { "name": "sulan-ndr-1.0.0-linux-aarch64.zip", "arch": "aarch64", "sha256": "<64位小写十六进制>", "size": 23007044 },
    { "name": "sulan-ndr-1.0.0-offline-all.zip", "arch": "all", "sha256": "<64位小写十六进制>", "size": 82167433 }
  ]
}
```

- `schema` 固定为 `1`；`product` 固定为 `Sulan NDR`；`edition` 固定为 `release`；
- `version` 来自各 ZIP 内顶层 `RELEASE.json` 的 `version`，必须全局一致且与 `src/VERSION` 对应；
- `build` 必须与各 ZIP 的 `RELEASE.json` 一致（同一批构建号）；`published_at` 取 `build_time`；
- `assets` 仅包含 3 个 `sulan-ndr-*` ZIP，`arch` 仅允许 `x86_64` / `aarch64` / `all` 且不重复，`name` 不重复；
- `sha256` 为该 ZIP 文件的真实 SHA-256；`size` 为真实字节数（上限 512 MiB）；
- `SHA256SUMS` 必须与目录内 5 个 ZIP 完全一致（`<sha256> *<文件名>` 格式）；
- 后端校验时忽略未知字段，但脚本生成的清单只包含上述字段。

## 3. 签名与验签

- 算法：Ed25519；签名覆盖 `update-manifest.json` **精确字节**（不重新序列化、不规范化）。
- `update-manifest.json.sig` 为 **64 字节原始签名**；后端同时兼容 64 字节（可带 LF/CRLF）、Base64 文本、128 位十六进制文本。
- 受信公钥文件支持：PEM（SubjectPublicKeyInfo）、32 字节原始公钥的 Base64 或 64 位十六进制，允许 `#` 注释行；最大 8192 字节，拒绝符号链接。
- 私钥文件要求（`release_manifest.py --sign`）：未加密 PKCS#8 PEM Ed25519 私钥，仅通过环境变量 `NDR_RELEASE_SIGNING_KEY` 指向的本地文件读取；POSIX 下必须为 `0600`，拒绝符号链接，最大 16 KiB；脚本不打印路径与内容。
- 指纹：`python3 src/scripts/release_manifest.py --fingerprint --public-key <公钥文件>` 输出公钥原始 32 字节的 SHA-256 指纹，用于人工核对。

## 4. 发布密钥的生成与托管（仅发布方本机操作）

发布密钥对由**发布方本人在可信本机**生成并保管。Agent、CI 脚本与仓库操作都不生成、不读取、不复制私钥；如果安全策略拦截了密钥路径访问，应停止并把步骤交回发布方。

参考步骤（在本机终端执行，路径可按需替换）：

```bash
# 1) 创建仅当前用户可访问的密钥目录
mkdir -p "$HOME/ndr-release-keys" && chmod 700 "$HOME/ndr-release-keys"
# 2) 生成 Ed25519 私钥（不要上传、不要提交、不要贴进 Issue/聊天）
openssl genpkey -algorithm ED25519 -out "$HOME/ndr-release-keys/release-signing-key.pem"
chmod 600 "$HOME/ndr-release-keys/release-signing-key.pem"
# 3) 导出公钥（公钥可公开）
openssl pkey -in "$HOME/ndr-release-keys/release-signing-key.pem" -pubout \
  -out "$HOME/ndr-release-keys/release-signing-key.pub"
```

- 仓库内的 `src/backend/app/domains/system/trusted_release_key.pub` 已包含发布方提供的 Ed25519 受信公钥（PEM，32 字节原始公钥，SHA-256 指纹 `aa75f922c3f782dc8bccb7b4bbc1562b8780c282ef53d99e9c22c08840d89879`），并随发布包打包。发布方本机持有对应私钥；如需轮换密钥，替换该公钥并同步重新发布所有受影响版本。
- 私钥文件只保存在发布方本机的受限目录（0600）；备份与轮换由发布方负责。若私钥泄露，应立即更换公钥并重新发布所有受影响的版本。
- 私钥绝不写入仓库、CI 日志、Release 资产、工单系统、邮件或对话；不要用 `cat`/`echo` 打印私钥内容。

## 5. 自动与本地发布步骤（发布方本机）

### 5.1 自动发布链路（推荐）

日常开发完成后的版本同步与 Release 发布已自动化，不需要手工拼装或逐个上传资产：

```powershell
# 一次性配置（本机，仅需一次）
python scripts\release_auto.py --setup          # 交互式录入 Gitee/GitHub 受限令牌，写入 %USERPROFILE%\.sulan-release\release_tokens.json（仅当前用户可读）
powershell -ExecutionPolicy Bypass -File scripts\install_release_task.ps1   # 注册用户级后台任务（默认每 5 分钟检查一次）
powershell -ExecutionPolicy Bypass -File scripts\install_release_task.ps1 -Status   # 查看任务（-Uninstall 卸载，-IntervalMinutes N 调整间隔）

# 日常发布：自动递增版本、同步双仓，并触发后台发布
python scripts\sync_remotes.py -m "feat: ..."

# 手动立即执行 / 只演练不发布 / 查看状态
python scripts\release_auto.py
python scripts\release_auto.py --dry-run
python scripts\release_auto.py --status
```

- **触发与流程**：`sync_remotes.py` 推送成功后（默认，`--no-release` 可关闭）在仓库根写 `.release-pending.json` 标记。`release_auto.py --worker` 检测到标记后依次：校验标记（schema、版本、提交、远端 `main` 指向、`src/VERSION`、源码指纹）→ 清理旧清单/签名 → 在 `src/frontend` 执行 `npm ci --no-audit --no-fund` 与 `npm run build`（`tsc --noEmit && vite build`，需 Node.js 22/npm 或 `NDR_NPM` 指定路径）→ 运行 `scripts/build-release.sh --arch all` 构建 5 个 ZIP → 校验 `releases/SHA256SUMS` → `scripts/release_manifest.py --dir releases --sign` → `--verify`（仓库受信公钥）→ `scripts/publish_release.py --provider all --dir releases --public-key backend/app/domains/system/trusted_release_key.pub --tag v<version>`。成功后写 `.release-state/last-release.json`（8 个资产的名称/大小/SHA-256/URL/时间）并删除标记；任一阶段失败保留标记与状态，记录失败阶段与脱敏后的错误，退避 10 分钟后重试。
- **标签与版本**：`sync_remotes.py` 在写标记前动态分配版本：目标 `vX.Y.Z` 已被任一远端占用时自动 patch 递增，绝不覆盖已有标签/Release；发布时若已有 Release 仅缺少部分资产，`publish_release.py` 按「名称+大小」对账后只补传缺失资产，同名资产大小不一致则 fail-closed。
- **凭据与私钥**：令牌来自 `%USERPROFILE%\.sulan-release\release_tokens.json`（`--setup` 创建，POSIX 下目录 0700/文件 0600；Windows 通过 icacls 仅授予当前用户）或环境变量 `GITEE_TOKEN`/`GITHUB_TOKEN`；`release_auto.py` 只通过子进程环境变量注入，不进入命令行参数、日志或状态文件；POSIX 下读取时若令牌文件权限过宽会拒绝，缺失时失败并保留标记。私钥仅通过 `NDR_RELEASE_SIGNING_KEY` 传入路径（默认 `%USERPROFILE%\.sulan-release\sulan-release-ed25519.pem`），脚本只检查文件存在并把路径交给签名步骤，不读取、不打印、不复制私钥内容。`--dry-run` 不读取凭据、不上传、不修改标记/状态。
- **日志与状态**：`.release-state/release.log`（1 MiB 轮转；令牌、签名、密码等敏感键值在写入前脱敏）、`.release-state/last-release.json`；跨进程文件锁保证同一时间仅一个发布实例（`--worker` 遇到已持有锁时安静退出 0；手动执行退出 1）。`--worker` 由后台任务/pcron 调度；POSIX 可用 `*/5 * * * * cd /path/to/repo && python3 scripts/release_auto.py --worker >/dev/null 2>&1`。
- **系统相关**：前端构建需 Node.js 22 与 npm（`npm ci` + `npm run build`，脚本自动查找 `npm`/`npm.cmd`，也可用 `NDR_NPM` 指定）；`build-release.sh` 需要类 Unix `bash`，Windows 需安装 Git Bash（脚本自动查找）；需 `python` 3.11+（含 `cryptography`）。`--setup` 可在交互终端中录入令牌，令牌仅保存到本机受限文件，不回显、不进入命令历史。

### 5.2 手工兜底步骤

以下命令在仓库根目录执行；正式发布前先完成本地构建与自测。自动链路不可用时使用。

```bash
# 0) 前端构建（若尚未构建）
(cd src/frontend && npm ci --no-audit --no-fund && npm run build)
# 1) 构建 5 个 ZIP + SHA256SUMS（产物在仓库根 releases/）
bash src/scripts/build-release.sh --arch all
(cd releases && sha256sum -c SHA256SUMS)
# 2) 生成清单并签名（私钥路径只经环境变量传入）
export NDR_RELEASE_SIGNING_KEY="$HOME/ndr-release-keys/release-signing-key.pem"
python3 src/scripts/release_manifest.py --dir releases --sign
unset NDR_RELEASE_SIGNING_KEY
# 3) 用仓库内受信公钥复核签名（不写文件）
python3 src/scripts/release_manifest.py --verify --dir releases \
  --public-key src/backend/app/domains/system/trusted_release_key.pub
# 4) 发布前置检查：只做本地验签/资产核对，不联网、不上传
python3 src/scripts/publish_release.py --provider all --dry-run \
  --dir releases --public-key src/backend/app/domains/system/trusted_release_key.pub --tag v1.0.0
```

发布到远端（需要发布方明确授权；凭据仅从环境变量或 0600 文件读取，不要写进命令行参数、shell 历史或日志）：

```bash
# Gitee 主源：GITEE_TOKEN 或 GITEE_TOKEN_FILE（token 文件需 chmod 600）
python3 src/scripts/publish_release.py --provider gitee --dir releases \
  --public-key src/backend/app/domains/system/trusted_release_key.pub --tag v1.0.0
# GitHub 镜像：GITHUB_TOKEN / GH_TOKEN 或 GITHUB_TOKEN_FILE
python3 src/scripts/publish_release.py --provider github --dir releases \
  --public-key src/backend/app/domains/system/trusted_release_key.pub --tag v1.0.0
```

说明：

- `--tag` 默认 `v<清单 version>` 且必须严格等于 `v<version>`；脚本先验签、再用 ZIP 重新计算清单并比对，全部一致才上传。
- 上传顺序固定：5 个 ZIP → `SHA256SUMS` → `update-manifest.json` → `update-manifest.json.sig`；
  因此升级源在任一资产上传完成前都不会看到缺失签名的完整清单，后端还会对缺失签名/资产 fail-closed。
- 已存在同名 Release 时脚本不覆盖（Gitee/GitHub 均为先查 tag 再创建）：若同名 Release 已存在且已有资产，先按「名称+大小」对账，只补传缺失或中断的资产；同名资产大小不一致时 fail-closed 停止。远端额外资产保留不删。
- 脚本输出的错误消息会隐藏 token/URL 中的 `access_token`；不会输出 token 或私钥内容。
- 旧版 `releases/` 中若同时存在旧的 `.sig`，更换清单后必须重新 `--sign`；旧签名无法通过新清单验签，发布脚本会拒绝上传。

## 6. GitHub Actions Release 工作流

`.github/workflows/release.yml`：

- **触发**：推送 `v*` tag（例如 `v1.0.0`），或手动 `workflow_dispatch` 输入已存在的 tag；标签必须等于 `v` + `src/VERSION`，否则失败。
- **build job**：检出对应 tag → 校验 tag/VERSION → Node 22 构建前端 → Python 3.11 安装 `cryptography` → `bash src/scripts/build-release.sh --arch all` 生成 5 ZIP + SHA256SUMS → 校验 `SHA256SUMS` → 从 Secret 写临时签名私钥（0600，位于 `RUNNER_TEMP`，步骤结束及 `always()` 清理）→ `release_manifest.py --dir releases --sign` 并 `--verify`（使用仓库受信公钥）→ 上传 workflow artifact（保留 14 天）。
- **Secret 配置**（仓库 Settings → Secrets and variables → Actions）：
  - `NDR_RELEASE_SIGNING_KEY`（**必需，才能发布**）：Ed25519 私钥 PEM 文本（PKCS#8 未加密），直接作为 Secret 值保存；不要带 Base64 包装或额外引号。只在签名步骤中注入，写入临时文件后立即清理。
  - `GITEE_TOKEN`（可选，但要让 Gitee 主源可用以及在线升级生效，必须配置）：具备 Gitee 仓库 Releases 权限的受限令牌。未配置时工作流给出 warning 并跳过 Gitee 上传（此时只发布 GitHub 镜像，在线升级默认源仍不可用）。
  - `GITHUB_TOKEN`：由 GitHub Actions 提供，`publish` job 使用 `permissions: contents: write`，用于上传 GitHub Release 资产。
- **签名密钥缺失时的行为**：仍完成构建、校验并上传 artifact，但不签名、不创建 Release，最后以明确的 `::error::` 失败（run 标红），不会伪造“发布成功”。受信公钥文件缺失时同样失败。
- **publish job**：下载 artifact → `publish_release.py --dry-run` 验签/核对 → 先尝试 Gitee（配置了 `GITEE_TOKEN` 时）→ 再发布 GitHub 镜像；Gitee 上传失败会让 job 失败（GitHub Release 不会创建）。
- 说明：CI 会从 tag 重新构建发布包（使用当时的构建号/提交），因此 CI 产物与本地 `releases/` 中已构建 ZIP 不保证逐字节相同；如要发布本地已构建并完成实机验证的固定最终包，请使用第 5 节的本机脚本，不要用 tag 工作流重建。
- 工作流只负责构建、签名、发布；**升级端（控制台「系统升级」页）仍要求管理员确认**，并在下载/安装前执行签名与 SHA-256/大小校验。

## 7. 离线自测与已执行验证

以下测试联网零依赖、不创建真实私钥文件（签名相关用例只在内存/临时目录生成临时密钥，公钥写入临时目录，测试结束自动清理）：

```bash
PYTHONDONTWRITEBYTECODE=1 python -B -m pytest src/scripts/tests/test_release_scripts.py -q
```

已执行结果（本机 Windows，Python 3.14.3，cryptography 50.0.2）：

- 脚本单测：`pytest src/scripts/tests/test_release_scripts.py -q` → **58 passed**（1 条 anyio pytest 弃用 warning）；`python -B -u scripts/tests/test_release_auto.py` → **30 tests OK**；`pytest scripts/tests/test_sync_remotes.py -q` → **26 passed**。覆盖清单与后端 `_validate_manifest` 一致性、清单确定性、ZIP/SHA256SUMS 缺失/多余/篡改/重复与元数据不一致拒绝、Ed25519 签验/篡改/错钥/多格式、CLI 未签名提示/缺私钥 env 不写 `.sig`/`--verify`/`--fingerprint`、dry-run 不发起网络且不伪称上传、缺 token 不联网、假 HTTP 下两站各按顺序上传 8 资产且 token 不出现在输出、错误信息脱敏；含 Gitee/GitHub 资产对账续传、同名冲突/状态异常 fail-closed、同步时标记写入与标签占用自动递增、前端构建失败/缺 npm/缺私钥提前失败、自动发布链路各阶段失败/退避/凭据与状态脱敏/锁互斥（测试使用临时合成占位私钥与假 runner，不触碰真实私钥/token）。
- 真实发布包清单验证：`python3 src/scripts/release_manifest.py --dir releases` 对 `releases/` 当前 5 个终建 ZIP + `SHA256SUMS` 生成清单（product=Sulan NDR，version=1.0.0，build=1.0.0.20261216060251.81dbabf，3 个 NDR 资产），经后端 `online_upgrade._validate_manifest` 校验通过；脚本单测 19 passed。仓库内受信公钥加载成功（指纹 `aa75f922c3f782dc8bccb7b4bbc1562b8780c282ef53d99e9c22c08840d89879`）；在伪 Linux 安装布局下调用 `online_upgrade.get_status()` 返回 `available=true`、`signature.key_configured=true`、`signature.status=unchecked`；将 `TRUSTED_KEY_PATH` 临时指向缺失文件时返回 `available=false`、`reason=public_key_unavailable`。当前工作区保留该**未签名** `update-manifest.json`（文件 SHA-256 `194bf3dfd56eddaaf0934e16283ccdb8c714680ac06b69273f52896b4a5fdc48`），**没有** `update-manifest.json.sig`；发布前必须由发布方本机 `--sign` 重新生成并验证签名。未改动任何发布 ZIP。
- YAML 语法：`ci.yml` 与 `release.yml` 可被 PyYAML 解析（`on` 按字符串校验）。
- 敏感扫描：`python scripts/open_source_scan.py --root .`（见 `docs/OPEN_SOURCE_SCAN_REPORT.md`）。

### 尚未验证（需发布方在有凭据/密钥的环境执行）

- 真实用户私钥文件经 CLI `--sign` 签名的端到端运行（当前没有发布方私钥，也不允许 Agent 生成/读取私钥）；签名/验签算法路径已由内存临时密钥测试覆盖。
- 自动发布链路（`release_auto.py --setup` / 后台任务注册 / 实际构建+签名+上传 + 真实令牌文件权限）未在发布方本机实际运行；`install_release_task.ps1` 仅通过语法解析与 `-Status`（未安装）检查，未执行 `-Install` 注册计划任务。
- 真实 Gitee Releases / GitHub Releases API 上传（当前无可用 token 且全程未联网）；两站协议流程由假 HTTP 测试覆盖，但真实 API 的权限、限流、字段差异尚未实测。
- GitHub Actions `release.yml` 尚未在 GitHub 上实际运行（本地只做静态校验）；首次运行时需确认 `actions/*` 版本、`secrets.GITHUB_TOKEN` 写权限与仓库 Actions 策略。
- 受信公钥 `src/backend/app/domains/system/trusted_release_key.pub` 已提交（指纹 `aa75f922c3f782dc8bccb7b4bbc1562b8780c282ef53d99e9c22c08840d89879`）；其与发布方私钥的配对关系及真实签名结果须由发布方本机 `--sign` 后经 `--verify`/`publish_release.py --dry-run` 确认。在签名清单发布前在线升级按设计 fail-closed，不会信任任何清单。
- `secrets.NDR_RELEASE_SIGNING_KEY` / `secrets.GITEE_TOKEN` 尚未配置；配置前工作流按第 6 节行为构建后失败或跳过 Gitee。

## 8. 发布检查清单

- [ ] 本机/CI 前端构建与后端测试通过（见 `.github/workflows/ci.yml`）。
- [ ] `releases/` 中 5 个 ZIP 与 `SHA256SUMS` 校验一致，且为经过验收的最终包。
- [ ] `src/backend/app/domains/system/trusted_release_key.pub` 已提交且与签名私钥匹配（`--verify` 通过）。
- [ ] `update-manifest.json` 已用 `--sign` 生成，`.sig` 为 64 字节原始签名。
- [ ] `publish_release.py --dry-run` 通过（验签 + 资产核对）。
- [ ] 发布方已明确授权发布；token 只通过环境变量/受限文件提供。
- [ ] 发布后确认 Gitee Releases 具备 8 个资产，控制台「系统升级」可检查到新版本，且管理员确认后才下载安装。
