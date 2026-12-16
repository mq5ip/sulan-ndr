# 溯澜 NDR 发布包敏感信息检查（Release Security Check）

> 适用范围：正式发布中心包（sulan-ndr-*-linux-{x86_64,aarch64}.zip、sulan-ndr-*-offline-all.zip）与独立探针包（sulan-probe-*-linux-{x86_64,aarch64}.zip）。本文只记录检查项、规则与 0 命中证据，不记录任何真实凭据或敏感值。

## 1. 要求与原则

- 正式发布包内不得包含任何敏感文件与敏感信息：运行环境文件、数据库、密钥/证书私钥、真实口令与令牌、用户/审计/备份/取证数据、开发临时产物等。
- 示例配置只允许空值、占位符、变量引用或由安装器首次安装生成；不得包含可直接登录的默认口令。
- 打包脚本在产出目录（staging）与最终 ZIP 包（含嵌套的探针 ZIP，最多 3 层）两处强制执行敏感扫描；任一命中即构建失败、删除该产物并中止，不生成 SHA256SUMS。
- 扫描器输出不打印命中的真实值，只输出规则名、路径与计数。
- 仓库自身开发/测试目录不属于发布包载荷；构建只按白名单复制发布内容，不使用 `git add -A` 或整仓打包。

## 2. 检查机制

| 项 | 说明 |
| --- | --- |
| 扫描脚本 | `scripts/scan_release_security.py`（仅标准库，Python 3.11+） |
| 调用位置 | `scripts/build-release.sh`：`staging-x86_64`、`archive-x86_64`、`staging-aarch64`、`archive-aarch64`、`staging-offline-all`、`archive-offline-all` |
| 调用位置 | `scripts/build-probe-release.sh`：`probe-staging-x86_64`、`probe-archive-x86_64`、`probe-staging-aarch64`、`probe-archive-aarch64` |
| 支持目标 | 目录、`.zip` / `.tar.gz` / `.tgz`（递归扫描包内嵌套 zip/tar 包，最多 3 层）、单文件 |
| 额外真实值检查 | 环境变量 `RELEASE_SCAN_SECRET_VALUES`，多个值以 `||` 分隔（仅检查长度 >= 6），用于本次发布环境已知凭据的字面量比对；构建脚本继承该环境变量，不写入日志/文件 |
| 失败行为 | 扫描器返回非 0；构建脚本删除刚生成的归档并以错误退出 |
| 人工复扫命令 | `python -B scripts/scan_release_security.py --label manual ../releases/sulan-ndr-1.0.0-offline-all.zip ../releases/sulan-ndr-1.0.0-linux-x86_64.zip ...`（在 src/ 下执行） |

### 2.1 输出格式

- 每次扫描输出一行 `RELEASE_SECURITY_SCAN label=<标签> result=PASS|FAIL files=<n> archives=<n> violations=<n> extra_literal_hits=<n>`。
- 随后输出 `checks:` 列表，列出每一条规则名与命中计数（全部为 0 表示通过）。
- 失败时仅列出 `VIOLATION rule=<规则名> path=<包内相对路径>`（最多 50 条），不输出文件内容、不输出匹配片段或真实值。

## 3. 禁止文件与路径规则

以下为扫描器检查的 6 类路径/文件规则（`checks` 中的名称与之对应）：

| 规则名 | 内容 |
| --- | --- |
| `forbidden_dir` | 任意层级的 `__pycache__`、`.git`、`.agent-teams`、`output`、`backups`、`quarantine`、`_pytest_run_tmp*` 目录 |
| `forbidden_root_dir` | 包根（自动剥离顶层发布目录名后）的 `data/`、`backups/`、`reports/`、`quarantine/`、`output/`、`pcap/` 目录 |
| `forbidden_env_file` | 实际环境文件：`.env`、`ndr.env`、`probe.env` 及任意 `*.env`；仅允许 `*.example` / `*.sample` / `*.template` |
| `forbidden_admin_password_file` | `initial_admin_password*` 等初始口令落盘文件 |
| `forbidden_file_type` | 字节码 `.pyc`/`.pyo`；私钥/证书库 `.key`/`.pem`/`.p12`/`.pfx`/`.jks`；数据库 `.db`/`.db-wal`/`.db-shm`/`.sqlite*`；抓包 `.pcap`/`.pcapng`；日志 `.log`/`.jsonl`；`.secret` |
| 根级数据目录 | 运行期 `data/`（含 `ndr.db`、`.secret`、`geoip/config.json`、`reports`、`pcap`、`files/quarantine`、`upgrade` 等）不得进入任何包 |

说明：安装包内允许出现以下非敏感示例/文档文件，其内容同样受第 4 节规则扫描：`deploy/probe/probe.env.example`（空值/占位占位符，无真实令牌）、`deploy/ndr.env.example`（占位符）、`docs/*.md`（文档）。源码文件名中含 `audit`（如审计模块）不属于敏感数据文件。

## 4. 内容规则

扫描器逐文本文件检查以下 10 类内容规则（命中只报规则名与路径，不回显内容）：

| 规则名 | 检查内容 |
| --- | --- |
| `private_key_header` | PEM 私钥块头部（RSA/EC/OPENSSH/PKCS8 等私钥） |
| `jwt_token` | 形如三段式 Base64URL 的 JWT 令牌 |
| `openai_style_key` | 以 `sk-` 开头的长 API Key 形态 |
| `github_token` | GitHub 个人访问令牌形态（`ghp_`、`github_pat_` 等） |
| `aws_access_key` | AWS Access Key ID 形态（`AKIA` 等） |
| `slack_token` | Slack 令牌形态（`xox...`） |
| `bearer_token` | 请求头/配置中的 `Authorization: Bearer` 后跟长随机串 |
| `sensitive_env_assignment` | 敏感变量被赋非占位值：`NDR_INITIAL_ADMIN_PASSWORD`、`NDR_SECRET_KEY`、`NDR_ENROLL_TOKEN`、`PROBE_ENROLL_TOKEN`、`NDR_ROOT_PASSWORD`、`SMTP_PASSWORD`、`WEBHOOK_SECRET`、`OPENAI_API_KEY`、`AI_API_KEY`、`PROBE_NODE_SECRET` 等 |
| `sensitive_config_field` | `.json`/`.yaml`/`.yml`/`.toml`/`.ini`/`.conf`/`.env` 中 `password`、`secret`、`api_key`、`webhook_secret`、`smtp_password`、`enrollment_token`、`node_secret` 等字段带非占位值 |
| `forbidden_literal` | 通过 `RELEASE_SCAN_SECRET_VALUES` 传入的本次环境已知真实凭据/关键字面量 |

### 4.1 占位符判定

以下值视为允许的占位符，不构成凭据：空值、仅注释符、去除引号后为空、以 `$`（变量引用）或 `<`（占位符）开头、包含占位/示例/随机/生成/更换/替换/修改/默认/replace 等标记，或为 `changeme` / `placeholder` / `example` / `none` / `null` / `todo` / `your-*` 等通用占位词。

### 4.2 不扫描范围与替代保障

- `.whl` 等二进制依赖文件不逐字节做内容规则扫描，其完整性由 `backend/requirements.lock` 固定版本、`deploy/wheelhouse/verify_wheelhouse.py --lock` 双向校验与 `SHA256SUMS` 保障；wheelhouse 只包含公开 PyPI 轮子与本地打包的纯 Python 探针代码。
- 图片/二进制文档不进行 OCR 文本扫描；发布包内图片仅为前端构建产物与文档图像（如有）。
- 本检查为模式化防泄漏门槛，不替代代码评审、运行期密钥管理与主机安全加固；如发现可疑但未命中的内容，应人工复核并在下一构建修复。

## 5. 发布安全卫生要求（构建与安装）

- 环境变量/密钥：`ndr.env` 由 `install.sh` 首次安装生成（权限 600），初始管理员口令随机生成且强制首登改密；升级不回写已删除的初始口令键。
- 探针：`install-probe.sh` 只接受 `--token-file` 或环境变量 `PROBE_ENROLL_TOKEN`，拒绝命令行明文令牌；安装生成的 `probe.env` 权限 600 且不含令牌；注册令牌一次性使用后由使用者撤销/删除。
- 示例配置 `probe.env.example`、`ndr.env.example` 只有占位符，无任何可直接使用的默认口令。
- 打包前仓库清理：`__pycache__`/`*.pyc`/`*.pyo` 清零；构建暂存目录与最终 ZIP（scripts/release_zip.py has-pyc，返回 0=干净）均校验零字节码。
- 正式 releases/（仓库根）只保留当次发布的 5 个 ZIP 与 `SHA256SUMS`，不得残留旧的开发/临时包或解包目录；旧 dist/ tar.gz 已被替代并清理。
- 文档/日志/报告中不得写入真实 root/admin 口令、数据库密钥、令牌值或内网凭据；构建日志只记录扫描摘要与 0 命中计数。

## 6. 验证证据（T72 源码最终构建，ZIP 格式）

最终构建输出到仓库根 releases/（源码为 T72 冻结版本，含 T67/T68/T69/T70/T71/T76/T79/T80 修复、release edition 全链路、T74/T75 系统内离线升级与 T72 最终收口），命令在 src/ 下执行：bash scripts/build-release.sh --arch all。扫描结果（构建日志原文摘要；全部 10 个标签均 result=PASS、violations=0、extra_literal_hits=0）：

| 标签 | files | archives | violations | extra_literal_hits |
| --- | ---: | ---: | ---: | ---: |
| staging-x86_64 / archive-x86_64 | 319 | 0 / 1 | 0 | 0 |
| staging-aarch64 / archive-aarch64 | 319 | 0 / 1 | 0 | 0 |
| probe-staging-x86_64 / probe-archive-x86_64 | 233 | 0 / 1 | 0 | 0 |
| probe-staging-aarch64 / probe-archive-aarch64 | 233 | 0 / 1 | 0 | 0 |
| staging-offline-all / archive-offline-all | 825 | 2 / 3 | 0 | 0 |

（最终构建号 **1.0.0.20261216033959.nogit**；体积/校验以仓库根 `releases/SHA256SUMS` 和各包 `RELEASE.json` 为准。T72 相较 T75：构建剥离 `backend/app/seeds`、`backend/app/domains/capture/demo_pcap.py`、`scripts/seed_demo.py`、`scripts/smoke_backend.py` 并在暂存/归档断言；`RELEASE.json` 与安装 `ndr.env`/`probe.env` 写 `edition=release`；新增 T67/T68/T69/T70/T71/T74/T76/T79/T80 源码与测试、`deploy/systemd/sulan-ndr-offline-upgrade.service.in` 的 `UMask=0022`、`install.sh` release 权限归一化；`manuals/` 与 `docs/` 同步更新；包内文档与 `RELEASE.json` 为终建前快照，以仓库根发布物为准。）

除发布载荷扫描外，构建日志同时记录：暂存目录与 ZIP 内 `__pycache__`/`*.pyc`/`*.pyo` 为 0；旧品牌关键字检查为 0；wheelhouse 双架构各 36 个 wheels（30 pure + 6 native），`verify_wheelhouse.py --lock` 通过；`verify_deploy.sh` 对最终 offline-all ZIP 的隔离验证另断言安装目录零 pyc 与零旧品牌残留。

### 6.1 扫描器自检（合成夹具，非发布包）

- 干净目录扫描：返回 0，`result=PASS`，全部规则 0 命中。
- 合成违规目录（含环境文件赋值、数据密钥文件、API Key 形态配置、PEM 私钥头、抓包文件、额外字面量）：返回 1，`result=FAIL`，`violations=10`、`extra_literal_hits=1`，输出仅含规则名与路径，未打印任何命中值。
- 单文件附加字面量比对：返回 1 且不回显字面量。

### 6.2 最终发布确认

- 最终 5 个发布 ZIP 由 bash scripts/build-release.sh --arch all（默认输出仓库根 releases/）生成，生成时执行同一套 staged + archive 扫描；全部通过后才写入 SHA256SUMS。
- 最终 releases/ 仅保留 5 个 ZIP 与 SHA256SUMS；最终包清单、大小、SHA256 与部署验证结果记录在 docs/DEPLOYMENT_VERIFICATION.md（T75 节）。
- 最终 releases/ 仅保留 5 个 ZIP 与 SHA256SUMS；最终包清单、大小、SHA256 与部署验证结果记录在 docs/DEPLOYMENT_VERIFICATION.md（T72 节）。
- 部署验证脚本 `deploy/tests/verify_deploy.sh` 另在临时安装实例中检查 `/opt/sulan-ndr` 零字节码、旧品牌残留、初始口令策略与管理员摘要保持。
