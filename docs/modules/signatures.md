# signatures 特征库生命周期与联网升级域

> 域代码：`backend/app/domains/signatures/`（校验/包管理/升级服务/路由/内置库数据）｜ 关联检测域：`backend/app/domains/detection/` ｜ 路由前缀：`/api/v1/signatures` ｜ 模型：`SignaturePackage`、`UpgradeSource`、`UpgradeHistory`（`backend/app/models/signature.py`）｜ 测试：`backend/tests/detection/test_signatures*.py`、`backend/tests/detection/test_detection_*.py` ｜ 契约：`docs/API.md` §5、本文件、`docs/CONTRACT_CHANGES.md`

本域负责内置 IPS/AV 特征库的离线兜底与自动激活、离线特征包的导入/导出/激活/回滚/删除、自定义升级源的配置与探测，以及异步联网升级（检查 → 下载 → SHA256 校验 → 导入校验 → 原子激活 → 失败回滚留旧版）。**内置库始终随安装包离线可用，不依赖任何外部升级源。** 生产环境首次启动会自动幂等预置 2 个真实可达的公开升级源（ET Open 规则库 → IPS、URLhaus 恶意域名情报 → AV），经适配器在内存中下载、转换、校验后走统一的特征包导入/激活/回滚流程；测试环境（`NDR_ENV=test`）不自动预置，以免破坏既有的“无源明确失败”用例。自定义升级源模板仅给出字段骨架且默认禁用，不指向任何占位地址。

## 1. 模块结构

| 文件 | 职责 |
|---|---|
| `signatures/adapters.py` | 公开 feed 适配器与内置源注册表（T68）：`ET_OPEN_URL`、`URLHAUS_DOMAINS_URL`、`convert_et_open`（内存解析 Suricata tar.gz，安全上限：压缩 32MB / 解压 96MB / 成员 512 / 单文件 32MB，拒绝绝对路径与 `..` 路径穿越；将 alert 规则的单个可打印 ASCII `content` 转为 IDS `contains` 规则，支持 `|hex|` 与 `\xHH` 解码、负向 `!` 跳过、`nocase`、http/dns/tls/generic 协议归类；按严重度/协议/原 sid 稳定排序取前 2000 条）、`convert_urlhaus_domains`（解析域名/IP 列表、合法性校验、去重、按 `sha1(domain)` 稳定取前 2000 条生成 AV `string` 线索）、`_build_package`（确定性 JSON：`sort_keys=True`、无时间戳，版本 `etopen-<checksum前16位>` / `urlhaus-<checksum前16位>`，生成后经 `validate_package_payload` 校验）、`FeedAdapter`、`ADAPTERS`、`BUILTIN_SOURCES`、`builtin_specs/by_key/by_url`、`resolve_adapter`、`source_meta`、`contains_test_marker`（运行时短分片拼接检测标准测试病毒串与关键词；任何包含它的规则/域名/行在转换阶段即被丢弃，绝不进入特征包）。 |
| `signatures/validation.py` | 离线包协议常量与校验：`PACKAGE_FORMAT`、`canonical_rules_checksum`（`sha256(json.dumps(rules, sort_keys=True, separators=(',',':'), ensure_ascii=False))`）、`validate_match`、`normalize_ids_rule`、`normalize_av_signature`、`validate_package_payload`（format/format_version/kind/version/rules/checksum 校验；IPS 规则必填 `sid/name/severity/protocol/pattern_type/pattern`，AV 规则必填 `signature_id/name/severity/match_type/pattern`）。错误码：格式或字段非法 `422 SIGNATURE_INVALID`，内部 checksum 不符 `422 CHECKSUM_MISMATCH`。 |
| `signatures/package_service.py` | 特征包落盘与生命周期：`write_package_file`（`<data_dir>/upgrade/`）、`load_package_file`（校验文件 SHA256 与内容，失败置 `corrupt`）、`import_package_bytes`、`apply_package_rules`（按 `sid`/`signature_id` upsert，新规则 `is_builtin=true, source=包来源`；自定义规则保留不被覆盖；旧 active 包中不存在的内置规则仅禁用不删）、`activate_package`、`rollback_package`、`delete_package`（active 或被 rollback 历史引用 → 409）、`ensure_builtin_packages`、`builtin_status`、`restore_builtin_package`、`get_version_setting`/`set_version_setting`（维护只读设置 `signature.ids_version`/`signature.av_version`）。 |
| `signatures/upgrade_service.py` | 持久化升级：`_http_get`（`urllib.request`，支持 `proxy`、`mirror_url`、`auth_type=none|bearer|basic|header`、`verify_tls`；统一经 `app.core.outbound.check_outbound_url` 出站校验；禁止重定向；超 `upgrade.max_package_mb` 拒绝）、`probe_source`、`_classify_feed_body`（仅合法特征包或含 `packages` 的升级清单视为成功）、`start_upgrade`（同一时刻仅一个 `pending/running` 历史，重复 409 `details.reason=upgrade_in_progress`；无源 422 `reason=no_upgrade_source`）、`_run_upgrade_job`（后台线程，支持 `kind=all`，任一失败回滚本次已应用包并保留旧 active）、`compute_schedule`、`upgrade_summary`、`check_sources`、`auto_upgrade_tick`（注入 `now` 可测试）。T68：`seed_builtin_sources`（幂等按 URL 预置内置源；`NDR_ENV=test` 默认跳过，`force=True` 可强制补建）、`_probe_adapter_source`（内置源探测：下载真实 feed 并转换校验，返回 `rules_count/version/sha256/summary/sample/adapter/is_builtin`）、`_fetch_adapter_entries`（升级时下载→转换→生成确定性特征包条目，记录 `step=convert`），`compute_schedule/upgrade_summary/check_sources` 增加 `is_builtin/builtin_key/source_kind/target_kind/display_name/adapter` 与 `builtin_source_count/custom_source_count`。 |
| `signatures/schemas.py` | 请求体：`UpgradeSourceCreate`（`interval_minutes` 可空，缺省取设置 `upgrade.interval_minutes` 并 clamp 60–10080）、`UpgradeSourceUpdate`、`UpgradeRunIn`、`UpgradeCheckIn`。 |
| `signatures/router.py` | `/signatures` 路由；`_source_to_dict`、`/status` 的 `sources[]`、`compute_schedule` 条目合并内置源元数据（`is_builtin, builtin_key, source_kind, target_kind, display_name, adapter`）。内置源保护：DELETE → 409 `builtin_source_immutable`；PATCH 仅允许 `enabled/auto_update/interval_minutes`，其它不可变字段有变化 → 409 `builtin_source_immutable`（`details.fields`）；自定义源 URL 命中内置 URL → 409 `builtin_url_reserved`。新增 `POST /upgrade-sources/builtin/restore`（admin，强制幂等补建内置源，审计 `signatures.source.seed_builtin`）。模块级 `on_startup(app)` 依次调用 `ensure_builtin_packages`（兜底内置特征库）、`seed_builtin_sources`（生产环境预置内置升级源，异常仅记录不阻断），并注册调度任务 `signatures.auto_upgrade_tick`（30s 周期，`initial_delay=20`）。 |
| `signatures/data/ips_builtin.json` | 内置 IPS 特征包（105 条规则，`sid` 100001–100105，覆盖 SQLi/XSS/RCE/路径穿越/WebShell/漏洞利用/恶意 UA/木马通信/C2/扫描/暴力破解；带 `cve`/`mitre_tactic`/`mitre_technique`）。 |
| `signatures/data/av_builtin.json` | 内置 AV 特征包（53 条无恶意特征，`signature_id` 200006–200058，覆盖字符串/字节模式/哈希/启发式；不含任何病毒样本或测试病毒串）。 |

## 2. 权限与通用约定

- 角色：`viewer < analyst < admin`。`/signatures/status`、包列表/详情/导出、升级源列表、升级摘要、升级历史读取为 `viewer+`；离线包导入、激活、回滚、删除、升级源写操作、源测试、一键检查、触发升级、内置库恢复均为 `admin`。
- 错误体 `{error:{code,message,details,request_id}}`；常见：`422 VALIDATION_ERROR`（字段/URL/interval 非法）、`404 NOT_FOUND`、`409 CONFLICT`（`details.reason` 如 `version_active`/`already_active`/`invalid_status`/`no_rollback_target`/`package_active`/`referenced_by_history`/`upgrade_in_progress`/`name_exists`/`builtin_source_immutable`/`builtin_url_reserved`）、`413 PAYLOAD_TOO_LARGE`、`409 FILE_UNAVAILABLE`、`422 SIGNATURE_INVALID`、`422 CHECKSUM_MISMATCH`。
- 内置升级源由 `UpgradeSource.url` 匹配内置注册表推导（不新增数据库列/表）：`is_builtin=true`、`source_kind='builtin'`、`target_kind='ips'|'av'`、`builtin_key`、`adapter`、`display_name`。内置源仅允许修改 `enabled`、`auto_update`、`interval_minutes`，不可删除；被删除或缺失后由服务启动或 `POST /upgrade-sources/builtin/restore` 自动补建（按 URL 去重，不重复创建，不影响自定义源）。自定义源若 URL 与内置源相同会被拒绝 409 `builtin_url_reserved`。
- 响应绝不返回 `SignaturePackage.file_path` 与 `UpgradeSource.auth_token`（仅返回 `has_auth_token: bool`）。
- 升级源 `url`/`mirror_url` 仅允许 `https`；仅当设置 `upgrade.allow_http=true` 或演示模式（`NDR_DEMO_MODE`）时允许 `http` 并在响应中附 `warning`。出站校验禁重定向、校验解析后地址；回环/私网仅上述开关开启时放行。
- 离线包协议常量 `PACKAGE_FORMAT` 保持历史取值以兼容既有离线包与测试（待统一更名任务迁移），新代码应引用常量而非硬编码。

## 3. 内置库与恢复

- 启动时 `on_startup` 调用 `ensure_builtin_packages(db)`：对 `ips`、`av` 若该 kind 无 active 包，则读取 `data/{kind}_builtin.json` 校验（内置包允许 `allow_unsafe_regex=True` 保留既有规则），写包文件并创建 `source=builtin`、`version=1.0.0-builtin` 的 active `SignaturePackage`，upsert 全部内置规则并写入版本设置。检测域 `on_startup` 也会先行调用，保证无论加载顺序如何都能立即检测。
- 内置库元数据按文件 mtime/size 缓存校验结果；`builtin_status(db, kind)` 返回：`{kind, source:'builtin', version, rule_count, checksum_sha256, checksum, active, status:'active'|'superseded'|'missing'|'unavailable', available, installed, package_id, active_version, active_source, active_package_id, description, error}`。`active=false` 且 `status='superseded'` 表示当前生效的是升级包或离线包，内置库仍可一键恢复。
- `POST /signatures/builtin/{kind}/restore`（admin）：若内置库已是 active 则幂等返回 `already_active=true`；否则重建/激活内置包（`activated_at=now`，旧 active 置 `inactive`，旧包有而内置库没有的规则禁用，自定义规则保留），写 `UpgradeHistory(action='activate')` 与审计 `signatures.builtin.restore`；内置数据文件缺失或校验失败返回 `409 BUILTIN_UNAVAILABLE`。

## 4. 状态、摘要与一键检查

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/signatures/status` | viewer+ | 既有字段：`ids/av:{version, package_id, rule_count, activated_at}`、`active_packages:[...]`、`sources:[{id,name,kind,enabled,auto_update,interval_minutes,last_status,last_checked_at,last_error,next_check,due,is_builtin,builtin_key,source_kind,target_kind,display_name,adapter}]`。扩展字段（含 T68 增补）：`builtin:{ips,av}`（见 §3）、`auto_enabled`、`interval_minutes`、`next_check`、`next_check_source_id`、`last_check`、`last_source_check`、`running_upgrade`、`source_count`、`enabled_source_count`、`auto_source_count`、`builtin_source_count`、`custom_source_count`、`auto_upgrade:{auto_enabled, interval_minutes, next_check, next_check_source_id, last_check, last_source_check, running_upgrade, source_count, enabled_source_count, auto_source_count, sources}`、`source_templates`。 |
| GET | `/signatures/upgrade/summary` | viewer+ | 只读升级摘要：`{ok, status:'ready'|'running'|'no_sources', can_upgrade, reason:'no_upgrade_source'|'upgrade_in_progress'|null, message, auto_enabled, interval_minutes, next_check, next_check_source_id, last_check, last_source_check, running_upgrade, source_count, enabled_source_count, auto_source_count, sources:[...], builtin:{ips,av}}`。无启用升级源时明确 `ok=false, status='no_sources', reason='no_upgrade_source'`，绝不伪造成功。 |
| POST | `/signatures/upgrade/check` | admin | 请求体可选 `{source_id?}`。对全部启用源或指定源执行探测（真实 GET 并校验返回内容为特征包或升级清单），返回 `{ok, status:'ok'|'partial'|'failed'|'no_sources', reason, message, source_count, checked_at, sources:[{source_id,name,enabled,...probe}]}`；无源时 `ok=false, status='no_sources', reason='no_upgrade_source', source_count=0`；指定不存在源 404；写审计 `signatures.upgrade.check`（outcome success/failure）。网络失败返回 200 + `ok=false`，不 5xx。 |

`source_templates` 仅提供自定义源字段骨架（`name/kind/url/mirror_url/...`），其中 `url=null, mirror_url=null, requires_url=true, default_enabled=false`，不指向任何占位地址。**内置升级源不由模板创建**：生产环境启动时由 `seed_builtin_sources` 幂等写入 2 条真实源（`upgrade-sources` 中可见，带 `is_builtin=true` 元数据）；测试环境默认跳过。

升级计划（`compute_schedule(db, now=None)`，`now` 可注入用于确定性测试）：

- 自动升级开关为设置 `upgrade.auto_enabled`；关闭时 `eligible=[]`、`next_check=null`，`auto_upgrade_tick` 不触发任何任务。
- 每个源间隔 `interval = source.interval_minutes or upgrade.interval_minutes`（源显式值优先），最近检查时间 `last = source.last_checked_at or source.created_at`（新建源不会立即到期），到期时间 `last + interval`。
- `eligible` 为 `enabled && auto_update && due` 的源；`next_check = max(now, 最早到期时间)`（无合格源时为 null），`next_check_source_id` 为对应源；`last_check` 为最近一条升级历史记录，`last_source_check` 为最近有 `last_checked_at` 的源摘要。
- 调度任务 `signatures.auto_upgrade_tick` 每 30s 运行：若自动开关关闭或已有 `pending/running` 升级则退出；否则对 `eligible[:1]` 调用 `start_upgrade(kind=源 kind 或 all, source_id, actor='system:auto', auto=True)`。

## 5. 特征包与离线导入导出

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/signatures/packages` | viewer+ | 过滤 `kind/status/source`，分页，默认 `sort=-created_at`。 |
| GET | `/signatures/packages/{id}` | viewer+ | 详情含 `manifest`（解析后的离线包对象），不含 `file_path`。 |
| POST | `/signatures/packages/import` | admin | `multipart/form-data`：`file` + 可选 `kind`。校验 JSON、协议格式、字段与包内 `checksum_sha256`；成功 201 创建 `source=offline_import, status=inactive` 的包（等待激活），写 `UpgradeHistory(action='offline_import')` 与审计；同 kind+version 且已 active → 409 `version_active`。 |
| GET | `/signatures/packages/{id}/export` | viewer+ | 下载原始特征包 JSON 附件；文件缺失 409 `FILE_UNAVAILABLE`；写 `UpgradeHistory(action='offline_export')` 与审计。 |
| POST | `/signatures/packages/{id}/activate` | admin | 仅 `inactive` 可激活（否则 409）。重新校验文件 SHA256 与内容；失败将包置 `corrupt`、不改当前 active、返回 `422 SIGNATURE_INVALID`。成功：应用规则、旧 active 置 `inactive`、本包 `active` 且 `activated_at=now`、更新版本设置、发布 `signature.updated`（topic=`signatures`，`{kind, version, package_id}`）、写 `UpgradeHistory(action='activate')`；返回 `{package, ids_version, av_version}`。 |
| POST | `/signatures/packages/{id}/rollback` | admin | 仅当前 active 包可回滚（否则 409）。取该 kind 最近可用的非当前激活包（`activated_at` 非空、非 `corrupt`，按 `activated_at desc`）；当前包置 `rolled_back`、目标置 `active`，恢复其规则（当前包独有的内置规则禁用、自定义规则保留）；写 `UpgradeHistory(action='rollback', package_id=当前被回滚包)`；无目标 409 `no_rollback_target`；返回 `{package, ids_version, av_version, rolled_back_package_id}`。 |
| DELETE | `/signatures/packages/{id}` | admin | 204；active → 409 `package_active`，被 rollback 历史引用 → 409 `referenced_by_history`；删除记录与包文件。 |

离线包 JSON 结构：`{format, format_version:1, kind:'ips'|'av', version, description?, created_at?, rules:[...], checksum_sha256}`；`checksum_sha256` 为规则数组规范化 JSON 的 SHA256；`SignaturePackage.checksum_sha256` 为包文件字节的 SHA256。内置库 `source=builtin`，升级包 `source=upgrade`，离线导入 `source=offline_import`。

## 6. 升级源与联网升级

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/signatures/upgrade-sources` | viewer+ | 分页；不返回 `auth_token`，返回 `has_auth_token`。 |
| POST | `/signatures/upgrade-sources` | admin | `{name, kind:'ips'|'av'|'all', url, mirror_url?, enabled=true, auto_update=true, interval_minutes?, auth_type:'none'|'bearer'|'basic'|'header'=none, auth_token?, proxy?, verify_tls=true}`；201；重名 409 `name_exists`；`interval_minutes` 缺省继承设置 `upgrade.interval_minutes`；http 仅在允许时通过并返回 `warning`。 |
| GET/PATCH/DELETE | `/signatures/upgrade-sources/{id}` | admin | PATCH 省略 `auth_token` 保持不变、`""` 清除；DELETE 若该源存在 `pending/running` 历史 → 409。内置源：DELETE → 409 `builtin_source_immutable`；PATCH 不可修改 `name/kind/url/mirror_url/auth_type/auth_token/proxy/verify_tls`（有实际变化 → 409 `builtin_source_immutable`，`details.fields`），仅可调整 `enabled/auto_update/interval_minutes`。 |
| POST | `/signatures/upgrade-sources/builtin/restore` | admin | 幂等补建内置升级源（已存在的按 URL 跳过）；200 `{seeded, existing, skipped, reason, sources}`；写审计 `signatures.source.seed_builtin`。 |
| POST | `/signatures/upgrade-sources/{id}/test` | admin | 探测源：依次尝试 `url`、`mirror_url`；普通源仅当 2xx 且响应为合法特征包或升级清单时 `ok=true`；内置适配器源实际下载并转换校验，2xx 且转换后规则数 >0 时 `ok=true`，响应另含 `adapter, rules_count, version, sha256, summary, sample, is_builtin`；通用字段 `{ok, status:'ok'|'failed', http_status?, latency_ms, message, kind, checked_at}`，更新 `last_checked_at/last_status/last_error`，失败仍返回 200。 |
| POST | `/signatures/upgrade/run` | admin | 202 `{history_id, status:'running', kind, source_id, started_at}`；`kind` 默认 `all`；无可用源 422 `reason=no_upgrade_source`；已有运行中任务 409 `reason=upgrade_in_progress`。内置源走适配器转换分支：同一 feed 第二次升级为成功空操作（`status=success, detail.applied=[], detail.steps` 含 `step=skip, reason=already_current`），不会重复导入/激活。 |
| GET | `/signatures/upgrade-history` | viewer+ | 过滤 `kind/status/source_id/action/start/end`，分页，默认 `sort=-started_at`，列表项不含 `detail`。 |
| GET | `/signatures/upgrade-history/{id}` | viewer+ | 详情含 `detail`（步骤、错误、已应用与回滚记录）。 |

升级流程：按源（或全部启用源）依次读取 `url` → `mirror_url`，解析直接特征包或 `{packages:[{kind, version, url|download_url, sha256|checksum_sha256}]}` 清单（清单内 URL 相对当前源 `urljoin` 解析）→ 下载包（受限大小、禁重定向、出站校验）→ 比对期望 SHA256 → `validate_package_payload` → 导入为 `source=upgrade, status=inactive` → 激活并提交（每应用一个包即提交，保证失败时可回滚）。任一源/包失败：对本次已应用包回滚到升级前 active 包（或确保内置库兜底），历史记 `status=failed` 与可读错误；成功记 `to_version/package_id/checksum/finished_at` 与 `detail.steps`。历史 `action` 对联网升级为 `download`，`triggered_by` 记录触发用户名或 `system:auto`。

### 6.1 内置升级源（T68，真实公开 feed）

生产环境首次启动由 `on_startup` 自动幂等预置以下 2 个真实可达的公开升级源（`UpgradeSource` 行，`enabled=true, auto_update=true, interval_minutes=设置 upgrade.interval_minutes 默认 360`）；测试环境 `NDR_ENV=test` 不自动预置，需要时用 `POST /signatures/upgrade-sources/builtin/restore` 或测试直接调用 `seed_builtin_sources(db, force=True)`。内置源身份由 `url` 匹配根注册表推导，不新增表/列；内置源仅可修改 `enabled/auto_update/interval_minutes`，禁止删除或改 URL/类型/认证（409 `details.reason=builtin_source_immutable`），被删除或缺失由下一次启动或 restore 端点补建（按 URL 去重，不重复创建，不影响自定义源）。

| key | 名称 | 目标类型 | 真实 URL | 适配器 | 转换与产出 | 许可/归属 |
|---|---|---|---|---|---|---|
| `et_open_ips` | ET Open 公开威胁规则库（IPS） | `ips`（`kind=ips`） | `https://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz` | `et_open` | 内存解析 tar.gz 内 `*.rules` 的 Suricata alert 规则，翻译为溯澜 NDR IDS 规则，上限 2000 条，版本 `etopen-<canonical checksum 前16位>` | Emerging Threats Open Rules（Proofpoint / Emerging Threats）；原始许可随规则包内 `LICENSE` / `BSD-License.txt`，本项目仅在运行时下载并做受限翻译，不再分发原始规则包 |
| `urlhaus_domains_av` | URLhaus 恶意域名情报（AV） | `av`（`kind=av`） | `https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt` | `urlhaus_domains` | 解析恶意域名/IP 列表（`#` 注释），合法域名转换为 AV `string` 特征，上限 2000 条，版本 `urlhaus-<canonical checksum 前16位>` | URLhaus（abuse.ch）公开恶意域名数据；具体使用条款见 abuse.ch / URLhaus 官网，本项目仅在运行时下载并做受限翻译 |

**ET Open 转换规则（`convert_et_open`）**

- 安全解析：仅接受 `.rules` 常规文件；拒绝绝对路径、反斜杠路径与含 `..` 的成员（路径穿越）；硬上限：压缩输入 32MB、解压总量 96MB、成员数 512、单文件 32MB（真实 ET Open 压缩约 5.7MB、解压约 58MB、59 成员，符合限制）；压缩炸弹/超限/非法 tar 明确报错。
- 规则映射：仅处理 `alert` 动作；提取 `msg`、`sid`（输出 `sid='et'+原sid`）、`rev`、`classtype`、`priority`、`metadata`、`reference`、`content`；支持 `|hex|` 与 `\xHH` 解码；`!content`（负向）、不可打印内容、长度 <4 或 >512 字节的内容跳过；`http.method` 等请求方法缓存不作为特征；每条规则选取一条最长且协议匹配的可打印 ASCII `content` 作为 `pattern`，`pattern_type='contains'`；协议由 buffer/alert 协议归类为 `http`（`http.*`/`uricontent`/`file_data`）、`dns`（`dns.query`）、`tls`（`tls.sni` 等）、`generic`（tcp/udp/ip/sctp），无法归类则跳过；`nocase` 映射为 `case_sensitive=false`（DNS 默认不区分大小写）。
- 元数据：`category` 取 classstype（清洗为 `[a-z0-9_-]` 且 ≤64）；`severity` 优先级：metadata `signature_severity`（Major/High/Critical→high，Minor/Medium→medium，Informational/Info/Low→low）> `priority`（1→high，2→medium，≥3→low）> classtype 集合；`mitre_tactic`/`mitre_technique` 取 metadata `mitre_tactic_id`/`mitre_technique_id`；`cve` 取 `reference:cve` 或 `CVE-YYYY-NNNN` 文本（≤64）；`references` 最多 50 条；`kill_chain_phase`/`alert_type`/`tags=['et-open','suricata',category]` 自动生成。
- 选取与确定性：按（严重度、协议 http→dns→tls→generic、原 sid 数字升序）稳定排序取前 2000 条；无法映射的规则计入 `summary.skipped`（各原因计数）并在探测响应 `summary` 中可见；例如本地真实 feed 转换统计为解析 53,202 行 / 转换约 4.8 万条 / 选取 2000 条。包 JSON 使用 `sort_keys=True`、无时间戳，同一 feed 产出同版本同 SHA256，使重复升级可判定 `already_current`。
- 安全过滤：包含标准测试病毒串或相关关键词的行在解析阶段即被丢弃（运行时短分片拼接关键词，代码/文档/测试不写入完整测试串），转换产物中零命中；不生成、不写入任何病毒样本。

**URLhaus 转换规则（`convert_urlhaus_domains`）**

- 解析每行首个 token（`#` 注释/空行跳过），合法域名（点分、TLD 2–24 字母、长度 ≥4）或 IPv4 保留，小写去重；含标准测试病毒关键词的行丢弃；按 `sha1(domain)` 升序稳定选取前 2000 条。
- 每条生成 AV `string` 特征：`signature_id='uh'+sha1(domain)[:16]`、`name='URLhaus 恶意域名 <domain>'`、`malware_family='URLhaus'`、`severity='high'`、`match_type='string'`、`pattern_encoding='ascii'`、`case_sensitive=false`、`alert_type='malware'`、`confidence=60`、`tags=['urlhaus','av','domain-blocklist']`；用于在捕获文件中静态匹配恶意域名痕迹（不执行样本、不抓取远端内容）。
- 输出包 JSON 同样确定性、经 `validate_package_payload` 校验，版本 `urlhaus-<canonical checksum 前16位>`。

**在线可达性、限制与离线行为**

- 联网升级/探测依赖主机可出站 HTTPS 访问上述两个域名；下载统一经 `app.core.outbound.check_outbound_url` 出站守卫、禁止重定向、校验证书（`verify_tls=true`）、受 `upgrade.max_package_mb`（默认 50MB）限制、探测超时 60s。ET Open 公网下载可能较慢（实测约 50–125 秒），属正常网络波动。
- 任一源失败（网络不可达、HTTP 非 2xx、转换失败、超限、空规则）时：探测返回 200 且 `ok=false` 并写 `last_error`；升级任务失败并对本次已应用包回滚，保留升级前的 active 包（通常是内置库），历史 `status=failed` 与可读 `message`；绝不伪造成功或部分成功。
- 离线/完全不可达时：随安装包的内置 IPS 105 条 / AV 53 条离线特征库仍自动激活且可检测，离线特征包导入/导出/激活/回滚不受影响；UI/API 明确显示源失败原因，用户可稍后重试或导入离线包。
- 限制：每个源最多 2000 条规则（ET 全量规则远多于此，按严重度/协议/原 sid 截断并计数）；仅做单条 content 的等价 contains 匹配翻译，不翻译 PCRE、flow 状态、多 content 组合、文件长度等复合条件，无法等价安全转换的项直接丢弃并计数；协议/类别映射为启发式；上游 feed 格式或可达性变化可能导致转换数量变化或失败（失败会保留旧 active 并经历史/探测暴露）；URLhaus 特征仅表示文件包含该恶意域名字符串，不等于文件是恶意程序。

### 6.2 内置源预置与保护语义

- 预置时机：`on_startup` 在 `ensure_builtin_packages` 之后调用 `upgrade_service.seed_builtin_sources(db)`；`NDR_ENV=test` 返回 `{skipped:true, reason:'test_env'}`，不插入任何行，既有“无源 → `no_upgrade_source`”路径保持不变。
- 幂等：按 `url` 查重，已存在同 URL 的源计入 `existing` 不重复创建；同名冲突时自动追加 ` (<builtin_key>)` 后缀；不修改/不删除用户自定义源。
- `POST /signatures/upgrade-sources/builtin/restore`（admin，`force=True`）可随时补建缺失内置源，写审计 `signatures.source.seed_builtin`。
- 保护：`DELETE /upgrade-sources/{id}` 内置源 → 409 `CONFLICT`，`details.reason='builtin_source_immutable'`、`details.builtin_key`；`PATCH` 内置源若改动 `name/kind/url/mirror_url/auth_type/auth_token/proxy/verify_tls` → 409 `builtin_source_immutable`、`details.fields`（未变化字段被忽略），仅 `enabled/auto_update/interval_minutes` 可改；创建/修改自定义源时 `url/mirror_url` 等于内置 URL → 409 `builtin_url_reserved`。

## 7. 审计动作

`signatures.package.import/activate/rollback/delete/export`、`signatures.source.create/update/delete/test/seed_builtin`、`signatures.upgrade.run/check`、`signatures.builtin.restore`；升级任务本身在历史表记录 `triggered_by`。

## 8. 测试

```bash
cd src/backend
PYTHONDONTWRITEBYTECODE=1 python -B -m pytest tests/detection -q
```

重点用例：`test_signatures_api.py`（状态/离线包校验/激活回滚/导出删除/升级源 CRUD/探测/升级成功/校验失败保留旧版/镜像清单/自动升级）、`test_signatures_upgrade_extra.py`（全新库自动激活并可用于检测、内置库重建与恢复、无源明确失败、探测要求合法内容、`kind=all` 双包升级与缺省间隔、坏包/超限/重定向失败保持旧版、确定性调度与注入时间自动升级、删除包后恢复内置库）、`test_signatures_builtin_sources.py`（ET tar.gz/URLhaus 适配器解析与确定性、路径遍历/压缩炸弹/成员与大小上限、测试病毒串过滤、内置源预置幂等与测试环境跳过、内置源删除/改字段 409、适配器探测成功/失败、升级与二次幂等、`kind` 过滤、权限与审计）。升级测试全部使用本地回环 HTTP 服务、合成小型夹具与固定时间，不访问外部网络、不依赖真实时钟，不生成任何病毒样本或测试病毒文件。

## 9. 真实验证（2026-12-16，隔离环境）

隔离条件：`NDR_ENV=production`、独立临时 `NDR_DATA_DIR` 与 `DATABASE_URL`、随机初始管理员口令与 JWT secret，经 `TestClient` 完整 lifespan 调用 `upgrade_service.probe_source` 与 `upgrade_service.start_upgrade(kind='all')`（与 API 路由同一服务路径；HTTP 路由层由第 8 节测试覆盖）。未触碰正式 `data/` 与主机；验证结束由脚本清理临时目录。以下为当时可达性与转换数字，联网状态/上游 feed 变化后数量可能不同。

- **自动预置**：启动后 `upgrade_sources` 自动出现 2 条内置源（`et_open_ips`/`urlhaus_domains_av`，`is_builtin=true`、`enabled=true`、`auto_update=true`、`interval_minutes=360`）；基线 active 包为内置库 IPS `1.0.0-builtin`（105 条）与 AV `1.0.0-builtin`（53 条）。
- **真实探测**（2026-12-16 07:43 第二次运行；07:41 首次运行结果一致）：

| 内置源 | HTTP | 耗时 | 规则数 | 版本 | 特征包 SHA256 | 转换摘要 |
|---|---|---|---|---|---|---|
| ET Open（IPS） | 200 | 11,097 ms（首次 12,978 ms） | 2000 | `etopen-d8605764ed0c0406` | `f17160637a611e048d281a11d01874bff54ec5dde1750fd744d50f695ffe6a4b` | 成员 60、规则文件 52、规则行 53,215、可转换 47,996、截断保留 2000；跳过 no_printable_content 4,494 / unsupported_protocol 243 / unparsed 269 / skip_classtype 209 / test_marker_filtered 3 / missing_sid 1 |
| URLhaus（AV） | 200 | 2,090 ms（首次 2,028 ms） | 2000 | `urlhaus-e7ae2c03fe1af075` | `1da8abe7f5a5e1b47535d547c59a1368ed0bba06666fb83d291f0c892c9127c5` | 总行 20,351、合法域名 20,344、重复 0、非法 0、test_marker_filtered 1、截断保留 2000 |

- **真实升级（kind=all）**：历史 `success`；IPS `1.0.0-builtin`→`etopen-d8605764ed0c0406`（包 3，2000 条）、AV `1.0.0-builtin`→`urlhaus-e7ae2c03fe1af075`（包 4，2000 条）；新包 `source='upgrade'`，校验和分别等于上表 SHA256；启用规则数 IPS=2000、AV=2000；历史 `detail.steps` 含两源的 `convert`/`download`/`activate`。
- **幂等**：短时间内再次真实升级（重新下载并转换两源）：历史 `success`、message `特征库已是最新版本`、`applied=[]`，两 kind 均 `skip already_current`，active 包 id/版本/规则数不变；第二次 URLhaus 探测版本与 SHA256 同首次。ET 的幂等由第二次升级的 `already_current` 证明（避免重复慢速下载）。
- **测试病毒串零残留**：扫描升级后 active 包内全部规则（JSON 序列化）命中 0；转换阶段过滤计数见上表（ET 3 行、URLhaus 1 行）。
- **耗时与稳定性**：本次 ET 下载约 11–13 秒；2026-12-15 23:24 首次探测曾耗时 171 秒，说明公网波动较大，慢网下探测/升级需等待更久（探测 socket 超时 60 秒、任务上限 `upgrade.max_package_mb`）。真实网络验证只证明验证时点的可达性，离线/不可达行为见 §6.1。
