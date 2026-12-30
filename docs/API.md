# 溯澜 NDR API 契约（/api/v1）

> 版本：v1（v1.0.0）｜维护：architect（t1 冻结，变更见 §21）｜实现：各域 owner（见 OWNERSHIP.md）。
> 本文档是前后端与域模块之间**唯一接口契约**。所有路径以 `/api/v1` 为前缀（下文省略前缀）；未标注"公开"的端点均需认证。所有实现与测试必须与本文一致；发现冲突以本文为准并走 §21 变更流程。

## 目录

1. 通用约定　2. 认证与账号　3. capture　4. detection　5. signatures　6. analytics　7. intel　8. logs　9. distributed 与探针面　10. assets　11. search　12. alerts / incidents / attack-chains / correlation-rules　13. dashboards　14. response　15. notifications 与 broadcasts　16. ai　17. system　18. network　19. WebSocket　20. 字段与模型映射　21. 权限矩阵、设置键、错误码与变更策略

---

## 1. 通用约定

### 1.1 协议与格式

- **Base URL**：`/api/v1`；生产由同一端口（HTTPS 9443）提供静态前端 `/`、API `/api/v1`、WebSocket `/api/v1/ws`。
- **编码**：请求/响应 `application/json; charset=utf-8`；文件上传 `multipart/form-data`；文件下载 `application/octet-stream`（`Content-Disposition: attachment`、`X-Content-Type-Options: nosniff`）。SSE 为 `text/event-stream`。
- **字段命名**：`snake_case`，与 SQLAlchemy 模型字段一致（例外：`Flow` 的 `metadata`，见 §20）。枚举值为小写字符串（`models/enums.py`）。
- **枚举值权威来源**：以下枚举定义在 `backend/app/models/enums.py`，模型列以字符串存储；校验、序列化、前端展示都必须使用这些字面量。新增枚举值需走 §21.4 流程（同时追加到 `ALL` 元组）。其他面向特定资源的取值集合（如 `priority`、`threat_level`、`verdict`、`device_type`、`importance`、`status`、`report_type` 等在各域章节内联定义，以对应章节为准，且全部为小写字符串）。

| 枚举类（`models/enums.py`） | 取值 | 用途 |
|---|---|---|
| `Role` | `admin` `analyst` `viewer` | 用户角色（权限矩阵见 §21.1） |
| `Severity` | `info` `low` `medium` `high` `critical` | 告警/事件/IOC/通知最小级别 |
| `AlertStatus` | `new` `acknowledged` `investigating` `resolved` `closed` `false_positive` | 告警状态机 |
| `AlertSource` | `ids` `av` `behavior` `intel` `anomaly` `sandbox` `correlation` `manual` | 告警来源 `source`（`engine` 通常同名或具体引擎名） |
| `IncidentStatus` | `open` `investigating` `contained` `resolved` `closed` | 事件状态机 |
| `KillChainPhase` | `recon` `initial_access` `execution` `persistence` `privilege_escalation` `lateral_movement` `command_and_control` `exfiltration` `impact` `unknown` | 杀伤链阶段（`alert.kill_chain_phase`、攻击链节点 `phase`、关联规则字段） |
| `IocType` | `ip` `domain` `url` `md5` `sha1` `sha256` `ja3` `email` | IOC 类型（`threat_level` 另见 §7：`malicious|suspicious|benign|unknown`） |
| `ResponseActionType` | `block_ip` `unblock_ip` `block_domain` `unblock_domain` `block_url` `unblock_url` `block_session` `isolate_host` `restore_host` | 响应动作类型 |
| `ActionStatus` | `pending_approval` `pending` `running` `success` `failed` `rolled_back` `cancelled` `rejected` | 响应动作状态 |
| `FirewallVendor` | `huawei_usg` `sangfor_af` `qianxin` `hillstone` `topsec` `venustech` `nsfocus` `h3c` `dptech` `dbappsecurity` `generic` | 防火墙厂商代码（`/response/vendors`） |
| `FirewallMode` | `simulated` `live` | 防火墙设备模式（`live` 受 `NDR_RESPONSE_LIVE_ENABLED` + `response.live_enabled` 约束） |
| `NotificationType` | `wecom` `feishu` `dingtalk` `webhook` `email` | 通知渠道类型 |
| `DeliveryStatus` | `pending` `sent` `failed` `suppressed` `retrying` | 通知投递状态（被静默/限流/去重时创建 `suppressed` 记录） |
| `ProbeStatus` | `online` `offline` `degraded` `disabled` | 探针节点状态（心跳超时判定 `offline`） |
| `IngestStatus` | `received` `processing` `applied` `duplicate` `partial` `failed` | 探针批次状态（`duplicate` 为幂等重放） |
| `BroadcastStatus` | `pending` `queued` `spoken` `suppressed` `expired` | 语音/文本播报状态 |
| `BroadcastPriority` | `low` `normal` `high` `urgent` | 播报优先级（`urgent` 可越过静默时段，见 `broadcast.quiet_hours`） |
| `AiVerdict` | `true_positive` `likely_true_positive` `suspicious` `false_positive` `inconclusive` | AI 洞察 `verdict`（`ai_insights.verdict`；远程 LLM 与 fallback 均输出此集合） |

- **ID**：自增整数主键 `id` 用于路径参数；同时提供前缀化的业务编号（`alert_uid`、`incident_uid`、`action_uid`、`chain_uid`、`conversation_uid`、`insight_uid`、`report_uid`、`broadcast_uid`、`submission_uid`、`broadcast_uid` 等，格式 `<PREFIX>-<8位以上大写十六进制/随机串>`）。前端用 `id` 调接口，展示用 `*_uid`。
- **请求体上限**：默认 10MB（探针批次 50MB 见 §9.5，PCAP 上传/探针 PCAP 由设置 `capture.max_upload_mb`/`probe.pcap_max_mb` 控制），超限返回 413。
- **路径安全**：任何 `file_path`/`pcap_path` 必须位于 `NDR_DATA_DIR` 允许的子目录内，拒绝 `..`、绝对路径越界、符号链接逃逸（400 VALIDATION_ERROR）。

### 1.2 分页、过滤、排序

- 列表端点统一接受 `page`（默认 1，≥1）、`page_size`（默认 20，1–200；超界 422）。
- 列表响应统一结构：

```json
{ "items": [], "total": 0, "page": 1, "page_size": 20, "pages": 0 }
```

`pages = ceil(total / page_size)`（`total=0` 时为 0）。部分端点额外带摘要字段（如 `summary`、`took_ms`），会单独注明。
- **时间过滤**：所有列表/聚合端点接受 `start`（含）与 `end`（不含）。未提供时：列表默认不限（或按端点注明），聚合端点按 `window`（默认 `realtime`，即最近 60 秒；显式 `window` / `start` / `end` 规则见各域说明，dashboards 见 §13）。
- **关键字**：`q` 为不区分大小写的子串/前缀匹配（按端点说明字段）。
- **排序**：端点若支持 `sort`，取值为字段名，前缀 `-` 表示降序（如 `sort=-created_at`）；未注明则不支持 `sort`，非法字段 422。
- 列表项是否包含大字段（`evidence`、`raw`、`metadata`、`report` 等）见各端点说明；**一律不返回**密码哈希、令牌哈希、密钥明文、设备密码、API Key、加密盐等。

### 1.3 时间格式

- 所有时间字段为 ISO-8601 UTC，带毫秒可选、以 `Z` 结尾：`2026-12-14T08:00:00Z` 或 `2026-12-14T08:00:00.123Z`。
- 输入时间必须带时区（`Z` 或 `±hh:mm`）；不带时区或非法格式 → 422 VALIDATION_ERROR。前端负责本地时区转换。
- 仅日期（`YYYY-MM-DD`）仅用于报表周期字段（`period_start`/`period_end`），按站点时区（`site.timezone`）解释。

### 1.4 错误模型

所有非 2xx 响应体：

```json
{ "error": { "code": "VALIDATION_ERROR", "message": "人类可读的中文说明", "details": [], "request_id": "req_01HX..." } }
```

- `details`：对象或数组；校验错误为 `[{"field":"page_size","message":"必须为 1-200"}]`；冲突/前置条件类错误可带结构化上下文（如 `{"reason":"expired"}`）。
- 每个响应都带 `X-Request-ID` 响应头（请求可传入同名字段，服务端校验字符集后沿用，否则生成）；审计日志与结构化日志记录同一 `request_id`。
- 不泄漏堆栈、SQL、内部路径；未捕获异常 → 500 `INTERNAL_ERROR`。

| HTTP | code | 用途 |
|---|---|---|
| 400 | `BAD_REQUEST` | 语义错误（非法组合、路径越界、格式错误） |
| 400 | `CAPTCHA_REQUIRED` | 登录连续失败达到阈值后缺少图形验证码或验证码错误/过期（`details.captcha_required=true`，`details.reason` ∈ `captcha_required`/`captcha_invalid`；不增加失败/锁定计数，见 §2.1） |
| 400 | `TARGET_BLOCKED` | 出站目标被安全策略拒绝（元数据地址/回环等） |
| 401 | `UNAUTHENTICATED` | 无/过期/无效凭证、刷新令牌失效或重放 |
| 403 | `FORBIDDEN` | 已认证但角色/Scope 不足；首次登录未改密 |
| 403 | `DEMO_DISABLED` | 正式版（`NDR_EDITION=release`）禁用演示功能：`details={reason:"release_edition", feature, ...}`（见 §1.7） |
| 404 | `NOT_FOUND` | 资源不存在（或无权限可见） |
| 409 | `CONFLICT` | 唯一性冲突、状态机冲突、资源被引用 |
| 409 | `UNSUPPORTED_PLATFORM` | 当前平台不支持真实执行且未开启模拟/演示 |
| 409 | `PCAP_UNAVAILABLE` | PCAP 不存在/已过期/切片无数据 |
| 409 | `FILE_UNAVAILABLE` | 还原文件或特征包文件在磁盘上不存在/不可读 |
| 409 | `LIVE_MODE_DISABLED` | 真实处置被禁用（保存设置时环境变量未开启，见 §17.3 `env_gates`；执行/设备保存场景亦可能因设置未开启或平台原因） |
| 409 | `HOST_OPS_DISABLED` | 主机级操作被禁用（保存设置时环境变量未开启，见 §17.3 `env_gates`；执行场景亦可能因设置/平台原因） |
| 400 | `SHA256_REQUIRED` / `UPLOAD_FAILED` | 离线整机升级缺少 SHA256 校验值 / 上传流读取或写入失败（§17.9） |
| 409 | `OFFLINE_UPGRADE_UNSUPPORTED` / `UPGRADE_IN_PROGRESS` | 离线/在线整机升级能力不可用（`details.reason`，在线升级缺公钥时为 `public_key_unavailable`） / 已有活跃升级作业（`details.active_job_id`，在线提交并发时 `details.reason=online_upgrade_in_progress`）（§17.9/§17.10） |
| 413 | `PAYLOAD_TOO_LARGE` | 请求体/上传/批次超限 |
| 422 | `VALIDATION_ERROR` | 字段校验失败（类型、枚举、范围、正则、时间格式） |
| 422 | `SIGNATURE_INVALID` | 特征包/规则/特征格式非法；在线升级发布清单 Ed25519 分离签名缺失/格式非法/验签失败（`details.reason` ∈ `signature_missing`/`signature_format_invalid`/`invalid_signature`，§17.10） |
| 422 | `CHECKSUM_MISMATCH` | `checksum_sha256` 校验不匹配；在线升级下载 ZIP 的 SHA-256/大小与已签名清单不一致（`details.reason` ∈ `sha256_mismatch`/`size_mismatch`，`details` 含期望/实际值，§17.10） |
| 422 | `SHA256_INVALID` / `SHA256_MISMATCH` / `PACKAGE_INVALID` / `PRODUCT_MISMATCH` / `ARCH_MISMATCH` / `EDITION_INVALID` / `VERSION_TOO_OLD` | 离线整机升级的摘要/发布包/产品/架构/版本/版本降级校验失败（`details` 含字段与原因，§17.9）；在线升级复用清单与 ZIP 校验：清单/包结构（`manifest_invalid`/`manifest_assets_invalid`/`manifest_mismatch`）、产品名（`manifest_product_mismatch`）、架构（`arch_mismatch`/`arch_unsupported`）、`edition=release`（`edition_not_release`）、不降级（`version_downgrade`/`build_downgrade`）（§17.10） |
| 428 | `CONFIRMATION_REQUIRED` | 缺少/无效/过期/已使用的 `X-Confirm-Token`（`details.reason` ∈ missing/invalid/expired/used/mismatch） |
| 429 | `RATE_LIMITED` | 触发限流（带 `Retry-After` 头） |
| 500 | `INTERNAL_ERROR` | 未预期错误 |
| 503 | `SERVICE_UNAVAILABLE` | 依赖不可用（如数据库故障）或维护中；在线升级更新源不可达/响应超限/缺少资产/重定向或下载失败（`details.reason` ∈ `update_source_unreachable`/`release_api_invalid`/`release_response_too_large`/`manifest_too_large`/`signature_too_large`/`release_asset_missing`/`manifest_asset_missing`/`too_many_redirects`/`redirect_invalid`/`redirect_insecure`/`download_timeout`，§17.10） |

- 状态码约定：创建 `201`（响应体为创建的资源）；异步受理 `202`（响应体含任务标识/当前状态）；删除 `204` 无响应体；动作类端点 `200` 返回更新后的资源。
- 幂等：探针批次按 `batch_id` 幂等（§9.5）；人工创建类端点在唯一键冲突时返回 409（`details.existing_id` 如适用）。

### 1.5 认证、会话与 RBAC

- **方式 A（用户会话）**：`Authorization: Bearer <access_token>`（JWT，HS256，密钥来自 `NDR_SECRET_KEY`/缓存；payload：`sub`=user_id、`username`、`role`、`jti`、`iat`、`exp`、`tv`（用户 `token_version`）、`type=access`）。`access` 有效期 **15 分钟**；`refresh` 有效期 **7 天**，每次刷新**轮换**（旧 refresh 记 `revoked_at` 与 `replaced_by_jti`）；已轮换/已吊销的 refresh 再次使用 → 401 并吊销该用户全部 refresh（检测重放）。认证时校验 `tv == user.token_version`，不符 → 401 `details.reason="token_revoked"`（登出/改密/被重置/降级/停用后所有 access token 立即失效）。
 - **方式 B（API 令牌）**：`Authorization: Bearer tj_<prefix>_<secret>` 或 `X-API-Key: tj_<prefix>_<secret>`。服务端按 `token_prefix` 查 `api_tokens`，比较 `token_hash`（sha256），校验 `is_active`、`expires_at`、`revoked_at`；t21 起用量仅在内存登记后由后台线程节流写入 `last_used_at`/`last_used_ip`（最终一致，不阻塞鉴权，也不保证每个请求都更新时间）。明文令牌只在创建时返回一次。
- 认证失败 → 401 `UNAUTHENTICATED`：登录失败统一 `details.reason="invalid_credentials"`（不泄露账号是否存在或是否锁定，写审计）；`/auth/refresh` 失败见 §2；access token 被 `token_version` 吊销 → `details.reason="token_revoked"`；凭证缺失/格式非法 → `details.reason="invalid_token"`。
- **首次登录强制改密**：`must_change_password=true` 的用户仅允许访问 `GET /auth/me`、`POST /auth/change-password`、`POST /auth/refresh`、`POST /auth/logout`；其余端点（含 `POST /api/v1/auth/ws-ticket` 与任何 API Token 认证请求）403 `FORBIDDEN`（`details.reason="password_change_required"`），WebSocket 连接 4401 `password_change_required`。
- **角色（`models/enums.py Role`）**：
  - `viewer`：只读（所有 GET、下载取证文件除外，见各端点）；可读大屏与仪表盘；不能用 AI 写操作/创建响应。
  - `analyst`：viewer + 运营写操作（采集任务/回放、规则与特征、IOC、告警/事件处置、资产业务字段、发起响应动作、创建播报、AI 研判与报告、资产/日志导入、保存搜索、生成确认令牌请求? 否，见 system）。
  - `admin`：全部 + 用户/令牌/审计/系统设置/特征包激活回滚/升级源/AI Provider/防火墙设备/响应策略/通知渠道与路由/探针与注册令牌/日志源/网络与主机运维/清除删除。
  - 无法归类时以 §21 权限矩阵为准；**每个端点必须校验角色**，不得仅靠前端隐藏。
- **API Token Scope**：创建令牌时可指定 `scopes`（字符串数组）。`"*"` 表示继承角色全部权限；否则每个 scope 形如 `"<resource>:read"` 或 `"<resource>:write"`，`resource` ∈ `capture|flows|detection|signatures|analytics|intel|logs|distributed|assets|search|alerts|incidents|dashboards|response|notifications|broadcasts|ai|system|network|audit|users|tokens`。令牌的有效权限 = 角色允许 ∩ scope 允许；`write` 蕴含同资源 `read`；`/capture/flows` 路径同时接受 `flows` 或 `capture` 资源 scope；`/probe` 使用 `distributed` scope；`/attack-chains`、`/correlation-rules` 使用 `incidents` scope。未匹配 + 越权 → 403 `FORBIDDEN`；**未在 scope 资源映射表中登记的 API 路径 fail-closed**（需要不可授予的哨兵资源 `__unmapped__`，任何 scope 包括 `*` 都无法通过，统一 403 `details.reason="insufficient_scope"`）。令牌不能创建/管理用户或令牌自身（除非 `scopes` 含 `tokens:write` 且角色为 admin）。
- **限流**：`POST /auth/login` 按 IP+账号固定 10 次/分钟（内存滑动窗口；键上限 10000，过期/最旧键自动淘汰，避免无界增长）→ 超限 429 `RATE_LIMITED` + `Retry-After`；失败计数达到 `security.login.max_failures`（默认 5）→ 锁定 `locked_until = now + lock_minutes`（默认 15 分钟），锁定期间仍返回统一的 `invalid_credentials`；`/intel/lookup` 受 Provider `rate_limit_per_minute` 约束；超限 429 + `Retry-After`。
- **登录验证码与 TOTP 二次验证（T35）**：同一 `(client_ip, 小写用户名)` 连续一阶段登录失败达到 `security.login.captcha_after_failures`（默认 3，未知用户同样计数）后，`POST /auth/login` 必须携带有效的 `captcha_id`+`captcha_code`，否则 400 `CAPTCHA_REQUIRED`；验证码错误不增加失败/锁定计数，验证码一次性、TTL 120 秒。密码正确且用户已启用 TOTP 2FA（且 `security.two_factor.enabled=true`）时，`/auth/login` 不签发 access/refresh，而是返回 `two_factor_token`（`type="two_factor"`，300 秒，仅可用于 `POST /auth/login/2fa`，不可访问任何业务 API）；第二步校验 TOTP（6 位数字，RFC 6238，30 秒步长、HMAC-SHA1、允许 ±`security.two_factor.window` 步）或一次性恢复码后签发正常令牌。详见 §2.1。
- **写操作审计**：所有非 GET 端点（含登录失败/成功、审批、执行、回滚、导入导出下载）写 `audit_logs`；字段见 §2.4。
- **二次确认令牌（`X-Confirm-Token`）**：用于真实主机/网络/服务操作与主机隔离/恢复审批。令牌由 `POST /system/confirmations` 签发（admin），TTL 120 秒、绑定 `action`+`target`+`issued_to`、单次使用。缺少/失效 → 428 `CONFIRMATION_REQUIRED`；**非 Linux 或功能关闭时相关请求走显式模拟，不消耗令牌**（见 §17.7、§18）。

### 1.6 能力与模拟标识（响应中必须出现）

- `is_simulated`（bool）：演示/模拟标识。采集任务、响应动作、防火墙设备、沙箱提交等中 `true` 表示结果来自模拟、未真实作用于目标或设备。**取 `false` 不等于已实际执行/生效**：例如沙箱 `local_static` 仅静态分析，`remote_api` 返回外部沙箱声明（详见 §7.3）。
- `simulated` / `executed`（bool）：运维类动作（服务重启、主机重启、网络应用、DNS 应用）响应中必须同时出现；模拟时 `simulated=true, executed=false`。
- `is_fallback`（bool）：AI 结果来自本地降级引擎时 `true`，且 `provider="fallback"`。
- `degraded`（bool）：聚合/查询结果不完整（如 GeoIP 缺失、远程情报源失败）时置 true，并在 `notes`/`degraded_reason` 说明。
- 前端必须在 UI 显著展示这些标识（见 DESIGN_SYSTEM.md）。

### 1.7 正式版（`NDR_EDITION=release`）与演示功能禁用（T69）

- **版本开关**：环境变量 `NDR_EDITION`，缺省 `standard`（开发/演示/既有行为不变）；`release` 为正式交付版。`edition` 加性出现在 `GET /health`、`GET /version`、`GET /system/version`、`GET /system/info`（顶层及 `app.edition`），`GET /system/info.features.demo_features` 在正式版为 `false`、标准版为 `true`；`features.demo_mode` 在正式版恒为 `false`。
- **强制关闭演示**：`NDR_EDITION=release` 时即使 `NDR_DEMO_MODE=true`/`NDR_SEED_DEMO=true` 也被忽略：`demo_mode=false`、`seed_demo=false`；启动不执行 `app.seeds` 演示种子（种子模块可从发布包移除）；`/docs`、`/redoc`、OpenAPI 默认关闭（仅显式 `NDR_ENABLE_DOCS=true` 可开启）。
- **统一错误**：正式版命中演示入口返回 HTTP 403，`error.code="DEMO_DISABLED"`，`error.details={reason:"release_edition", feature:"<功能名>", ...}`（不泄漏堆栈/路径）。各入口 `feature` 与行为：
  | 功能/入口 | feature | 正式版行为 |
  |---|---|---|
  | `POST /capture/tasks` `mode="demo"`；`POST /capture/tasks/{id}/start` 对历史 demo 任务 | `capture_demo_task` | 403；`_degrade_live` 不再回退 demo（无能力时 409 `UNSUPPORTED_PLATFORM`）；`demo_pcap` 改为惰性导入，模块缺失时演示任务 409 `DEMO_UNAVAILABLE`（`details.reason="demo_pcap_missing"`）且不影响启动/健康检查；网卡列表无采集能力时 `mode="unavailable"` 且提示配置旁路镜像网卡 |
  | `POST /logs/sources` `source_type="demo"`；`POST /logs/sources/{id}/start` 对历史 demo 源 | `logs_demo_source` | 403；启动时历史 demo 源标记 `status="error"`；不注册 `logs.demo_tick` 调度任务，不生成演示日志；`syslog_udp/syslog_tcp/http/file` 正常 |
  | `POST /intel/sandbox/submissions` `engine="simulated"` | `sandbox_simulated` | 403；`local_static`/`remote_api` 与历史提交只读不受影响 |
  | GeoIP 记录创建/导入 `is_demo=true`；`PATCH /system/geoip/records/{id}` 修改历史演示记录 | `geoip_demo_record` | 403；`ensure_demo_seed` 不生成演示段；历史演示记录仍可查询/删除（只读不可改）；`POST /system/geoip/reload` 不播种 |
  | 设置读取 `category=demo`；`PUT /system/settings` 含正式版隐藏键 | `demo_settings_category` / `demo_settings` | 403；隐藏键为 `demo.traffic_enabled`、`capture.demo_traffic_enabled`、`geo.demo_seed_enabled`，`demo` 分类整体隐藏；仅含隐藏键的 `geo` 分类在正式版同样不返回（避免「地理信息」分类为空；GeoIP 管理使用独立页签）；`GET /system/settings` 不返回这些键与分类（正式版共 51 项/15 分类，按注册表实际统计）；`get_setting` 对隐藏键返回调用方缺省值/`None`，忽略历史库行 |
  | 探针 `backend/probe/agent.py` | — | `NDR_EDITION=release` 时忽略 `--demo`，不导入/生成合成演示 PCAP；未提供 `--pcap` 的真实采集路径显式报错 `正式版探针不支持合成演示流量，请使用 --pcap 指定真实抓包文件或接入真实采集`；`--pcap` 回放正常 |
  | 分布式演示节点 | — | 演示节点仅由 `app.seeds.probe` 生成；正式版种子停用，节点注册/同步接口不创建演示节点 |
- **标准版兼容**：`NDR_EDITION` 缺省 `standard` 时上述入口与设置键保持原有行为；历史 `is_demo` 记录在标准版保持可读写。
- **T72 发布包约定**：正式发布 ZIP 排除 `backend/app/seeds/**` 与 `backend/app/domains/capture/demo_pcap.py`，安装环境写入 `NDR_EDITION=release`；标准版/开发包保留两模块。模块缺失时正式版仍可启动并提供健康检查、认证、检测、查询等核心 API。

---

## 2. 认证与账号

域：auth（t2）｜模型：users、refresh_tokens、api_tokens、audit_logs｜路由前缀：`/auth`、`/users`、`/api-tokens`、`/audit-logs`（同一 `domains/auth/router.py` 导出多个路由器，见 OWNERSHIP.md §2）。**安全边界（T32）**：JWT access/refresh payload 携带 `tv`（`token_version`），认证时与用户当前 `token_version` 比对；登录失败不泄露锁定/账号存在性；初始管理员口令不再固定为公开默认值（未设置 `NDR_INITIAL_ADMIN_PASSWORD` 时随机生成并写入 `data/initial_admin_password.txt`，权限 0600，首次改密后删除；环境变量 `NDR_INITIAL_ADMIN_PASSWORD`/`NDR_ADMIN_PASSWORD` 注入时不写文件）。

**UserOut**：`{id, username, role, is_active, must_change_password, failed_login_count, locked_until, last_login_at, last_login_ip, created_at, updated_at}`（永不返回 password_hash）。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/auth/captcha` | 公开 | 签发一次性 SVG 图形验证码（限流 30 次/分钟/IP）。无请求体 → 200 `{captcha_id, image_svg, expires_in:120, length:5}`，响应头 `Cache-Control: no-store`；一次性（无论校验成功与否即失效）、TTL 120 秒；服务端仅保存答案的 HMAC 摘要，答案不出现在响应/SVG 文本/日志/审计中。 |
| POST | `/auth/login` | 公开 | 登录。请求 `{username, password, captcha_id?, captcha_code?}`。成功 200：`{access_token, token_type:"bearer", expires_in:900, refresh_token, refresh_expires_in:604800, must_change_password, user:UserOut}`。**所有一阶段失败场景统一返回 401 `UNAUTHENTICATED`、消息“用户名或密码错误”、`details.reason="invalid_credentials"`**（账号不存在、密码错误、账号停用、锁定期间均完全一致，不泄露锁定状态或账号是否存在；内部原因仅记入审计 `detail`）；连续失败达到 `security.login.max_failures` 后锁定 `security.login.lock_minutes` 分钟；写审计。**登录验证码（§2.1）**：当同一 `(client_ip, 小写用户名)` 的连续失败计数 ≥ `security.login.captcha_after_failures`（默认 3）且 `security.login.captcha_enabled=true` 时，必须先通过验证码校验：缺少验证码 → 400 `CAPTCHA_REQUIRED`（`details={captcha_required:true, reason:"captcha_required"}`）；验证码错误/过期/复用 → 400 `CAPTCHA_REQUIRED`（`details={captcha_required:true, reason:"captcha_invalid"}`），这两种失败不增加账号失败次数或锁定计数。达到阈值后的 401 失败响应与锁定响应会附带 `details.captcha_required=true`（前端据此显示验证码输入）；一阶段成功后失败计数清零。**二次验证**：密码正确且该用户已启用 TOTP 2FA 且 `security.two_factor.enabled=true` 时，返回 200 `{two_factor_required:true, two_factor_token, expires_in:300, methods:["totp","recovery_code"]}`（不签发 access/refresh）；否则按原样签发令牌。 |
| POST | `/auth/login/2fa` | 公开（凭 two_factor_token） | 完成二次验证并签发令牌。请求 `{two_factor_token, code}`；`code` 为 6 位纯数字时按 TOTP 校验，否则按一次性恢复码校验（忽略大小写与连字符）。成功 200 返回与 `/auth/login` 相同的 `TokenResponse`（并清零一阶段失败计数与账号失败/锁定计数）；`two_factor_token` 一次性（成功即作废），TOTP 已用过的时间步不可重放（`totp_last_used_step`），恢复码使用后立即从存储中移除。限流：20 次/分钟/IP，10 次/分钟/(IP, 用户)。**任何失败**（token 非法/过期/类型不符/用户停用/`token_version` 变化/账号锁定/功能关闭/验证码错误/重放）统一 401 `UNAUTHENTICATED`、`details.reason="invalid_two_factor"`（不泄露 2FA 状态细节；内部原因仅记入审计 `auth.2fa.login` `detail`）。 |
| GET | `/auth/2fa/status` | 认证 | 当前用户二次验证状态：`{enabled, available, setup_pending, recovery_codes_remaining, issuer}`；`available`=功能开关；`setup_pending`=已生成待确认密钥但未启用；永不回显密钥。 |
| POST | `/auth/2fa/setup` | 认证 | 生成待确认 TOTP 密钥（base32）并以 `NDR_SECRET_KEY` 派生密钥加密存储，不启用、不改变已启用状态；重复调用覆盖待确认密钥。200 `{secret, otpauth_uri, issuer, account, digits:6, period:30, algorithm:"SHA1"}`。功能关闭 409 `two_factor_disabled`；已启用 409 `already_enabled`；限流 10 次/分钟/(IP, 用户) → 429。审计 `auth.2fa.setup`（不含密钥）。 |
| POST | `/auth/2fa/enable` | 认证 | 请求 `{code}`（待确认密钥的 TOTP）。成功 200 `{enabled:true, recovery_codes:[10 个 XXXXX-XXXXX], recovery_codes_remaining:10, confirmed_at}`——恢复码明文仅在本次响应返回，服务端只存不可逆 HMAC 哈希；启用后设置 `totp_confirmed_at` 与已用时间步。错误码：错误/过期/重放验证码 400 `BAD_REQUEST` `details.reason="invalid_code"`；功能关闭 409 `two_factor_disabled`；已启用 409 `already_enabled`；未 setup 409 `setup_required`。审计 `auth.2fa.enable`（不含密钥/恢复码）。 |
| POST | `/auth/2fa/disable` | 认证 | 请求 `{password, code}`（code 可为 TOTP 或恢复码）。成功 200 `{enabled:false, disabled:true}`，清空并失效密钥、恢复码与最后使用时间步。错误码：未启用 409 `CONFLICT` `details.reason="not_enabled"`；密码错误 400 `BAD_REQUEST` `details.reason="invalid_credentials"`；验证码错误 400 `BAD_REQUEST` `details.reason="invalid_code"`。审计 `auth.2fa.disable`。 |
| POST | `/auth/2fa/recovery-codes/regenerate` | 认证 | 请求 `{password, code}`（TOTP 或恢复码）。成功 200 `{recovery_codes:[10 个新码], recovery_codes_remaining:10}`，旧恢复码立即失效；明文仅本次返回。错误码同 disable（409 `not_enabled`；400 `invalid_credentials`/`invalid_code`）。审计 `auth.2fa.regenerate`。 |
| POST | `/auth/refresh` | 公开（凭 refresh_token） | 请求 `{refresh_token}` → 200 同 login 的令牌字段（新 refresh 轮换，旧 refresh 记 revoked/replaced_by_jti）。失效/过期/重放 401：过期 `details.reason="token_expired"`；重放已旋转/吊销的 refresh → 吊销该用户全部 refresh，`details.reason="token_replayed"`；用户被停用 `user_inactive`；access/refresh 的 `tv` 与用户 `token_version` 不一致（登出/改密/重置/降级/停用后）→ 吊销该用户全部 refresh，`details.reason="token_revoked"`。 |
| POST | `/auth/logout` | 认证 | 可选请求 `{refresh_token}`；吊销该 refresh（缺省、未提供或不属于当前用户时吊销该用户全部 refresh），**同时吊销该用户全部 API Token 并自增 `token_version`，使所有已签发 access token 立即失效**。204。 |
| GET | `/auth/me` | 认证 | 当前用户 UserOut。 |
| POST | `/auth/ws-ticket` | 认证 | 签发一次性 WebSocket 票据（供浏览器 WS 握手使用，避免 access token 进入 URL/访问日志）。无请求体 → 201 `{ticket, token_type:"ws-ticket", expires_at, expires_in_seconds:30}`。票据 30 秒有效、仅能使用一次，绑定当前用户的角色、token scopes、`token_version`、access token 到期时间与 API Token id；`must_change_password=true` 用户被拒（403 `details.reason="password_change_required"`）。t19 起票据只存进程内有界内存而非数据库：签发不等待 SQLite 写锁；审计在锁争用时短暂等待后可能跳过（warning），不使签发失败；默认只支持单个 uvicorn worker，重启/换 worker 后旧票据失效。`GET /api/v1/ws?ticket=<ticket>` 以票据换连接，详见 §19。 |
| POST | `/auth/change-password` | 认证 | `{current_password, new_password}`；校验当前密码（错误 400 `BAD_REQUEST` `details.reason="invalid_current_password"`）、新密码不得与当前密码相同（422）、复杂度（`security.password.*`）；成功后清除 `must_change_password`、自增 `token_version`、吊销该用户所有 refresh 与全部 API Token（**所有已签发 access token 立即失效，包括当前会话；前端应使用新密码重新登录**），并尽力删除初始口令文件 `data/initial_admin_password.txt`。200 `{ok:true}`。 |
| GET | `/users` | admin | 列表；过滤 `q`（username）、`role`、`is_active`；分页。 |
| POST | `/users` | admin | `{username, password, role, is_active?, must_change_password?}`（默认 true）→ 201。用户名唯一（409）。密码满足复杂度（422）。 |
| GET | `/users/{id}` | admin | UserOut。 |
| PATCH | `/users/{id}` | admin | 可改 `role`、`is_active`、`must_change_password`、`password`（重置：吊销其全部 refresh 与 API Token、强制改密并自增 `token_version`）。变更角色、停用账号、重置密码均自增 `token_version` 使该用户所有 access token 立即失效；置 `must_change_password=true` 吊销其全部 refresh。禁止停用/降级最后一个启用 admin（409 `details.reason="last_admin"`）；禁止修改自己的 role/is_active（409 `self_modification`）。200 UserOut。 |
| POST | `/users/{id}/unlock` | admin | 清零 `failed_login_count`、`locked_until`。200 UserOut。 |
| POST | `/users/{id}/2fa/reset` | admin | 管理员重置该用户二次验证：清空密钥、恢复码、确认时间与最后使用时间步（用户下次登录仅需密码）。200 `{ok:true, user_id, username, two_factor_enabled:false}`；审计 `user.reset_2fa`。 |
| DELETE | `/users/{id}` | admin | 停用（`is_active=false`）并吊销 refresh/API 令牌；204。禁止删除自己或最后一个 admin（409）。 |
| GET | `/api-tokens` | admin 或本人 | 非 admin 仅见自己的令牌；admin 可加 `user_id` 过滤。返回 `{id, token_prefix, user_id, username?, role, scopes, is_active, expires_at, last_used_at, revoked_at, created_by, created_at}`（不含 token_hash）。分页。 |
| POST | `/api-tokens` | admin 或本人 | `{role?: <角色，不能高于创建者角色，默认创建者角色>, scopes?: string[] (默认 ["*"]), expires_in_days?: 1–365（与 expires_at 二选一）}` → 201 `{...令牌记录, token: "tj_<prefix>_<secret>"}`（明文仅此一次）。admin 可为他人创建：`user_id?`。非 admin 创建时 `role` 只能等于自身。`must_change_password=true` 的用户不可创建/管理 API Token（403 `details.reason="password_change_required"`）。 **API Token 认证同样受 `must_change_password` 门控与 `token_version` 吊销影响：用户登出/改密/被重置/降级/停用后令牌立即失效（401 `details.reason="token_revoked"`），即使数据库行仍为启用。** |
| DELETE | `/api-tokens/{id}` | 所有者或 admin | 吊销（`revoked_at=now, is_active=false`）→ 204；不存在/非本人 404/403。 |
| GET | `/audit-logs` | admin | 过滤 `user_id`、`action`、`resource_type`、`resource_id`、`outcome`、`method`、`start`、`end`、`q`（action/path/username）、分页；默认 `sort=-created_at`。字段：`{id, request_id, user_id, username, actor_type, action, resource_type, resource_id, method, path, status_code, ip, user_agent, outcome, detail, created_at}`。 |
| GET | `/audit-logs/export` | admin | 同过滤条件，`format=csv`（默认）或 `json`，返回附件；上限 50000 行（超出 422 hint 缩小范围）；写审计。 |

### 2.1 登录验证码与 TOTP 二次验证（T35）

**登录流程（一阶段）**：

1. 客户端可先 `GET /api/v1/auth/captcha` 获取 `{captcha_id, image_svg, expires_in:120, length:5}`（`image_svg` 为内联 SVG 字符串，可直接插入 DOM；答案不出现在 SVG/响应/日志/审计中）。验证码与当前 `(client_ip, 小写用户名)` 无关，但只在验证时一次性消费；TTL 120 秒，过期、复用、错误 `captcha_id` 均返回 `details.reason="captcha_invalid"`。
2. `POST /api/v1/auth/login` 先经固定限流（10 次/分钟/(IP, 账号)）；若 `security.login.captcha_enabled=true` 且该 `(client_ip, 小写用户名)` 的连续失败计数 ≥ `security.login.captcha_after_failures`（默认 3），则先校验 `captcha_id`+`captcha_code`：
   - 任一缺失 → 400 `CAPTCHA_REQUIRED`，`details={"captcha_required":true,"reason":"captcha_required"}`；
   - 校验不通过 → 400 `CAPTCHA_REQUIRED`，`details={"captcha_required":true,"reason":"captcha_invalid"}`；
   - 上述两种失败**不计入**账号失败次数/锁定计数，也不递增 `login_failure_tracker` 连续失败计数；
   - 通过后继续密码校验（验证码已消费，密码失败后再次登录需重新获取）。
3. 密码/账号校验：未知用户、密码错误、锁定中、停用均返回统一 401 `invalid_credentials`（行为同 §2）；失败（未知/错密/锁定中/停用）递增 `(client_ip, 小写用户名)` 连续失败计数，同时错密/停用沿用账号 `failed_login_count` 与 `locked_until` 锁定逻辑。当失败计数达到验证码阈值时，401 响应 `details` 附加 `captcha_required:true`（与 `reason:"invalid_credentials"` 并存；不包含 `locked`/`locked_until`）。未知用户与已知用户的响应形状一致。
4. 密码正确：清零该 `(client_ip, 小写用户名)` 失败计数与账号 `failed_login_count`/`locked_until`。
5. 若 `security.two_factor.enabled=true` 且用户 `totp_enabled=true` 且有密钥：不签发 access/refresh，返回 200 `{"two_factor_required":true,"two_factor_token":"<JWT type=two_factor>","expires_in":300,"methods":["totp","recovery_code"]}`（`Cache-Control: no-store`；审计 `auth.2fa.challenge`）。`two_factor_token` 绑定 `sub`/`username`/`role`/`jti`/`tv`，**只能**用于 `POST /api/v1/auth/login/2fa`；作为 Bearer 访问任何业务端点均 401（`decode_token(expected_type="access")` 拒绝）。
6. 否则直接签发 `TokenResponse`（审计 `auth.login`）。

**二次验证（二阶段）`POST /api/v1/auth/login/2fa`**：请求 `{two_factor_token, code}`。

- 限流：20 次/分钟/IP（进入端点即检查），10 次/分钟/(IP, 用户)（token 校验通过、用户确定后检查；超限 429 `RATE_LIMITED`）。
- 校验 token 类型/签名/过期、用户存在且启用、功能开关开启、`tv == user.token_version`、账号未锁定、已启用 2FA、`jti` 未被使用；失败统一 401 `details.reason="invalid_two_factor"`（内部原因 `invalid_token`/`user_missing`/`feature_disabled`/`user_inactive`/`token_revoked`/`locked`/`not_enabled`/`token_replayed` 仅写入审计 `auth.2fa.login` 的 `detail.reason`）。
- `code`：6 位纯数字按 TOTP 校验（HMAC-SHA1、30 秒步长、6 位、允许 ±`security.two_factor.window` 步；只接受 `step > totp_last_used_step` 的时间步，成功后写回 `totp_last_used_step` 防重放）；否则按恢复码校验（去除空白/连字符后大写，`XXXXX-XXXXX` 格式，服务端仅存 HMAC 哈希，比较成功即从 `totp_recovery_hashes` 移除，一次性）。
- 失败：401 `invalid_two_factor`，写审计；失败不消耗 `two_factor_token`（可在有效期内用新验证码重试），但时间步与 `jti` 不可重放。
- 成功：标记 `jti` 已用（防同一挑战 token 二次使用）、清零一阶段失败计数与账号 `failed_login_count`/`locked_until`、更新 `last_login_at`/`last_login_ip`、签发 `TokenResponse`（正常 access/refresh；`token_version` 机制与登出/改密/重置一致）；审计 `auth.2fa.login`（`detail={username, method}`）。

**TOTP 管理端点**（全部要求登录；`setup`/`enable`/`disable`/`regenerate` 受 10 次/分钟/(IP, 用户) 限流，超限 429）：

- `GET /api/v1/auth/2fa/status` → `{enabled, available, setup_pending, recovery_codes_remaining, issuer}`。
- `POST /api/v1/auth/2fa/setup` → `{secret, otpauth_uri, issuer, account, digits, period, algorithm}`；`secret` 为 base32 显示值（仅本次响应），数据库以 `NDR_SECRET_KEY` 派生密钥流 + HMAC 完整性标签加密存储（`tjenc:v1:` 前缀），不可明文回显；重复调用覆盖待确认密钥，不启用。已启用 409 `already_enabled`；功能关闭 409 `two_factor_disabled`。
- `POST /api/v1/auth/2fa/enable` `{code}` → `{enabled:true, recovery_codes:[10 个], recovery_codes_remaining:10, confirmed_at}`；校验待确认密钥的 TOTP；未 setup 409 `setup_required`；验证码错误 400 `invalid_code`。恢复码明文只返回本次，库中仅存 HMAC 哈希。
- `POST /api/v1/auth/2fa/disable` `{password, code}` → `{enabled:false, disabled:true}`；密码与 TOTP 或恢复码双重校验，成功后清空密钥/恢复码/确认时间/最后时间步。未启用 409 `not_enabled`；密码错误 400 `invalid_credentials`；验证码错误 400 `invalid_code`。
- `POST /api/v1/auth/2fa/recovery-codes/regenerate` `{password, code}` → `{recovery_codes:[10 个], recovery_codes_remaining:10}`；旧恢复码全部失效；错误码同 disable。
- `POST /api/v1/users/{id}/2fa/reset`（admin）→ `{ok:true, user_id, username, two_factor_enabled:false}`；清空该用户 2FA 配置；审计 `user.reset_2fa`。
- 审计动作：`auth.2fa.setup`、`auth.2fa.enable`、`auth.2fa.disable`、`auth.2fa.regenerate`、`user.reset_2fa`、`auth.2fa.challenge`、`auth.2fa.login`；`detail` 永不含 TOTP 密钥、恢复码明文、验证码或 token。

**功能开关**：`security.two_factor.enabled=false` 时：登录不再返回挑战（即使已启用 2FA），`setup`/`enable` 返回 409 `two_factor_disabled`，`/auth/login/2fa` 统一 401 `invalid_two_factor`。`security.two_factor.issuer` 用于 `otpauth://totp/<issuer>:<account>?secret=...&issuer=...&algorithm=SHA1&digits=6&period=30`。

**设置键**（同步 §21.2）：`security.login.captcha_enabled=true`、`security.login.captcha_after_failures=3`、`security.two_factor.enabled=true`、`security.two_factor.issuer="溯澜 NDR"`、`security.two_factor.window=1`。

**模型增量**（`users` 表，兼容旧库自动 ALTER，见 `deploy/migrate.py`）：`totp_secret`（加密文本，可空）、`totp_enabled`（bool 默认 false）、`totp_confirmed_at`（时间，可空）、`totp_recovery_hashes`（JSON 哈希数组，可空）、`totp_last_used_step`（int，可空）。

---

## 3. capture（采集、解析、PCAP、Flow/DNS/TLS/文件）

域：capture（t4）｜模型：capture_tasks、pcap_files、flows、dns_records、tls_sessions、recovered_files｜前缀：`/capture`｜读写权限：读 viewer+，写 analyst+（另有注明除外）。

### 3.1 网卡与采集任务

> 正式版（§1.7）：`mode="demo"` 创建/启动返回 403 `DEMO_DISABLED`（`feature="capture_demo_task"`）；无能力时 live 不回退 demo。

**CaptureInterfaceOut**：`{name, alias, mac, is_up, speed_mbps, ipv4_address, is_management, is_loopback, is_virtual, is_capture_candidate, capture_enabled, promiscuous, mode, selected}`。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/capture/interfaces` | viewer+ | 200 `{items:[CaptureInterfaceOut], recommended_interface:"eth1"|null, raw_capture_available:bool, platform:"linux"|"windows"|"other", simulated:bool, note?}`。**默认采集口**：排除管理口、回环、虚拟接口后的第一块物理网口（即第二物理网口）；无则 `recommended_interface=null` 并回退 demo。 |
| GET | `/capture/tasks` | viewer+ | 过滤 `status`、`mode`、`capture? q`（name）；默认 `sort=-created_at`；分页。 |
| POST | `/capture/tasks` | analyst+ | 创建并默认立即启动（`auto_start` 默认 true；`auto_start` 仅请求期生效、不落库）。请求 `{name, interface?, mode:"live"|"replay"|"demo", bpf_filter?, pcap_path? (replay 必填，或使用 pcap_file_id), pcap_file_id?, replay_speed? (0.1–100, 默认 1), packet_limit?, duration_seconds?, config?, auto_start?, restart_policy? ("none"|"on_boot")}` → 201 CaptureTask。`pcap_path` 仅允许 `data/` 内相对路径。**运行形态**：`demo` 始终可用（合成流量，`is_simulated=true`）；`replay` 解析给定 PCAP；`live` 需真实抓包能力（Linux+root/CAP_NET_RAW 或 Windows+Npcap 管理员）。无能力时：`NDR_DEMO_MODE=true` → 自动降级为 demo 模拟运行（`is_simulated=true`，`last_error` 记录降级原因，响应头或字段带提示），否则 409 `UNSUPPORTED_PLATFORM`。**重启策略 `restart_policy`**（T47）：未显式给出时，`live` 且非模拟且 `auto_start=true` → `on_boot`，其余 → `none`；任意显式启动（`create`/`start`/`resume`）成功后置 `on_boot`，`pause`/`stop` 置 `none`。 |
| GET | `/capture/tasks/{id}` | viewer+ | CaptureTask 详情。 |
| PATCH | `/capture/tasks/{id}` | analyst+ | 修改任务（T47）：`{name?, interface?, bpf_filter?, packet_limit?, duration_seconds?, config?, restart_policy?}` → 200 CaptureTask。`pending/running/paused` 中的任务仅允许修改 `restart_policy`，携带其他字段 → 409 `CONFLICT`。`restart_policy` 非法值 / 空名称 / 未知网卡 / 非法 BPF / 非对象 `config` → 422。 |
| POST | `/capture/tasks/{id}/start` | analyst+ | 启动 pending/stopped 任务 → 200 CaptureTask（同上降级规则）；运行中 409。 |
| POST | `/capture/tasks/{id}/pause` | analyst+ | 仅 running → 200。 |
| POST | `/capture/tasks/{id}/resume` | analyst+ | 仅 paused → 200。 |
| POST | `/capture/tasks/{id}/stop` | analyst+ | pending/running/paused → stopped → 200。 |
| DELETE | `/capture/tasks/{id}` | analyst+ | 仅非 running/paused/pending 可删；204。不删除已产出的 PCAP/Flow（保留其 `capture_task_id`）。运行中 409。 |
| POST | `/capture/replay` | analyst+ | 快捷回放：`{pcap_file_id? | pcap_path?, speed?, loop? (默认 false), bpf_filter?, packet_limit?, duration_seconds?, name?}` → 201 CaptureTask（`mode=replay`，自动启动）。文件不存在 → 404 / 409 PCAP_UNAVAILABLE。 |
| GET | `/capture/stats` | viewer+ | `{flows_total, flows_24h, dns_24h, tls_24h, files_total, pcap_files_total, pcap_bytes_total, active_tasks, last_flow_at, last_packet_at?}`。 |

**CaptureTask 响应字段**：模型全部字段（`id, name, interface, mode, status, restart_policy, bpf_filter, pcap_path, replay_speed, packet_limit, duration_seconds, packets_captured, bytes_captured, flows_parsed, alerts_generated, is_simulated, started_at, stopped_at, last_error, config, created_by, created_at, updated_at`）。`restart_policy` 取值 `none`（默认，不自动恢复）或 `on_boot`（服务启动时由采集启动恢复流程恢复实时采集）。**不存在持久化的 `auto_start` 列**。

t21 进度补充：运行中的实时任务在 `GET /capture/tasks`、`GET /capture/tasks/{id}`、采集动作响应及 `GET /health` 的活动任务中，`packets_captured`/`bytes_captured` 取「数据库已提交值」与「本进程写线程已分析但未必已提交的有效值（已分析减去失败丢弃）」的较大者。因此它们可以暂时领先持久值，等写线程提交后收敛且不回退；真正失败的块不计入。t24 起，TLS 密钥的短读与纯内存解码/分析在写线程等待数据库写锁之前完成，并在等锁前立即计入 overlay；等锁与重试只持久化同一份预计算结果，不重复分析或重复计数。t31 起后端仅支持 PostgreSQL，写线程改为对自身 `capture_tasks` 行执行 `SELECT ... FOR UPDATE` 串行化（不再是 SQLite 的库级 `BEGIN IMMEDIATE`），不同任务之间可并发写入。`flows_parsed` 及低层持久字段不在 overlay 范围。只有存在内存写线程（该进程正在运行该 live 任务）时才有 overlay；重启/跨进程以数据库值为准。

**t27 写线程组提交与观测（加性）**：运行中的实时任务最多把 `NDR_CAPTURE_GROUP_CHUNKS`（默认 8，夹取 1–64）个已分析块放进同一个 PostgreSQL 事务提交，每块仍用独立 SAVEPOINT 隔离失败；计数器与 `capture.status` 事件改为每组一次。`GET /capture/tasks/{id}`、`GET /capture/tasks` 与 `GET /health` 的 `components.capture.tasks[]` 在存在内存写线程时新增 `writer` 对象：`{queue_depth, queue_capacity, submitted_chunks, committed_chunks, dropped_chunks, shed_chunks, lock_retries, persist_attempts, groups_committed, group_chunks_avg, group_chunks_limit, commit_ms_avg, commit_ms_max, analyzed_packets, analyzed_bytes, committed_packets, committed_bytes, dropped_packets, dropped_bytes, alive}`；`commit_ms_*` 是含等待写锁与组内全部块的墙钟时间，`shed_chunks` 仍是队列满时按 t18 策略丢弃的最旧块数。`/health` 的 `components.database` 在 t31 起增加 `dialect`/`driver`（如 `postgresql`/`psycopg`）；SQLite 时代的 `components.database.wal` 遥测已随方言移除。`components.event_bus` 保留批量消费统计（`batch_subscribers`/`batches`/`high_water`/`failed`/`last_error`/`queue_capacity`/`max_batch`）。组提交只改变持久化批次，不改变对外字段语义：崩溃时最多丢一组未提交数据；队列满仍会丢最旧块并计数，不是无丢失承诺。详见 `PERFORMANCE.md` §14。

### 3.2 PCAP 库

**PcapFile 响应字段**：模型全部字段（`id, filename, storage_path(脱敏：仅返回 data/ 内相对路径), size_bytes, sha256, packet_count, start_time, end_time, capture_task_id, source, interface, link_type, related_flow_id, related_alert_id, related_incident_id, probe_id, description, created_by, created_at`）。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/capture/pcaps` | viewer+ | 过滤 `source`、`capture_task_id`、`related_alert_id`、`related_incident_id`、`probe_id`、`start`/`end`（按 `created_at`）、`q`（filename）、分页；默认 `sort=-created_at`。 |
| GET | `/capture/pcaps/{id}` | viewer+ | 详情。 |
| POST | `/capture/pcaps` | analyst+ | `multipart/form-data`：`file`（.pcap/.pcapng/.cap）+ 可选 `description`、`interface`。服务端计算 `sha256`、`size_bytes`、`packet_count`、`start_time`、`end_time`、`link_type`，`source=upload` → 201 PcapFile。非法文件 422；超限 413；同 sha256 已存在 → 200 返回已有记录并带 `duplicate:true`（不重复落盘）。 |
| GET | `/capture/pcaps/{id}/download` | viewer+ | 附件下载（`Content-Disposition: attachment; filename="..."`）；文件缺失 409 `PCAP_UNAVAILABLE`；写审计（下载行为）。 |
| DELETE | `/capture/pcaps/{id}` | analyst+ | 若被告警/事件/攻击链节点引用（`related_alert_id`/`related_incident_id` 非空或 evidence 引用）→ 409 `CONFLICT`（`details.references`）；否则删除记录与文件 → 204。 |

### 3.3 Flow / DNS / TLS / 文件

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/capture/flows` | viewer+ | 过滤：`start`/`end`（按 `start_time`；默认最近 24h，最大跨度 90 天，超出 422）、`src_ip`、`dst_ip`、`ip`（源或目的）、`src_port`、`dst_port`、`port`、`protocol`、`app_protocol`、`direction`、`src_asset_id`、`dst_asset_id`、`probe_id`、`capture_task_id`、`has_alert`（bool）、`min_bytes`、`q`（flow_key/ip/域名）、分页；默认 `sort=-start_time`（仅允许 `-start_time,start_time,-bytes_total,-packets_total,-risk_score,-alert_count`）。列表项为 Flow 全字段但 `http` 与 `metadata` 裁剪（≤ 500 字符/或省略），`include_meta=true` 可带完整。 总数采用单次有界计数（`LIMIT 20000+1`，仅投影 `id` 并保留排序；超过上限返回 `20001` 且 `total_is_lower_bound=true`）；计数超过 3 秒预算时列表仍返回 200、`total` 退化为下界 `20001` 并置 `total_is_lower_bound=true`（不返回 5xx）。 |
| GET | `/capture/flows/{id}` | viewer+ | 完整 Flow（含 `http`、`metadata`）。 |
| POST | `/capture/flows` | analyst+ | 手动导入/构造 Flow（仅限 demo/测试用途；`is_simulated` 无此字段时在 `metadata.simulated=true` 标记）→ 201。可选字段 `src_mac`/`dst_mac`（≤17 字符）；可选实现；如实现需遵循字段契约。 |
| GET | `/capture/flows/{id}/pcap` | viewer+ | 导出该 Flow 的 PCAP 切片（等价 `POST /search/pcap/extract {mode:"flow", ref_id}` 后流式返回）；无 PCAP 或无匹配包 → 409 `PCAP_UNAVAILABLE`。 |
| GET | `/capture/dns` | viewer+ | 过滤 `start`/`end`（`query_time`）、`src_ip`、`dst_ip`、`query_name`（子串）、`query_type`、`response_code`、`asset_id`、`threat=true`（`threat_flags` 非空）、`q`（query_name）、分页；默认 `sort=-query_time`。 |
| GET | `/capture/dns/{id}` | viewer+ | 详情。 |
| GET | `/capture/tls` | viewer+ | 过滤 `start`/`end`（`handshake_time`）、`src_ip`、`dst_ip`、`sni`、`ja3`、`ja4`、`cert_sha256`、`self_signed=true`、`expired=true`、`risk=true`（`risk_flags` 非空）、`asset_id`、`q`（sni/ja3/cert），分页；默认 `sort=-handshake_time`。 |
| GET | `/capture/tls/{id}` | viewer+ | 详情。 |
| POST | `/capture/tls/keys/import` | admin | 导入 NSS key-log 以解密 TLS 流量（TLS 解密）。请求：`multipart/form-data` 字段 `file`（或 `keylog`）上传 UTF-8 key-log，或 `text/plain` 原始文本请求体；大小与行数超限返回 413/422（`details` 含字段与原因）。响应 `{imported, updated, duplicates, rejected, total_lines, valid, blank_lines, comment_lines, rejected_lines}`，其中 `rejected_lines` 仅含行号与原因码（`malformed_line`/`unknown_label`/`invalid_client_random`/`invalid_secret`），**绝不返回密钥内容**；写审计 `capture.tls_key.import`。 |
| GET | `/capture/tls/keys` | viewer+ | TLS 解密密钥元数据列表（分页，可按 `label` 精确过滤，默认 `sort=-id`）：`{items:[{id,label,client_random,source,created_by,created_at,last_used_at,updated_at}], total, page, page_size, pages}`，不含 secret。 |
| DELETE | `/capture/tls/keys` | admin | 清空全部 TLS 解密密钥，返回 `{deleted}`；写审计 `capture.tls_key.clear`。 |
| DELETE | `/capture/tls/keys/{key_id}` | admin | 删除单条密钥，成功 204；不存在 404（`TLS 密钥不存在`）；写审计 `capture.tls_key.delete`。 |
| GET | `/capture/files` | viewer+ | 过滤 `start`/`end`（`first_seen`）、`mime_type`、`file_type`、`extension`、`av_verdict`（`unscanned` 视作 `unknown`，与文件扫描判定的未扫描计数一致）、`source_protocol`、`direction`、`sha256`、`md5`、`filename`（子串）、`quarantined`、分页；默认 `sort=-first_seen`。列表不含内容，仅元数据全字段。 |
| GET | `/capture/files/{id}` | viewer+ | RecoveredFile 详情（元数据全字段）。 |
| GET | `/capture/files/{id}/download` | analyst+ 或 admin | 还原文件原样下载：`application/octet-stream` + `Content-Disposition: attachment` + nosniff，**永不内联渲染**；写审计（含 sha256）；文件缺失 409 `FILE_UNAVAILABLE`；viewer 403。前端可提供"仅管理员/分析员可下载"提示。 |

**Flow 响应字段**：模型全部字段，其中 DB 属性 `meta` 在 API 中名为 `metadata`（见 §20）：`{id, flow_key, capture_task_id, probe_id, src_ip, src_port, dst_ip, dst_port, src_mac, dst_mac, protocol, app_protocol, direction, start_time, end_time, duration_ms, packets_fwd, packets_rev, bytes_fwd, bytes_rev, packets_total, bytes_total, src_asset_id, dst_asset_id, src_country, src_city, dst_country, dst_city, tcp_state, pcap_file_id, alert_count, risk_score, http, metadata, created_at}`。`src_mac`/`dst_mac` 为以太网帧的二层地址（小写 `aa:bb:cc:dd:ee:ff`，可空；非 Ethernet 链路类型或旧数据为 `null`）。`direction` 取值：`internal`（私网↔私网）、`inbound`（公网→私网）、`outbound`（私网→公网）、`external`（公网↔公网，旁路镜像/互联网出口常见；v2.0.18 起不再把公网互访归为 `unknown`）、`lateral` 或 `unknown`（缺少 IP 等无法判定）。`app_protocol` 仍可能为 `Unknown`（未识别应用）；前端以「未识别」显示，`direction` 以中文标签显示。
**DnsRecord/TlsSession/RecoveredFile 响应字段**（列表项与详情同构，含全部列；时间字段 ISO-8601 UTC，JSON 列原样返回）：DnsRecord: `{id, flow_id, probe_id, query_time, src_ip, src_port, dst_ip, dst_port, transaction_id, query_name, query_type, query_class, response_code, answers, ttl, response_size, latency_ms, asset_id, threat_flags, created_at}`；TlsSession: `{id, flow_id, probe_id, src_ip, src_port, dst_ip, dst_port, sni, tls_version, cipher_suite, ja3, ja3s, ja4, ja4s, alpn, cert_subject, cert_issuer, cert_sha256, cert_serial, cert_not_before, cert_not_after, cert_is_self_signed, cert_is_expired, handshake_time, client_bytes, server_bytes, packet_length_stats, timing_stats, asset_id, risk_flags, created_at}`；RecoveredFile: `{id, flow_id, probe_id, filename, storage_path, size_bytes, md5, sha1, sha256, mime_type, file_type, extension, source_protocol, direction, source_url, source_ip, dest_ip, quarantined, av_verdict, av_signature, malware_family, first_seen, created_at}`（`storage_path` 仅内部使用，不在响应中暴露；见 §20 脱敏清单）。其中 TlsSession 的 `alpn`、`packet_length_stats`、`timing_stats`、`risk_flags` 为 JSON；DnsRecord 的 `answers`、`threat_flags` 为 JSON；RecoveredFile 的 `source_url` 可能为空。

---

## 4. detection（IDS/AV/应用识别引擎、规则、特征、文件扫描）

域：detection（t5）｜模型：ids_rules、av_signatures、app_signatures、alerts（写）、recovered_files（更新）｜前缀：`/detection`｜读 viewer+；写（规则/应用特征 CRUD、扫描、导入）analyst+；应用特征 CRUD 与 IDS/AV 同权限。

### 4.1 引擎总览与摘要

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/detection/engines` | viewer+ | 200 `{items:[{name, display_name, category:"signature"|"behavior"|"intel"|"sandbox", enabled, status:"ready"|"degraded"|"disabled", description, rules_count?, last_run_at?, notes?}]}`。`name` 取值：`ids`、`av`、`app`、`behavior`、`anomaly`、`intel`、`sandbox`。`ids`/`av`/`app` 的 enabled 来自设置 `detection.engines`（`app` 默认启用，关闭后不做应用识别且不改写 flow.meta）；`behavior`/`anomaly`/`intel`/`sandbox` 为各域探测器/Provider/沙箱的聚合状态（通过各域 service 函数读取，不直接改其表）。 |
| GET | `/detection/engines/{name}` | viewer+ | 单个引擎项（字段同列表项）；未知引擎名 → 404 `NOT_FOUND`。 |
| PATCH | `/detection/engines/{name}` | analyst+ | `{enabled: bool}`；仅允许 `ids`、`av`、`app`（写入设置 `detection.engines`）；其它引擎返回 422（应到 `/analytics/detectors` 或 `/intel/providers` 配置）。200 单条引擎项。 |
| GET | `/detection/summary` | viewer+ | `{ids_rules:{total, enabled, builtin, custom}, av_signatures:{total, enabled, builtin, custom}, app_signatures:{total, enabled, builtin, custom}, engines:[...], files:{total, scanned, malicious, suspicious, clean, unknown, unscanned}, last_scan_at, signature_version:{ids, av, app}}`。应用特征统计来自 `app_signatures`；`signature_version.app` 为当前生效应用特征包版本（设置 `signature.app_version`）。 |

### 4.2 IDS 规则

**IdsRule 响应字段**：`{id, sid, name, description, category, severity, enabled, action, protocol, pattern_type, pattern, match, cve, mitre_tactic, mitre_technique, kill_chain_phase, alert_type, confidence, tags, references, is_builtin, source, version, created_by, created_at, updated_at}`。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/detection/ids-rules` | viewer+ | 过滤 `enabled`、`category`、`severity`、`protocol`、`pattern_type`、`is_builtin`、`source`、`action`、`q`（sid/name/pattern/cve）、分页；默认 `sort=sid`。 |
| POST | `/detection/ids-rules` | analyst+ | `{name, description?, category?, severity, enabled? (默认 true), action? ("alert" 默认), protocol, pattern_type, pattern, match?, cve?, mitre_tactic?, mitre_technique?, kill_chain_phase?, alert_type?, confidence? (0–100, 默认 60), tags?, references?}` → 201。`sid` 自动分配（≥100000，不复用）；`is_builtin=false, source="custom"`。`pattern_type=regex` 必须可编译（422）；`pattern_type=pcre` 不支持 → 422（用 regex）；`pattern_type` ∈ contains/regex/exact/prefix/suffix。`match` 为作用域过滤对象（见下）。 |
| GET | `/detection/ids-rules/{id}` | viewer+ | 详情。 |
| PATCH | `/detection/ids-rules/{id}` | analyst+ | 自定义规则可改除 `sid, is_builtin, source, version` 外全部字段（改内容 `version+1`）；**内置规则仅可改 `enabled`、`severity`、`confidence`**（其它字段出现 → 409 `details.reason="builtin_immutable"`，提示克隆）。200。 |
| DELETE | `/detection/ids-rules/{id}` | analyst+ | 仅自定义规则 → 204；内置 → 409（可 PATCH enabled=false）。 |
| POST | `/detection/ids-rules/import` | analyst+ | `{rules:[{...字段同 POST，不含 sid 或 sid 可空}], mode:"skip"|"upsert" (默认 skip), dry_run? (默认 false)}` → 200 `{total, created, updated, skipped, failed, errors:[{index, field?, message}], dry_run}`。逐条校验，不因单条失败而整体失败；每批 ≤ 2000 条（超出 413/422 按 VALIDATION_ERROR）。导入规则 `is_builtin=false, source="custom"`。 |
| GET | `/detection/ids-rules/export` | viewer+ | `format=json`（默认）→ `{items:[IdsRule...]}` 内容（`Content-Type: application/json`，不强制附件）。过滤同列表。 |
| POST | `/detection/ids-rules/batch-delete` | analyst+ | `{ids:[int] (1–500)}` → 200 `{deleted, deleted_ids, missing_ids, skipped}`；内置规则 `skipped`（`builtin_immutable`），仅删自定义规则，写审计。 |

**`match` 作用域**（JSON 对象，可选）：`{app_protocol?: string[] (如 ["http"]), direction?:"request"|"response"|"both", methods?: string[], path?: string (子串), host?: string, status_codes?: int[], content_types?: string[], user_agents?: string[], headers?: {name: value}, dst_ports?: int[], src_ports?: int[], dns_qtypes?: string[], file_types?: string[], flow_direction?: "internal"|"inbound"|"outbound"|"lateral"|"external", buffers?: string[] (仅匹配这些扫描上下文；如 ["http.user_agent"]，v2.0.18 加性)}。字段可省略；空对象/缺省表示适用于该 `protocol` 的全部解析内容。未知键 → 422。

**检测语义（供实现与测试对齐）**：`protocol` ∈ http/dns/tls/generic/any；`http` 匹配 HTTP 方法+URL+查询串+头+体（按 `match.direction`，默认 both；若规则给出 `match.buffers` 则只匹配列出的缓冲区）；`dns` 匹配查询名（小写、去尾点）；`tls` 匹配 SNI/证书主题/颁发者/JA3；`generic` 匹配流元数据综合文本（含载荷可见字符串，截断 4KB）；`any` 同 generic+TLS+DNS。`pattern` 对 UTF-8 文本做匹配（`contains` 不区分大小写可配 `match.case_sensitive` 默认不区分；`exact` 全串相等）。命中生成 Alert：`source="ids", engine="ids", rule_id=str(id), rule_sid=sid, alert_type=规则.alert_type 或 category 或 "ids_match", severity/confidence/MITRE/kill_chain_phase 取自规则, evidence={rule_sid, rule_name, matched_field, matched_value(截断500), sid, category, protocol, ...}`；去重键 `dedup_key = "ids:{sid}:{src_ip}->{dst_ip}:{flow_or_window}"`（窗口 `detection.dedup_window_seconds`，命中已有未关闭同类告警则 `hit_count+1, last_seen=now`，不重复新建）。

### 4.3 AV 特征与文件扫描

**AvSignature 响应字段**：`{id, signature_id, name, description, malware_family, severity, enabled, match_type, pattern, pattern_encoding, offset, case_sensitive, min_file_size, max_file_size, file_types, alert_type, confidence, tags, is_builtin, source, version, created_by, created_at, updated_at}`。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/detection/av-signatures` | viewer+ | 过滤 `enabled`、`match_type`、`malware_family`、`is_builtin`、`source`、`q`（signature_id/name/pattern/malware_family）、分页；默认 `sort=signature_id`。 |
| POST | `/detection/av-signatures` | analyst+ | `{name, description?, malware_family?, severity, enabled? (默认 true), match_type, pattern, pattern_encoding? ("hex"|"ascii"|"base64", 默认 ascii), offset? (整数字节偏移或 null), case_sensitive? (默认 false), min_file_size?, max_file_size?, file_types?, alert_type? (默认 "malware"), confidence? (默认 80), tags?}` → 201。`signature_id` 自动分配（≥100000）。校验：`hash_md5` 要求 32 位十六进制、`hash_sha1` 40 位、`hash_sha256` 64 位；`byte_pattern` 要求可解析 hex（允许空格，长度≤4096）；`heuristic` 的 `pattern` 为内置启发式名（如 `elf_upx`、`pe_packed`、`script_obfuscated`、`double_extension`、`high_entropy`、`embedded_exe`，未知 422）；`string` 为文本子串（≤512 字节）。违规 422。 |
| GET | `/detection/av-signatures/{id}` | viewer+ | 详情。 |
| PATCH | `/detection/av-signatures/{id}` | analyst+ | 自定义全部可改（除 `signature_id, is_builtin, source, version`）；内置仅 `enabled, severity, confidence`。 |
| DELETE | `/detection/av-signatures/{id}` | analyst+ | 仅自定义 → 204；内置 409。 |
| POST | `/detection/av-signatures/import` | analyst+ | 同 IDS import 语义：`{rules:[...], mode, dry_run}` → `{total, created, updated, skipped, failed, errors, dry_run}`，≤2000 条。 |
| GET | `/detection/av-signatures/export` | viewer+ | `format=json` → `{items:[...]}`。 |
| POST | `/detection/av-signatures/batch-delete` | analyst+ | `{ids:[int] (1–500)}` → 200 `{deleted, deleted_ids, missing_ids, skipped}`；内置特征跳过，写审计。 |
| POST | `/detection/files/{file_id}/scan` | analyst+ | 对还原文件执行 AV 扫描（静态，不执行样本）。200 `{file_id, filename, sha256, verdict:"clean"|"malicious"|"suspicious"|"unknown", av_verdict, matched:[{signature_id, name, malware_family, severity, match_type, evidence}], alerts_created:[{id, alert_title?}]或 count?, scanned_at}`。命中则更新 `recovered_files.av_verdict/av_signature/malware_family`，生成/更新 Alert（`source="av", engine="av", av_signature_id, alert_type="malware", dedup_key="av:{signature_id}:{file_sha256}"`）。文件记录不存在 404；磁盘缺失 409 `FILE_UNAVAILABLE`。 |
| POST | `/detection/rescan` | analyst+ | `{scope:"all"|"unscanned"|"since", since?, limit? (默认 500，最大 5000), file_ids?: int[]}` → 200 `{scanned, alerts_created, updated, skipped, failed, duration_ms}`。仅静态扫描。 |

文件扫描匹配语义：`hash_*` 比较文件哈希；`byte_pattern` 在 `offset` 指定位置（若给出）或全文件搜索字节序列（文件 >50MB 只扫描前 10MB + 尾部 2MB 并标注 `truncated_scan:true` 于证据）；`string` 子串匹配（按 `case_sensitive`）；`heuristic` 为内置启发式规则；`min_file_size/max_file_size/file_types` 先过滤。多命中取最高严重度；置信度与严重度写入 Alert，`evidence={file_id, filename, sha256, signature_id, match_type, offset, matched_hex/truncated}`。无命中 → verdict 保持/置 `clean`（若之前 unknown）且不生成告警。

### 4.4 应用特征与流量应用识别

**AppSignature 响应字段**：`{id, app_id, name, description, category, protocol, severity, enabled, confidence, match, tags, is_builtin, source, version, created_by, created_at, updated_at}`。`app_id` 为稳定标识（不是行主键，路由 `{id}` 用整数行主键）；`match` 是 JSON 识别条件；`severity` ∈ `info/low/medium/high/critical`；`confidence` 为 0–100（默认 80）；`category` 默认 `generic`；`protocol` 默认 `any`。内置特征 `is_builtin=true, source=builtin`，自定义特征 `is_builtin=false, source=custom`。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/detection/app-signatures` | viewer+ | 过滤 `enabled`、`protocol`、`category`、`severity`、`is_builtin`、`source`、`q`（app_id/name/description/category/protocol/match 文本）、排序与分页；默认 `sort=app_id`；`{items:[AppSignature...], total, page, page_size, pages}`。 |
| POST | `/detection/app-signatures` | analyst+ | 创建自定义应用特征；`{name, description?, category?, protocol?, severity, enabled?, confidence?, tags?, match, app_id?}` → 201。`name/severity/match` 必填；未知字段或系统字段（`id, is_builtin, source, version, created_by, created_at, updated_at`）→ 422；`app_id` 不传时自动分配 `app-<递增数字>`（不复用），重复 → 409 `details.reason=app_id_exists`；写入 `version=1, is_builtin=false, source=custom, created_by=当前用户`；审计 `detection.app_signature.create`。 |
| GET | `/detection/app-signatures/{id}` | viewer+ | 单条详情；不存在 404 `应用特征不存在`（`details.app_signature_pk`）。 |
| PATCH | `/detection/app-signatures/{id}` | analyst+ | 自定义可改除系统字段外的支持字段；合并后重新规范化，内容变化 `version+1`，仅 `enabled/severity/confidence` 变化不升级；**内置仅允许 `enabled`、`severity`、`confidence`**，改动其它字段 → 409 `details.reason=builtin_immutable`；未知字段/非法值 → 422；审计 `detection.app_signature.update`。 |
| DELETE | `/detection/app-signatures/{id}` | analyst+ | 自定义 → 204；内置 → 409 `details.reason=builtin_immutable`（可 PATCH `enabled=false`）；审计 `detection.app_signature.delete`。 |
| POST | `/detection/app-signatures/import` | analyst+ | `{rules:[{AppSignature 可写字段...}], mode:"skip"|"upsert"（默认 skip）, dry_run?: bool}`，每批 ≤2000 条 → 200 `{total, created, updated, skipped, failed, errors:[{index, field?, message}], dry_run}`。逐条校验，不因单条失败中止整批；新 `app_id` 自动分配并创建自定义特征；已有自定义按 skip 跳过或 upsert 更新（内容变化 `version+1`）；命中已有内置 `app_id` → 该条失败，内置不允许通过导入覆盖；`dry_run=true` 不写库。非 dry-run 写审计 `detection.app_signature.import`。 |
| GET | `/detection/app-signatures/export` | viewer+ | `format=json`（仅支持）→ `{items:[AppSignature...], total}`；过滤参数同列表；这是检测规则的 JSON 导出，离线特征包格式见 §5.3。 |
| POST | `/detection/app-signatures/batch-delete` | analyst+ | `{ids:[int] (1–500)}` → 200 `{deleted, deleted_ids, missing_ids, skipped}`；内置特征跳过，写审计。 |

**`match` 条件**（对象，至少一个非端口条件）：`{protocols?: string[], http_hosts?: string[], http_host_suffixes?: string[], http_user_agent_contains?: string[], http_server_contains?: string[], tls_sni?: string[], tls_sni_suffixes?: string[], tls_ja3?: string[], dns_domains?: string[], dns_suffixes?: string[], dst_ports?: int[]}`。未知键 → 422。同一键的数组为 OR，不同键之间为 AND；所有条件针对**已采集的流量元数据**（不是包载荷）。

- `protocols` 可取值 `http/tls/dns/ssh/smtp/ftp/ftp-data/smb/modbus/mqtt/icmp`（不接受 `any`；≤8 项，小写去重）。`protocol` 是签名展示标签，可为 `any`；非 `any` 时与 `match.protocols` 保持一致或自动补入，`any` 且声明了 `protocols` 时标签取首项。`match.protocols` 为空表示不限定协议。
- `http_hosts` / `tls_sni` / `dns_domains` 为精确匹配（小写、去尾点的规范化集合交集）；`http_host_suffixes` / `tls_sni_suffixes` / `dns_suffixes` 在域名标签边界匹配（等于后缀或为其子域，自动规范化 `.` 与前导点）。`http_user_agent_contains` / `http_server_contains` 为不区分大小写的子串（≤100 项、每项≤512 字符）；`tls_ja3` 为 32 位十六进制 MD5（≤100 项，与采集到的 JA3/JA3S 小写精确匹配）。主机/SNI/DNS 仅接受字母数字、`.`、`_`、`-`。
- `dst_ports` 为仅作弱辅助的端口条件（1–65535、去重），权重为 0；**空 `match`、只有 `dst_ports`、或无法形成协议/主机/UA/Server/SNI/JA3/DNS 证据的条件不合法（422）**。未知协议/空 UA 串/非法后缀不会被猜测放宽。
- `app_id` 为 `[A-Za-z0-9][A-Za-z0-9_.:-]*`、≤64 字符；包内必填且全包唯一。`normalize_app_signature` 与包校验共享同一套规则。

**真实识别接入与范围**：`detection/app_engine.py` 只读取 flow 元数据（`flow.app_protocol`、`flow.http` 的 host/user_agent/server/exchanges、`flow.meta.http/tls/dns` 的 host/SNI/JA3/qnames 等及协议标记、`meta.tls.ja3/ja3s`、`meta.dns.qnames/domains`），并结合本 flow 的 `dns_records`（`query_name/qname/domain`）与 `tls_sessions`（`sni/ja3/ja3s`）构造 `AppContext`；`detection/service.py:identify_apps` 加载**启用**的 `AppSignature`，使用 `app_engine.scan_rules` 匹配并将结果写入 `flow.meta.app_identification`（只复制原 meta 后写入，不改其它字段）。该 JSON 包含 `{engine:"app", status:"matched"|"no_match"|"disabled", signature_version, identified_at, rules_count, matched_count, primary, matches:[{app_id,name,category,protocol,severity,confidence,tags,evidence,score}], observed:{protocols,dst_ports}}`；多个规则命中全部保存，`primary` 为按评分/置信度/app_id 排序的第一条，`evidence` 仅记录实际命中的键与值。

- 触发时机：`orchestrator._handle_flow_event` 在 `flow.created` 事件中先运行 IDS，再独立事务调用 `identify_apps` 并提交；应用识别异常回滚不会撤销已提交的 IDS 结果。单独的 `dns.created`/`tls.created` 事件不重复触发识别。
- **不是告警**：不创建/更新 `alerts`，不修改 `risk_score`、`alert_count`，不写审计；是 flow 上的应用识别注释。是否开启由设置 `detection.engines.app` 控制（默认 true）；关闭时返回 `status="disabled"` 且不改写已有 meta；禁用某条 AppSignature 等同于不参与匹配；全部未命中为 `no_match`。
- **不追溯**：仅处理新进入的 `flow.created`；已有流量不会回填，启停/修改/升级特征后不会自动重算历史 flow。未提供单独 HTTP 重算接口；需要时由采集/检测调用同一 service。
- **覆盖边界**：仅元数据证据匹配，不做载荷 DPI/深度包解析/行为识别/云服务可信认证；不读取 HTTP 方法路径、请求体、证书、数据库协议内部等未提供字段。HTTP UA/Server、TLS SNI、app_protocol 可被伪造或由端口/解析器启发式推断；JA3 是客户端配置线索、可变化/伪造，不能证明对端身份。仅依据采集器实际提供的字段，无法识别的加密负载不会强行归类。内置 93 条是 22 个 category 的应用/协议/服务指纹（含通用协议与云/CDN/客户端等），不是 93 个互异商业应用的完整目录。

---

## 5. signatures（特征库与升级）

域：signatures（t5）｜模型：signature_packages、upgrade_sources、upgrade_history、ids_rules、av_signatures、app_signatures｜前缀：`/signatures`｜读 viewer+；写/激活/回滚/升级源 admin。应用特征库与 IDS/AV 共用包、升级源、历史与自动升级调度。

### 5.1 状态与包管理

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/signatures/status` | viewer+ | `{ids:{version, package_id?, rule_count, activated_at}, av:{version, package_id?, rule_count, activated_at}, app:{version, package_id?, rule_count, activated_at}, active_packages:[SignaturePackage...], sources:[{id, name, kind, enabled, auto_update, interval_minutes, last_status, last_checked_at, last_error, next_check, due, is_builtin, builtin_key, source_kind, target_kind, display_name, adapter}], builtin:{ips,av,app}, auto_enabled, interval_minutes, next_check, next_check_source_id, last_check, last_source_check, running_upgrade, source_count, enabled_source_count, auto_source_count, builtin_source_count, custom_source_count, auto_upgrade:{...}, source_templates:[...]}`（全部为加性字段；内置升级源元数据见 §5.2 说明）。`builtin[app]` 含应用内置库版本/条数/可用状态。 |
| GET | `/signatures/packages` | viewer+ | 过滤 `kind`（ips/av/app）、`status`、`source`，分页；默认 `sort=-created_at`。 |
| GET | `/signatures/packages/{id}` | viewer+ | 详情（含 `manifest`）。 |
| POST | `/signatures/packages/import` | admin | 离线导入：`multipart/form-data`：`file`（特征包，JSON 格式见 §5.3）+ 可选 `kind`（缺省按 manifest 推断）。校验格式与内部 sha256；通过 → 201 SignaturePackage（`source="offline_import", status="inactive"`，等待激活）；格式非法 422 `SIGNATURE_INVALID`；校验和字段不符 422 `CHECKSUM_MISMATCH`；同 `kind+version` 且 status=active → 409 `CONFLICT`。 |
| GET | `/signatures/packages/{id}/export` | viewer+ | 下载包文件（附件，同导入格式）；文件缺失 409 `FILE_UNAVAILABLE`；写审计。 |
| POST | `/signatures/packages/{id}/activate` | admin | 激活（仅 inactive）：校验文件 sha256 与 manifest → 将包内规则 upsert 到 `ids_rules/av_signatures/app_signatures`（内置/升级来源规则按 `sid`/`signature_id`/`app_id` 更新；自定义规则保留；包内移除的内置规则只禁用不删除），置该 kind 旧 active 包为 `inactive`，本包 `status="active", activated_at=now`；发布 `signature.updated`。200 `{package, ids_version, av_version, app_version}`。校验失败 422 `SIGNATURE_INVALID`（包置 corrupt，不改变当前 active）。已是 active → 409。 |
| POST | `/signatures/packages/{id}/rollback` | admin | 回滚到该 kind 上一个 active/已被替换的可用包（按 `activated_at` 取最近一个非当前 active 的可用包）；原包置 `rolled_back`，目标包置 `active`，恢复其规则（含 `app_signatures`）；发布 `signature.updated`。无可用目标 409 `CONFLICT`。200 `{package, ids_version, av_version, app_version, rolled_back_package_id}`。 |
| DELETE | `/signatures/packages/{id}` | admin | 仅非 active 且未被回滚历史引用的包，删除记录与文件 → 204；active → 409。 |

### 5.2 升级源与升级执行

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/signatures/upgrade-sources` | viewer+ | 列表（`auth_token` 永不回显，仅返回 `has_auth_token:bool`）；分页。 |
| POST | `/signatures/upgrade-sources` | admin | `{name, kind:"ips"|"av"|"app"|"all", url, mirror_url?, enabled? (默认 true), auto_update? (默认 true), interval_minutes? (60–10080，缺省取设置 `upgrade.interval_minutes`), auth_type? ("none"|"bearer"|"basic"|"header", 默认 none), auth_token?, proxy?, verify_tls? (默认 true, 建议强制 true)}` → 201。`url/mirror_url` 必须 https（若 `upgrade.allow_http=true` 或 NDR_DEMO_MODE 允许 http 并给出警告）；非法 URL 422。`url/mirror_url` 不得等于内置升级源 URL（见下），否则 409 `details.reason="builtin_url_reserved"`。出站安全（T32）：所有升级源 URL（保存时与每次下载/探测前）经统一出站守卫校验——元数据地址/链路本地/保留地址**永远拒绝**；私网与回环地址仅在 `upgrade.allow_http=true` 或演示模式下允许（用于内网镜像/演示），否则 422 `details.reason="ssrf_blocked"`；升级下载使用禁止重定向的 opener（3xx 视为失败）。 |
| GET/PATCH/DELETE | `/signatures/upgrade-sources/{id}` | admin | 同字段；`auth_token` 省略=不变、`""`=清除；`enabled=false` 即停用。DELETE：有 running 升级历史时 409，否则 204。**内置升级源保护（T68）**：内置源仅允许 PATCH `enabled/auto_update/interval_minutes`，若提交的 `name/kind/url/mirror_url/auth_type/auth_token/proxy/verify_tls` 有实际变化 → 409 `details.reason="builtin_source_immutable"`（`details.fields`），未变化字段忽略；DELETE 内置源 → 409 `details.reason="builtin_source_immutable"`（`details.builtin_key`）。自定义源改 URL 命中内置 URL 同样 409 `builtin_url_reserved`。 |
| POST | `/signatures/upgrade-sources/builtin/restore` | admin | 幂等补建 3 个内置升级源（ET Open / URLhaus / abuse.ch SSLBL JA3 应用特征增强；已存在的按 URL 跳过，删除内置源后由本端点或服务重启恢复），写审计 `signatures.source.seed_builtin`；200 `{seeded, existing, skipped, reason, sources:[...]}`。 |
| POST | `/signatures/upgrade-sources/{id}/test` | admin | 探测源可用性：200 `{ok, status:"ok"|"failed", http_status?, latency_ms, message, kind, checked_at}`，更新 `last_checked_at/last_status/last_error`；失败不返回 5xx。普通源：2xx 且响应为合法特征包或含 `packages` 的升级清单才 `ok=true`。内置适配器源（`adapter=et_open|urlhaus_domains|abusech_ja3`）：实际下载并内存转换/校验，2xx 且转换后规则数 >0 才 `ok=true`，响应追加 `adapter, rules_count, version, sha256, summary, sample, is_builtin`。 |
| POST | `/signatures/upgrade/run` | admin | `{kind?:"ips"|"av"|"app"|"all" (默认 all), source_id?}` → 202 `{history_id, status:"running", kind, source_id, started_at}`。按 kind/源执行 检查→下载→校验 sha256→激活（失败保留当前 active 并记录）。内置适配器源在内存中转换真实 feed 为确定性特征包（同 feed 生成同版本/同 SHA256），激活后 active 包 `source="upgrade"`；`abusech_ja3` 的 app 包保留全部内置应用指纹并附加 JA3 黑名单指纹（合计 ≤2000 条）；feed 未变时第二次升级为成功空操作（历史 `status=success`、`detail.applied=[]`、`detail.steps` 含 `step=skip, reason=already_current`）。同时最多一个运行中的升级任务（重复请求 409 `details.reason="upgrade_in_progress"`）；无可用源 422 `details.reason="no_upgrade_source"`。 |
| GET | `/signatures/upgrade/summary` | viewer+ | 升级状态汇总 `{upgrade_summary:{ok, status:"ready"|"running"|"no_sources", can_upgrade, reason, message, auto_enabled, interval_minutes, next_check, next_check_source_id, last_check, last_source_check, running_upgrade, source_count, enabled_source_count, auto_source_count, sources, builtin:{ips, av, app}}}`（不发起外部请求）。 |
| POST | `/signatures/upgrade/check` | admin | 检查源：可选 `{source_id?}`（缺省检查全部升级源，含内置源），逐个探测更新源状态；内置适配器源会实际下载并转换校验（不激活）；200 `{ok, status:"ok"|"partial"|"failed"|"no_sources", reason, message, source_count, checked_at, sources:[{source_id, name, kind, enabled, ...probe, is_builtin, ...}]}`；无可用源/全部失败仍返回 200（`ok=false`），写审计 `signatures.upgrade.check`。 |
| POST | `/signatures/builtin/{kind}/restore` | admin | 恢复内置特征库：`kind` ∈ `ips`（内置 IDS 规则）、`av`（内置 AV 特征）或 `app`（内置应用特征），其它值 422；重新启用内置规则/特征并写入设置当前版本，200 `{kind, package, ids_version, av_version, app_version, already_active, builtin}`；写审计 `signatures.builtin.restore`。 |
| GET | `/signatures/upgrade-history` | viewer+ | 过滤 `kind`（含 `app`）、`status`、`source_id`、`action`、`start`/`end`、分页；默认 `sort=-started_at`。 |
| GET | `/signatures/upgrade-history/{id}` | viewer+ | 详情（含 `detail` JSON）。 |

### 5.3 离线包格式（JSON，`Content-Type: application/json`）

```json
{
  "format": "sulan-signature-package",
  "format_version": 1,
  "kind": "ips",
  "version": "2026.12.14",
  "description": "可选说明",
  "created_at": "2026-12-14T00:00:00Z",
  "rules": [
    { "sid": 100001, "name": "SQLi UNION SELECT", "enabled": true, "severity": "high",
      "category": "web_attack", "protocol": "http", "pattern_type": "regex",
      "pattern": "(?i)union\\s+select", "action": "alert", "alert_type": "sql_injection",
      "mitre_tactic": "TA0001", "kill_chain_phase": "initial_access", "confidence": 70 }
  ],
  "checksum_sha256": "<sha256 of canonical JSON of rules array>"
}
```

- `kind="ips"` 时 `rules` 为 IdsRule 字段（`sid`、`name`、`severity`、`protocol`、`pattern_type`、`pattern` 必填）；`kind="av"` 时 `rules` 为 AvSignature 字段（`signature_id`、`name`、`severity`、`match_type`、`pattern` 必填）；`kind="app"` 时 `rules` 为 AppSignature 字段（`app_id`、`name`、`severity`、`match` 必填，`protocol` 缺省 `any`、`category` 缺省 `generic`、`enabled` 缺省 true、`confidence` 缺省 80；`match` 规则同 §4.4，包内 `app_id` 不得重复）。`protocol` 是展示标签，真实协议限制写 `match.protocols`；`app_id` 只能匹配 `[A-Za-z0-9][A-Za-z0-9_.:-]*`。包内每条经 `normalize_app_signature(require_app_id=True)` 校验。
- `checksum_sha256`（包文件内）= sha256( UTF-8( JSON.stringify(rules, 键按字典序、无多余空白) ) )；导入/激活时必须校验，服务端以同样规范化方式计算（`json.dumps(rules, sort_keys=True, separators=(",",":"), ensure_ascii=False)`）。同时 `SignaturePackage.checksum_sha256` 记录包文件的 sha256 用于升级下载校验。三类 kind 使用同一规则数组 checksum 算法，`kind` 必须为 `ips/av/app` 之一且与包内容一致。
- 激活语义：内置包与升级包 `source="builtin"|"upgrade"`；activate 时对包内规则按 `sid/signature_id/app_id` 分别 upsert 到 `ids_rules`/`av_signatures`/`app_signatures`，新规则 `is_builtin=true`。旧的 active 包中但新包不存在的规则 → `enabled=false`（不删除，保留自定义覆盖）。自定义规则（`is_builtin=false`）永不被包覆盖；应用包激活不影响 ids/av（反之亦然）。回滚按同 kind 恢复对应规则表及版本设置。
- 内置特征库（`source="builtin"`）随代码发布，首次启动或当前无 active 包时自动导入激活，版本如 `1.0.0-builtin`；应用内置库为 `1.0.0-builtin`、93 条规则（`app_builtin.json`，`app-0001`…`app-0093`）。升级后的版本写入设置 `signature.ids_version`/`signature.av_version`/`signature.app_version`。`app` 的官方内置升级源为 abuse.ch SSLBL JA3 黑名单（`https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv`，`adapter=abusech_ja3`，混合包=内置 93 条+JA3 指纹），属于补充恶意 TLS 指纹源、上游内容最后更新 2021-08-03，不等同完整最新应用目录；实际下载/转换成功才升级，否则保留旧版并记录失败。

---

## 6. analytics（行为/异常检测器与基线）

域：analytics（t6）｜相关模型：flows/dns_records/tls_sessions、alerts、assets｜前缀：`/analytics`｜读 viewer+；写与运行 analyst+。

### 6.1 检测器注册表

内置检测器共 13 个（`name` 稳定，`display_name` 可本地化；实现可新增但不得改名）。其中前 10 个为 v1.0 初始清单，`icmp_tunnel`/`tor_anonymizer`/`tls_anomaly` 由 t6 追加（见 docs/CONTRACT_CHANGES.md）：

| name | category | display_name | 说明/默认触发 |
|---|---|---|---|
| `port_scan` | anomaly | 端口扫描 | 同一源 IP 在窗口内访问 ≥N 个不同 dst 端口（默认阈值窗口 60s、端口数 20）→ 告警 `alert_type="port_scan"`；MITRE T1046。 |
| `host_sweep` | anomaly | 主机探测 | 同一源 IP 在窗口内访问 ≥N 个不同 dst IP（默认 60s、30）→ `host_sweep`；T1018。 |
| `brute_force` | behavior | 暴力破解 | 对同一目的服务的失败/短连接尝试 ≥N 次（默认 60s、15；如 22/3389/445/1433/3306/6379/80/443）→ `brute_force`；T1110。 |
| `dns_tunnel` | behavior | DNS 隧道 | 长查询名/高熵子域/TXT 异常/高频查询（默认 5min、同域名 ≥30 次或平均标签长度 ≥40）→ `dns_tunnel`；T1071.004。 |
| `dga_domain` | behavior | DGA 域名 | 命中 DGA 启发式（高熵、无意义长标签、罕见 TLD 组合）→ `dga_domain`；T1568.002。 |
| `c2_beacon` | behavior | C2 心跳 | 周期性等间隔外联（方差小、次数 ≥N、间隔 30s–1h）→ `c2_beacon`；T1071。 |
| `data_exfiltration` | behavior | 数据外传 | 内网主机向外部目的上传量/小包高频/非工作时段异常（默认 5min、≥10MB 上行或基线 3σ）→ `data_exfiltration`；T1041。 |
| `traffic_anomaly` | anomaly | 流量异常 | 带宽/包量/连接数显著偏离基线（z-score，默认窗口 5min、阈值 3.0）→ `traffic_anomaly`。 |
| `lateral_movement` | behavior | 横向移动 | 内网跨资产访问异常（如 SMB/WinRM/RDP/SSH 到多主机、管理端口扫描）→ `lateral_movement`；T1021。 |
| `long_connection` | anomaly | 长连接/隐匿会话 | 持续时间超阈值或低频长连接（默认 ≥1h）→ `long_connection`。 |
| `icmp_tunnel` | behavior | ICMP 隧道 | ICMP/ICMPv6 载荷长度异常、载荷高熵与高频 ICMP 会话（默认窗口 300s、≥10 会话、平均载荷 ≥256B、香农熵 ≥6.5，或高频基线 500）→ `icmp_tunnel`；T1572。 |
| `tor_anonymizer` | behavior | Tor/匿名代理 | Tor 出口节点通信、Tor 常用端口（9001/9030/9050/9051/9150）、`.onion` 域名与匿名代理证书/JA3 线索 → `tor_anonymizer`；T1090.003。 |
| `tls_anomaly` | anomaly | SSL/TLS 异常 | 自签名/过期/域名不匹配证书、弱 TLS 版本/弱加密套件与可疑 JA3 指纹评分（默认 `min_score=40`）→ `tls_anomaly`；T1573。 |

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/analytics/detectors` | viewer+ | 200 `{items:[{name, display_name, category, description, enabled, config, config_schema, defaults, last_run_at, last_alert_at, alerts_24h, builtin:true}], engine_enabled?: bool}`。`config_schema`：JSON Schema 子集（`type, properties{type,minimum,maximum,default,description,enum}, required`），供前端自动渲染表单。`enabled/config` 存于设置 `analytics.detectors`（`{ "<name>": {"enabled": bool, "config": {...}} }`）或系统设置等价存储（t6 实现），默认全部 enabled=true、config=defaults。 |
| GET | `/analytics/detectors/{name}` | viewer+ | 单个检测器（含 schema/defaults）。未知 name 404。 |
| PATCH | `/analytics/detectors/{name}` | analyst+ | `{enabled?, config?}`；`config` 按 schema 校验并合并（只传需改的键）→ 200 检测器项。未知键/类型错误 422。 |
| POST | `/analytics/detectors/{name}/run` | analyst+ | `{start?, end?, limit? (默认 5000，最大 50000)}`（默认最近 1 小时）→ 200 `{detector, scanned, alerts_created, alerts_updated?, duration_ms, started_at, finished_at, window:{start, end}}`。同步执行，超时上限 20s（超时返回 200 且 `truncated:true`，已处理部分生效）。 |
| POST | `/analytics/run` | analyst+ | 运行全部已启用检测器：`{start?, end?, names?: string[]}` → 200 `{results:[{detector, scanned, alerts_created, duration_ms, error?}], alerts_created, duration_ms}`。单个检测器失败不影响其它（error 记录）。 |
| GET | `/analytics/behavior/baselines` | viewer+ | 计算型（不落库）：`asset_id?`、`metric` ∈ `bytes`|`packets`|`flows`|`connections`（默认三选：不传返回各 metric 概览）+ `window_days`（1–30，默认 7）+ 分页 → items `{asset_id, ip, hostname?, metric, period:"hour_of_day"|"day", bucket: 0-23|0-6, mean, stddev, p95, samples, updated_at}`；同时返回顶层 `{items, total, page, page_size, pages, window_days, computed_at, degraded?:bool}`。数据不足的资产省略或 `samples` 如实标注。 |
| GET | `/analytics/stats` | viewer+ | `{detectors:{total, enabled}, alerts_24h_by_detector:[{engine:"behavior"|"anomaly", detector, count}], last_run_at, last_alert_at}`。 |

**告警字段约定**：所有行为/异常检测告警 `source="behavior"|"anomaly"`，`engine="behavior"|"anomaly"`，`alert_type` 为检测器相关名（上表或可读变体，稳定），`evidence={detector, params?, observed, threshold, window:{start,end}, sample:[...≤10]}`，`dedup_key="<detector>:{entity_type}:{entity}:{bucket}"`（entity 如 `src_ip`/`asset_id`/`domain`，bucket 按检测器窗口对齐）——同键未关闭告警 `hit_count+1, last_seen=now`。严重度按检测器默认 + 观测值升级（如扫描端口数/外传字节数分档），`confidence` 0–100。

---

## 7. intel（IOC、情报查询、Provider、沙箱）

域：intel（t6）｜模型：iocs、intel_providers、intel_cache、intel_queries、sandbox_submissions、ioc_sources（t79）｜前缀：`/intel`｜读 viewer+；IOC 写/导入/沙箱提交 analyst+；Provider 与 IOC 订阅源配置/同步 admin。

### 7.1 IOC 库

**Ioc 响应字段**：`{id, ioc_type, value, normalized_value, threat_type, threat_level, confidence, source, source_ref, description, tags, tlp, first_seen, last_seen, expires_at, is_active, hit_count, last_hit_at, created_by, created_at, updated_at}`。`normalized_value` 规则：ip → 规范压缩 IPv4/IPv6 小写；domain → 小写去尾点；url → scheme/host 小写、去默认端口（:80/:443）；hash → 小写；ja3 → 小写；email → 小写。`threat_level` ∈ `malicious|suspicious|benign|unknown`（默认 `malicious`）；`ioc_type` ∈ ip/domain/url/md5/sha1/sha256/ja3/email。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/intel/iocs` | viewer+ | 过滤 `ioc_type`、`threat_type`、`threat_level`、`source`、`is_active`、`tag`、`expired`（true/false）、`start`/`end`（按 `created_at`）、`q`（value/normalized_value/threat_type/description）、分页；默认 `sort=-created_at`。 |
| POST | `/intel/iocs` | analyst+ | `{ioc_type, value, threat_type?, threat_level? ("malicious"), confidence? (0–100, 默认 80), source? ("manual"), source_ref?, description?, tags?, tlp? ("amber"), first_seen?, last_seen?, expires_at?}` → 201。`value` 按 ioc_type 做格式校验（非法 IP/域名/哈希长度/URL → 422）。同 `(ioc_type, normalized_value)` 已存在 → 409 `details.existing_id`。 |
| GET | `/intel/iocs/{id}` | viewer+ | 详情。 |
| PATCH | `/intel/iocs/{id}` | analyst+ | 可改 `threat_type, threat_level, confidence, description, tags, tlp, expires_at, is_active, source_ref`（`ioc_type/value` 不可改）。200。 |
| DELETE | `/intel/iocs/{id}` | analyst+ | 204。 |
| POST | `/intel/iocs/import` | analyst+ | `{format:"csv"|"json"|"txt", content: string, mode:"skip"|"upsert" (默认 skip), source? ("import"), source_ref?}` → 200 `{total, created, updated, skipped, failed, errors:[{line, message}], dry_run?}`。`content` ≤ 2MB（超出 413 `details.limit="2MB"`）、条目 ≤ 20000。**格式**：`json` = `[{ioc_type, value, threat_type?, threat_level?, confidence?, description?, tags?, expires_at?, source_ref?}]`（或 `{"items":[...]}`）；`csv` = 表头 `ioc_type,value,threat_type,threat_level,confidence,description,tags,expires_at,source_ref`（首行表头，tags 用 `|` 分隔，可选列可缺）；`txt` = 每行一个指标，自动推断类型（IPv4/IPv6→ip，md5/sha1/sha256 长度十六进制→hash，含 `://`→url，含 `@`→email，否则 domain），`threat_type="unknown", threat_level="malicious"`。逐行校验，单行失败不影响其余。 |
| GET | `/intel/iocs/export` | viewer+ | 同列表过滤；`format=csv`（默认，表头 `ioc_type,value,threat_type,threat_level,confidence,description,tags,expires_at,source`）或 `json`，附件下载，上限 50000 行（超出 422 提示缩小过滤）。写审计。 |
| POST | `/intel/iocs/batch` | analyst+ | `{action:"delete"|"enable"|"disable", ids:[int]}` → 200 `{affected, missing_ids:[]}`。 |
| GET | `/intel/stats` | viewer+ | `{total, active, expired, by_type:{ip:n,...}, by_level:{malicious:n,...}, by_threat_type:[{threat_type,count}], hits_total, top_hit:[{id, ioc_type, value, threat_type, hit_count, last_hit_at}] (前10), updated_at}`。 |

### 7.2 情报查询与 Provider

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| POST | `/intel/lookup` | analyst+ | `{indicator, indicator_type?}`（缺省自动推断）→ 200 `{indicator, indicator_type, verdict:"malicious"|"suspicious"|"benign"|"unknown", score: 0-100|null, sources:[{provider:"local"|"<provider name>", verdict, score, threat_type?, description?, tags?, last_seen?, cached:bool, error?, latency_ms?}], local:{matched:bool, ioc_id?, threat_type?, threat_level?, hit_count?}, degraded:bool, notes:[], duration_ms, query_id}`。**本地 IOC 必查**（命中则 `hit_count+1, last_hit_at=now`，生成 intel Alerts 由 IOC 匹配引擎负责，此处只记录命中）；随后并发查询所有 enabled 的 Provider（受各自 rate_limit 与 timeout 约束，先查未过期缓存）；全部远程失败 → 返回本地结果且 `degraded=true, notes=[...]`（不返回 5xx）。所有查询写 `intel_queries`（`status:"success"|"cached"|"empty"|"failed"|"degraded"`）。`indicator` 空/非法 422。 |
| GET | `/intel/queries` | viewer+ | 过滤 `provider`、`status`、`indicator`、`start`/`end`、分页；默认 `sort=-created_at`。 |
| GET | `/intel/providers` | viewer+ | 列表（`api_key` 不回显，返回 `has_api_key:bool`）。`provider` ∈ `threatbook | otx | abuse_ch | generic`。 |
| POST | `/intel/providers` | admin | `{name, provider, enabled? (默认 true), api_key?, base_url?, timeout_seconds? (1–30, 默认 10), rate_limit_per_minute? (1–600, 默认 30), cache_ttl_seconds? (0–86400, 默认 3600), config?}` → 201。`threatbook`/`otx`/`abuse_ch` 需要 api_key（缺失 422）；`generic` 需要 `base_url` 与 `config:{url_template?: "{indicator}", method?, headers?, json_paths?: {verdict, score, ...}}`。`name` 唯一（409）。**出站安全**：`base_url` 与 `generic` 的含 scheme `url_template`（用示例指标预检）经统一出站守卫校验（http/https，禁回环/私网/链路本地/元数据/CGNAT/保留地址/混淆 IP/`*.localhost`/`*.local`/`*.internal`，DNS 解析逐地址检查；`base_url` ≤512 字符、`url_template` ≤1024；配置期解析失败容忍）；每次实际请求前重新解析并逐地址校验；**不跟随重定向**（3xx 视为失败 `redirect_blocked`）。 |
| GET/PATCH/DELETE | `/intel/providers/{id}` | admin | 同字段；`api_key` 省略=不变、`""`=清除。DELETE 204（同时删除其 `intel_cache`）。 |
| POST | `/intel/providers/{id}/test` | admin | 用无害示例指标（如 `8.8.8.8` 或配置的 test_indicator）探测：200 `{ok, status:"ok"|"failed"|"disabled", message, latency_ms, checked_at}`；更新 `last_checked_at/last_status/last_error`。失败不抛 5xx。 |

**Provider 适配器约定**：`threatbook` 对应微步在线 API（`https://api.threatbook.cn/v3/...`，具体端点/鉴权由 t6 按公开 API 实现）；`otx` 对应 AlienVault OTX（需 key）；`abuse_ch` 对应 abuse.ch 公开接口（URLhaus/ThreatFox，若 key 可空则允许无 key）；`generic` 为可配置 HTTP JSON 适配。远程返回必须归一为 `{verdict, score(0-100), threat_type?, description?, tags?}` 并写 `intel_cache`（`raw` 保存归一前关键字段，≤ 32KB）；**离线模式**：无 Provider 启用/无可达外网时仅本地 IOC，界面标注"离线/仅本地情报"。

### 7.3 沙箱（本地静态分析 / 外部 API / 演示模拟；本服务不执行样本）

> 正式版（§1.7）：`engine="simulated"` 提交返回 403 `DEMO_DISABLED`（`feature="sandbox_simulated"`）。
>
> **t9 能力边界**：当前没有隔离动态执行引擎，`GET /system/info.features.sandbox_dynamic` 固定为 `false`，默认 `engine=local_static`，没有“动态沙箱默认开启”的可用开关。`is_simulated=false` 仅表示非演示模拟，不等于本服务执行了样本：`local_static` 只读静态分析；`remote_api` 只发送元数据并接收外部声明，远端是否分析/执行由外部服务及合同决定，本地未验证。官方资料调研、许可与保密边界见 [SANDBOX_REMOTE_RESEARCH.md](SANDBOX_REMOTE_RESEARCH.md)。

**SandboxSubmission 响应字段**：`{id, submission_uid, file_id, filename, sha256, md5, file_size, status, verdict, score, threat_family, engine, is_simulated, report, timeline, network_indicators, submitted_by, created_at, completed_at}`（`report/timeline/network_indicators` 为 JSON；`engine ∈ local_static|remote_api|simulated`）。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/intel/sandbox/submissions` | viewer+ | 过滤 `file_id`、`status`、`verdict`、`engine`、`is_simulated`、`start`/`end`、分页；列表项省略 `report`/`timeline`/`network_indicators` 大字段（`include=report` 可带）。默认 `sort=-created_at`。 |
| POST | `/intel/sandbox/submissions` | analyst+ | `{file_id, engine?:"local_static"|"simulated"|"remote_api" (默认 local_static), force? (默认 false：同 sha256 有 completed 且未过期报告直接返回，200)}`。**同步处理**：`local_static` 做静态特征分析（文件类型识别、哈希、字符串/URL/域名/IP 提取、熵、PE/ELF/脚本启发式、YARA-like 内置规则、与 AV 特征库交叉），不执行样本；`simulated` 生成标注为模拟的演示报告（`is_simulated=true`）；`remote_api` 仅在请求显式指定且运维已配置外部沙箱 API 时使用（未配置 → 422 `details.reason="remote_sandbox_not_configured"`）；配置 URL/密钥不会自动把默认 `local_static` 切到远端。它只发送 JSON `{sha256,md5,sha1,filename,file_size}`，不上传样本、文件字节或 multipart；`report.remote` 保存远端返回（≤16KB），`is_simulated=false` 仅指非演示模拟，**不证明已动态执行**，远端分析能力与真实厂商协议未在本地验证。失败/超时：`status="failed"`、错误写 `report.error`，仍返回 201。响应：新提交 201，命中缓存 200；`{...submission, cached?:bool}`。文件缺失 409 `FILE_UNAVAILABLE`。报告 `report` 至少含 `{summary, engine, is_simulated, static_analysis:{file_type, entropy, strings_count, suspicious_strings:[...], embedded_iocs:{ips,domains,urls,hashes}, pe_info?/elf_info?, heuristics_hits:[...], av_matches:[...]}, limitations}`；`local_static` 的 `limitations` 为 `"静态分析，未执行样本"`，`simulated` 明确为未执行任何样本的演示报告，`remote_api` 为远端返回的限制声明（缺省为未在本地上传或执行样本的说明），三者不得表述为本系统已动态执行；`network_indicators` = `{ips, domains, urls}`；`timeline` = 可选静态阶段时间线。`verdict` ∈ `malicious|suspicious|clean|unknown`，`score` 0–100。 |
| GET | `/intel/sandbox/submissions/{id}` | viewer+ | 详情（含大字段）。 |

### 7.4 IOC 订阅源（t79，批量公开 feed）

> 模型：`ioc_sources`（`IocSource`）。订阅源用于**周期性批量拉取**公开封禁/情报列表并 upsert 到共享 `iocs` 表（`source="feed"`、`source_ref="ioc_source:{id}"`）；与 §7.2 `IntelProvider`（按指标实时查询信誉）职责不同，互不影响。

**IocSource 响应字段**：`{id, builtin_key, name, kind:"builtin"|"custom", builtin:bool, url, format, enabled, auto_sync, interval_minutes, threat_type, threat_level, confidence, tlp, tags, description, homepage, license, attribution, parser_config, last_sync_at, last_sync_status:"never"|"success"|"failed", last_sync_counts, last_http_status, last_error, last_duration_ms, next_due_at, etag, last_modified, created_by, created_at, updated_at}`。`format` ∈ `lines|hosts|ips|domains|urls`（默认 `lines`，自动推断 ip/domain/url/email/哈希）；`interval_minutes` 5–10080（默认 360）；`parser_config` 可选 `{comment_prefixes?[], sinkhole_ips?[], max_entries?}`。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/intel/ioc-sources` | viewer+ | 过滤 `kind`（builtin/custom）、`enabled`、`auto_sync`、`q`（name/url/threat_type/description）、`sort`（默认 `-created_at`）、分页；附加 `auto_sync_enabled:bool`（`NDR_INTEL_FEED_AUTO` 是否为开）。 |
| POST | `/intel/ioc-sources` | admin | `{name, url, format? ("lines"), enabled? (true), auto_sync? (true), interval_minutes? (360), threat_type? ("unknown"), threat_level? ("malicious"), confidence? (80), tlp? ("amber"), tags?, description?, homepage?, license?, attribution?, parser_config?}` → 201。`url` 经统一出站守卫校验（http/https，禁回环/私网/链路本地/元数据/混淆 IP/`*.localhost`/`*.local`/`*.internal`，解析失败容忍仅配置期；实际拉取前重新解析逐地址校验）；`kind` 恒为 `custom`。审计 `intel.ioc_source.create`。 |
| POST | `/intel/ioc-sources/sync-all` | admin | 查询参数 `due_only?`（默认 false）。同步所有 `enabled` 源（`due_only=true` 时仅 `auto_sync` 且到期的源），逐个执行并汇总，单个失败/并发冲突不中断；→ `{results:[{source_id, name, ok, status, http_status, not_modified, parsed, created, updated, reactivated, deactivated, conflicts, duration_ms, error_code?, error?}], total, succeeded, failed, due_only, duration_ms}`。 |
| GET | `/intel/ioc-sources/{source_id}` | viewer+ | 详情；不存在 404。 |
| PATCH | `/intel/ioc-sources/{source_id}` | admin | 请求体仅允许 `IocSource` 可写字段（未知字段 422）；空对象原样返回。**内置源**出现 `url/format/kind/builtin_key` 任一字段 → 409 `BUILTIN_SOURCE`（`details.reason="builtin_source", field`）；仅允许改 `enabled/auto_sync/interval_minutes/threat_*/confidence/tlp/tags/name/description/parser_config` 等运营字段。修改 `url/enabled/auto_sync/interval_minutes` 会重置 `next_due_at=null`，修改 `url` 同时清空 `etag/last_modified`。审计 `intel.ioc_source.update`。 |
| DELETE | `/intel/ioc-sources/{source_id}` | admin | 自定义源 204（**不删除**已入库的 IOC）；内置源 → 409 `BUILTIN_SOURCE`。审计 `intel.ioc_source.delete`。 |
| POST | `/intel/ioc-sources/batch-delete` | admin | `{ids:[int] (1–500)}` → 200 `{deleted, deleted_ids, missing_ids, skipped}`；内置订阅源跳过，写审计。 |
| POST | `/intel/ioc-sources/{source_id}/test` | admin | **只读探测**：真实 GET 并解析，不写 IOC、不修改源状态/时间/ETag，仅写审计 `intel.ioc_source.test`。→ 200 `{ok, status:"ok"|"failed", source_id, name, http_status, bytes, parsed, invalid_lines, banned_lines, comments, duplicates, duration_ms, checked_at, message, error_code?, details?}`；`ok=true` 仅当 HTTP 200 且解析 ≥1 条有效 IOC；网络/SSRF/解析失败返回 200 + `ok=false`，不抛 5xx。探测不带条件请求头，304 视为失败（`not_modified`）。 |
| POST | `/intel/ioc-sources/{source_id}/sync` | admin | 立即同步指定源（不要求 enabled）。并发同源同步 → 409 `SYNC_IN_PROGRESS`（`details.reason="sync_in_progress", source_id`）。→ 200 同同步结果 `{ok, status:"success"|"failed", source_id, name, http_status, not_modified, bytes, parsed, created, updated, reactivated, deactivated, conflicts, invalid_lines, banned_lines, comments, duplicates, duration_ms, error_code?, error?, warning?}`；远程/解析/超限失败不抛 5xx，返回 `ok=false` 并记录 `last_sync_status="failed"`。审计 `intel.ioc_source.sync`（success/failure）。 |

**同步语义**：
- **请求**：`httpx` 流式 GET，`follow_redirects=False`（3xx → `redirect_blocked`），UA `Sulan-NDR-IntelFeed/1.0`，超时默认 25s（`NDR_INTEL_FEED_TIMEOUT`，clamp 20–30s）；响应体上限 **16 MiB**（超限 `response_too_large` 原子失败）；响应仅驻留内存，**不落盘**、不存原始 feed。
- **解析与限额**：逐行 `strip`，空行/注释（`#`、`;`、`//`、行内 ` #`）跳过；单行 >2048 字符或无法归一的行计入 `invalid_lines`；按 `(ioc_type, normalized_value)` 去重计入 `duplicates`；唯一指标上限 **50,000**，超出抛 `too_many_entries` 并原子失败（不修改任何 IOC）。`hosts` 格式跳过 sinkhole 地址（`0.0.0.0/127.0.0.1/::/::1/255.255.255.255` + `parser_config.sinkhole_ips`）保留主机名；`ips` 拒绝 CIDR 与非法地址；含标准测试病毒串/其编码的行在解析阶段即丢弃并计入 `banned_lines`（匹配模式运行时拼接，源码/字节码/日志/库中不落样本串）。
- **缓存协商**：成功响应保存 `etag`/`last_modified`，下次携带 `If-None-Match`/`If-Modified-Since`；304 → 成功（`not_modified=true`、计数为 0、保留现有 IOC 与缓存头、刷新 `last_sync_at`/`next_due_at`）。
- **原子 upsert**：解析成功后在**单事务**内写入。新指标创建为 `source="feed"`、`source_ref="ioc_source:{id}"`，采用源的 `threat_type/threat_level/confidence/tlp/tags/description`，`first_seen=last_seen=now`、`is_active=true`；本源已有指标更新上述元数据、`last_seen=now`、`is_active=true`（此前被停用则 `reactivated+1`），**保留** `value/source/source_ref/first_seen/hit_count/last_hit_at/expires_at/created_by`；非本源拥有的同指标（如手工、其它源、其它订阅源）计入 `conflicts` 且**不修改任何字段**。
- **停用与恢复**：仅当本次 `parsed > 0` 且同步成功时，本源拥有但本次未出现的活跃 IOC 置 `is_active=false`（`deactivated` 计数）；再次出现自动恢复；**失败、超限或解析为 0 条的源绝不会停用既有 IOC**（空结果成功并返回 `warning="empty_feed_no_deactivation"`）。
- **状态与调度**：成功/失败写 `last_sync_at/last_sync_status/last_sync_counts/last_http_status/last_error`（脱敏截断 500）/`last_duration_ms/next_due_at=now+interval_minutes`。调度任务 `intel.ioc_feed_sync` 每 60s 检查到期源（`enabled&auto_sync` 且 `next_due_at` 为空或已到期），启动后 `initial_delay=120s`；`NDR_INTEL_FEED_AUTO=0/false/off/no` 时任务标记 `skipped` 且不注册。每源独立进程内非阻塞锁，避免并发重复拉取。
- **播种与门控**：生产/标准环境（`NDR_ENV` 非 `test/testing/development/dev/demo` 且非演示/非 release-demo）启动时幂等写入 3 个内置源（按 `builtin_key`；已有则只刷新 `name/url/format/description/homepage/license/attribution`，保留运营字段与 `enabled/auto_sync/interval_minutes`）；`NDR_ENV=test` 或演示模式下不自动播种，需显式创建或调用服务函数。新增源无需改动设置注册表。
- **告警联动**：`iocs` 表写入/恢复/停用后立即对后续 `flow.created`/`dns.created`/`tls.created`/`file.recovered` 事件与查询生效；命中由 §7.1/实时 IOC matcher 产生 `source="intel"` 的高置信告警（命中次数/最近命中时间更新）。

**内置源（实测 2026-12-15 可达、HTTP 200、可解析、许可证允许运行时订阅；均不随产品分发数据）**：

| builtin_key | 名称 | 格式 | URL | 实测规模 | 威胁类型 | 许可证/归属 |
|---|---|---|---|---|---|---|
| `shadowwhisperer-malware-domains` | ShadowWhisperer Malware Domains | lines（域名） | `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Malware` | 488,314 B / 27,245 行 / 27,236 域名 | malware | Unlicense；ShadowWhisperer/BlockLists |
| `phishing-database-active-ips` | Phishing.Database Active Phishing IPs | ips | `https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-IPs-ACTIVE.txt` | 100,594 B / 7,129 行 / 7,129 IP | phishing | MIT；Phishing.Database |
| `et-compromised-ips` | Emerging Threats Compromised IPs | ips | `https://rules.emergingthreats.net/blockrules/compromised-ips.txt` | 25,331 B / 1,777 行 / 1,777 IP | compromised | GPL-2.0（仅运行时拉取，不随产品分发）；Emerging Threats (Proofpoint) |

**未内置源及原因（实测/条款核验）**：OpenPhish（服务条款禁止商业用途，含安全运营/威胁情报/检测/产品开发，需书面同意）；abuse.ch URLhaus 旧导出地址已 410 Gone（Feodo ipblocklist 仅 5 条且数据陈旧）；Tor exit list / digitalside 网络超时；blocklist.de / Phishing Army / Botvrij 许可证不清晰；`Phishing.Database` 的 `phishing-domains-ACTIVE.txt`（约 11 MB / 约 49.8 万条）超 50,000 条上限，不能作为内置源（`lines` 型自定义源亦受该上限约束）。

**安全边界/未验证边界**：同步仅接受 http/https 且禁止重定向；DNS 解析逐地址拒绝私网/环回/元数据/保留地址（测试通过注入 `_ALLOW_LOCAL_FOR_TESTS` 放行本地 HTTP 服务器，不暴露为环境变量）；`last_error` 不包含原始响应体；`/test` 与 `/sync` 仅 admin 可调用且全部写审计。未验证：真实生产网络在长周期下的上游可用性与限流行为（仅按 2026-12-15 单次探测记录）；GPL-2.0 feed 的再分发合规已通过“不随产品分发、仅运行时拉取”规避，但生产使用方仍应自行复核上游条款。
---

## 8. logs（日志源、日志检索、归一化）

域：logs（platform t7）｜模型：log_sources、log_entries｜前缀：`/logs`｜读 viewer+；日志源配置/启停/导入 analyst+（定义/配置源为 admin，见 §21.1；实现按 admin 管理、analyst 可导入与查询）。

### 8.1 日志源

> 正式版（§1.7）：`source_type="demo"` 创建/启动返回 403 `DEMO_DISABLED`（`feature="logs_demo_source"`），不注册演示日志调度任务。

**LogSource 响应字段**：`{id, name, description, source_type, enabled, bind_host, port, format, file_path, config, status:"running"|"stopped"|"error", last_received_at, last_error, received_count, parsed_count, parse_failed_count, created_at, updated_at}`。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/logs/sources` | viewer+ | 过滤 `source_type`、`enabled`、`status`、`q`（name/description）；分页。 |
| POST | `/logs/sources` | admin | `{name, description?, source_type:"syslog_udp"|"syslog_tcp"|"http"|"file"|"demo", enabled? (默认 true), bind_host? ("0.0.0.0"), port?, format? ("auto"), file_path?, config?}` → 201。`syslog_udp`/`syslog_tcp` 默认 `port=5514`（可经环境 `NDR_SYSLOG_PORT` 或 config 覆盖，范围 1–65535；端口冲突 409 `details.reason="port_in_use"`）；`file` 必须给 `file_path` 且必须位于 `<data_dir>/logs` 内（规范化后校验，否则 422）；`http` 源通过 `POST /logs/sources/{id}/ingest` 接收（也可 `/logs/import`）；`demo` 生成演示日志（NDR_DEMO_MODE 下可用）。`enabled=true` 时尝试启动（异步）；启动失败写入 `status="error", last_error` 并仍返回 201。 |
| GET | `/logs/sources/{id}` | viewer+ | 详情 + 最近 5 条解析失败样本（脱敏，截断 500 字符）。 |
| PATCH | `/logs/sources/{id}` | admin | 可改 `name, description, enabled, format, file_path, config`；`source_type/bind_host/port` 运行中不可改（需先 stop，否则 409 running）。 |
| DELETE | `/logs/sources/{id}` | admin | 先停止监听；**删除源同时删除其 `log_entries`**，返回 204；审计记录条数。 |
| POST | `/logs/sources/{id}/start` | admin | 启动监听/采集（已运行 200 幂等，返回 `{started:true, already_running:true}`）。200 `{id, status:"running", started:true}`。 |
| POST | `/logs/sources/{id}/stop` | admin | 200 `{id, status:"stopped", stopped:true}`。 |
| POST | `/logs/sources/{id}/ingest` | analyst+ | 仅 `http` 源：请求体为文本/JSON 日志（≤ 5MB），`Content-Type` text/plain、application/json、application/x-ndjson、application/cef 等；200 `{received, parsed, failed, entries:[{id, event_time?, host?, severity?, short_message}] (≤10)}`。 |

### 8.2 导入与检索

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| POST | `/logs/import` | analyst+ | `multipart/form-data`：`file`（≤ 50MB）+ `format`（auto/rfc3164/rfc5424/cef/leef/json/kv）+ `source_id?`（不传自动创建或复用 `source_type="file", name="upload:<filename>"`）。同步解析入库：200 `{source_id, source_name, total, imported, parsed, failed, errors:[{line, message}] (≤20), duration_ms}`。 |
| GET | `/logs/entries` | viewer+ | 过滤 `source_id, severity, level, src_ip, dst_ip, user_name, action, log_type, host, device, vendor, start, end, q`（message/host/user_name/raw 子串）, `parse_status`, `log_type`；分页；默认 `sort=-event_time`。列表项字段 `{id, source_id, source_name, received_at, event_time, host, device, vendor, product, severity, level_raw, src_ip, dst_ip, src_port, dst_port, user_name, action, log_type, message(≤500), parse_status, format}`（不含 raw 与 fields）。 |
| GET | `/logs/entries/{id}` | viewer+ | 全字段（含 `raw` 截断 16KB、`fields`、`parse_error`）。 |
| GET | `/logs/stats` | viewer+ | 过滤 `source_id, start, end` → `{total, by_severity:{critical, high, medium, low, info, unknown}, by_source:[{source_id, source_name, count}], by_log_type:[{log_type, count}], top_src_ips:[{ip, count}], top_dst_ips:[{ip, count}], timeline:[{bucket, count}] (桶大小自动: ≤24h → 5min/1h；>24h → 1d), parse_failed, updated_at}`。 |
| POST | `/logs/import/dir` | analyst+ | 从服务端目录导入日志：`{path (必填, ≤1024 字符，必须位于日志数据目录内), format? ("auto" 默认), source_id?}` → 200 `{source_id, source_name, directory, files, total, imported, parsed, failed, errors, file_results, duration_ms}`；目录越界/不存在 422。 |
| GET | `/logs/export` | viewer+ | 按 `GET /logs/entries` 同款过滤条件导出日志：`format=csv|json`（默认 `csv`），`sort` 同列表；最多 50000 行，超出 422（提示缩小条件/时间窗）；响应为附件 `logs_<UTC时间戳>.csv|json`，带 `X-Content-Type-Options: nosniff` 与 `X-Export-Rows` 行数头；写审计 `logs.export`。 |
| POST | `/logs/parse/preview` | analyst+ | 解析演练（不写库、不建源）：`{raw? (单条原文)}` 与 `{lines?:[str] (最多 50 行)}` 二选一且至少提供其一，`format?` ∈ `auto|rfc3164|rfc5424|cef|leef|json|kv`（默认 `auto`）→ 200 `{format, count, parsed, failed, results:[{line, raw_preview, parse_status, parse_error, format, event_time, host, device, vendor, product, facility, severity, level_raw, src_ip, dst_ip, src_port, dst_port, user_name, action, log_type, message, fields}]}`。 |

**归一化约定**：severity 归一为 `critical|high|medium|low|info|unknown`（syslog 0–3→critical/high、4→high/medium、5–6→info、7→info；CEF/LEEF severity 字符串映射；原始值存 `level_raw`）；`parse_status` 由解析结果定；`event_time` 缺省=接收时间；单条解析失败仍入库（`parse_status="failed", raw=原文`），不计入 5xx。日志入库后触发关联扫描（async）与 WS `log.source.status`（源状态变化）。

---

## 9. distributed（探针节点、注册、命令、同步批次与探针协议）

域：distributed（platform t8）｜模型：probe_nodes、probe_enrollment_tokens、probe_commands、ingest_batches、probe_sync_states｜中心管理面前缀 `/distributed`（viewer+ 读；写 admin）；探针面前缀 `/probe`（用节点凭据，不使用用户 JWT）。

### 9.1 节点管理（中心面）

**ProbeNode 响应字段**：`{node_id, name, group_name, description, status, enabled, version, platform, hostname, ip_address, capture_interface, bpf_filter, sampling_rate, center_url, config, config_version, last_heartbeat_at, registered_at, last_seen, backlog_count, backlog_bytes, dropped_count, sent_count, cpu_usage, memory_usage, disk_usage, capture_packets, capture_bytes, clock_offset_ms, tags, is_demo, last_error, created_at, updated_at}`（`secret_hash` 永不回显）。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/distributed/nodes` | viewer+ | 过滤 `status`、`enabled`、`group_name`、`platform`、`is_demo`、`q`（name/node_id/hostname/ip）；分页；默认 `sort=name`。 |
| GET | `/distributed/nodes/{node_id}` | viewer+ | 详情 + `sync_states:[ProbeSyncState...]` + `recent_commands`（最近 10）+ `recent_batches`（最近 10）。 |
| PATCH | `/distributed/nodes/{node_id}` | admin | `{name?, group_name?, description?, enabled?, capture_interface?, bpf_filter?, sampling_rate? (0.01–1.0), tags?, config?}` → 200。节点级配置（capture_interface/bpf_filter/sampling_rate/config）变更时 `config_version += 1` 并自动入队 `reload_config` 命令（payload=最新配置）；`enabled=false` 节点停止接收（心跳/入库返回 403 `FORBIDDEN` 或 status=disabled 说明）并入队 `stop_capture`；重新启用入队 `start_capture`/`reload_config`。 |
| DELETE | `/distributed/nodes/{node_id}` | admin | 删除节点及其令牌/命令/同步状态；已入库数据保留（`probe_id` 保留为原 node_id）；有未完成命令允许删除（命令级联删除）→ 204。 |

### 9.2 注册令牌

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/distributed/enrollment-tokens` | admin | `{items:[{id, token_prefix, description, group_name, max_uses, used_count, expires_at, revoked_at, created_by, created_at, is_active}] , total, page, ...}`。 |
| POST | `/distributed/enrollment-tokens` | admin | `{description?, group_name?, max_uses? (默认 1，1–1000), expires_in_hours? (1–720, 默认 24)}` → 201 返回一次性明文 `token:"tje_<prefix>_<secret>"`（仅此一次，库中只存 hash 与 prefix）；默认 `name` 无（token 表无 name）。 |
| DELETE | `/distributed/enrollment-tokens/{id}` | admin | 吊销（置 `revoked_at`）→ 204。 |

### 9.3 命令与批次

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| POST | `/distributed/nodes/{node_id}/commands` | admin | `{command:"reload_config"|"restart_capture"|"start_capture"|"stop_capture"|"sync_now"|"upgrade"|"ping", payload? (对象), expires_in_seconds? (默认 300，30–3600)}` → 201 `{id, node_id, command, payload, status:"pending", issued_by, issued_at, expires_at}`；节点不存在 404；节点 offline 仍可入队（命令保留至过期或节点恢复）。 |
| GET | `/distributed/nodes/{node_id}/commands` | viewer+ | 过滤 `status`、`command`、分页，默认 `sort=-issued_at`。 |
| GET | `/distributed/commands` | viewer+ | 全局过滤 `node_id, status, command`；分页。 |
| GET | `/distributed/commands/{id}` | viewer+ | 详情（含 `result`、`error`、时间戳）。 |
| GET | `/distributed/batches` | viewer+ | 过滤 `node_id, data_type, status, start, end`；分页；默认 `sort=-received_at`。 |
| GET | `/distributed/batches/{id}` | viewer+ | 详情（含 `error`、计数）；**IngestBatch 字段**：`{id, batch_id, node_id, data_type, record_count, byte_size, checksum_sha256, status, applied_count, duplicate_count, failed_count, error, seq_start, seq_end, received_at, processed_at, created_at}`。 |
| GET | `/distributed/stats` | viewer+ | `{nodes:{total, online, offline, degraded, disabled, demo}, batches_24h:{total, applied, duplicate, failed, partial}, records_24h:{flows, dns, tls, files, alerts, logs}, bytes_24h, backlog_total, dropped_total, last_batch_at}`。 |
| GET | `/distributed/probe-deploy-info` | viewer+ | 只读部署信息（T52 加性、无审计、无敏感字段；T72 起包名/格式/解包命令与正式 ZIP 一致）：`product`、`version`、`build`、`packages:[{arch,filename=sulan-probe-<version>-linux-<arch>.zip,format=zip,unpack_dir,installer}]`、`center_url_placeholder`、`unpack_command_template`（`python3 -m zipfile -e <zip> . && cd <dir>`）、`install_command`、`install_command_template`、`install_script`、`requirements{os,python,privilege,disk_mb,memory_mb,network}`、`token_endpoint`、`docs_path`、`options`、`notes`。详细字段含义见 `docs/modules/distributed.md`。 |

### 9.4 探针协议总览

- **时间**：探针与中心均用 UTC ISO-8601；`probe.heartbeat_interval_seconds` 默认 30s，`probe.offline_timeout_seconds` 默认 90s（后台看门狗每 15s 检查，超时置 offline；恢复心跳置 online）。
- **认证**：`X-Probe-Id: <node_id>` + `X-Probe-Secret: <node_secret>`（HMAC-SHA256 或 bcrypt 存储 hash 校验；恒定时间比较）。失败 401 `UNAUTHENTICATED`；节点 `enabled=false` 403 `FORBIDDEN`（`details.reason="node_disabled"`）。探针接口不需要 JWT，也不写用户审计，但写节点侧请求日志/批次记录。
- **离线续传**：探针侧本地队列持久化（SQLite/文件，按 `data_type` 与递增 `seq` 编号），断网期间累积；恢复后按 `seq` 顺序重发，中心按 `batch_id` 幂等去重（`ingest_batches.batch_id` 唯一），并用 `probe_sync_states.last_seq` 做去重/缺口检测；已 applied 的 `seq` 记录跳过并计入 `duplicates`。探针队列上限由节点配置（`config.queue_max_mb`，默认 512）约束，超限丢弃最旧批次并上报 `dropped_count`。
- **数据归属**：中心入库时 `probe_id = node_id`；从探针上传的 Alert 保留其 `alert_uid`，中心按 `alert_uid` 去重（重复则合并 `hit_count/last_seen` 并计入 `duplicates`）；Flow 按 `flow_key+probe_id` 去重。中心本地采集 `probe_id="local"`（或 null，见各模块实现）。
- **大小与限流**：单批 `probe.batch_max_mb` 默认 50MB（超限 413）；pcap 上传 `probe.pcap_max_mb` 默认 200MB；单节点入库每请求受事件循环异步处理，不阻塞心跳。

### 9.5 探针面端点（`/probe`）

> 正式版（§1.7）：探针在 `NDR_EDITION=release` 下不支持合成演示流量，仅回放真实 `--pcap` 或接入真实采集；分布式演示节点不生成。

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| POST | `/probe/enroll` | `X-Enrollment-Token`（无 JWT） | `{name, hostname?, ip_address?, platform?, version?, capture_interface?, group_name?}` → 201 `{node_id, node_secret (仅返回一次), config:{capture_interface, bpf_filter, sampling_rate, batch_max_mb, pcap_max_mb, queue_max_mb, ...}, heartbeat_interval_seconds, config_version, center_time}`。令牌校验：存在、未吊销、未过期、`used_count < max_uses`；否则 401（无效）/409（已用尽或吊销，`details.reason`）。`group_name` 取自令牌（请求体覆盖不允许）。`node_id` 为服务端生成（如 `probe-<8位hex>` 或 uuid），注册后节点初始 `status="online"`（未心跳前可视为 registered 但 status=online 以首次注册时间为 last_seen；看门狗按 last_heartbeat_at 判定；实现可置 status=online 且 last_heartbeat_at=null，看门狗仅对曾心跳节点判 offline——统一：注册即置 `last_heartbeat_at=now, last_seen=now, status="online"`）。 |
| POST | `/probe/heartbeat` | X-Probe-Id/Secret | `{version?, uptime_seconds?, cpu_usage?, memory_usage?, disk_usage?, backlog_count?, backlog_bytes?, dropped_count?, sent_count?, capture_packets?, capture_bytes?, clock_offset_ms?, config_version?, interfaces?: [{name, status?}], last_error?}` → 200 `{ack:true, server_time, config_version, commands_pending, node_id}`。更新节点遥测与 `last_heartbeat_at`；若上报 `config_version` < 节点 `config_version` 则 `commands_pending≥1`（并确保 reload_config 已入队）；心跳是"已应用配置版本"的唯一确认（无 /config/ack）。 |
| GET | `/probe/config` | X-Probe-Id/Secret | 200 `{node_id, name, group_name, config_version, capture_interface, bpf_filter, sampling_rate, batch_max_mb, pcap_max_mb, queue_max_mb, heartbeat_interval_seconds, upload:{...}, config:{...}}`。 |
| GET | `/probe/commands` | X-Probe-Id/Secret | 返回该节点 `status ∈ pending|delivered` 且未过期（`expires_at>now`）的命令，按 `issued_at` 升序（最多 50）：`{items:[{id, command, payload, status, issued_at, expires_at, delivered_at?}]}`；取走时 `pending→delivered`、置 `delivered_at`。`command` ∈ reload_config/restart_capture/start_capture/stop_capture/sync_now/upgrade/ping。 |
| POST | `/probe/commands/{id}/ack` | X-Probe-Id/Secret | `{status:"success"|"failed", result? (对象), error?}` → 200 `{id, status, acked_at}`；非本节点命令 404；已终态 409 `details.reason="command_already_completed"`。 |
| POST | `/probe/ingest/{data_type}` | X-Probe-Id/Secret | `data_type ∈ flows|dns|tls|files|alerts|logs`。请求：`Content-Encoding: gzip`（可选；解压后 ≤ batch_max_mb）或明文；`Content-Type: application/json`。Body：`{batch_id (唯一, ≤64 字符), checksum_sha256, records:[...], seq_start?, seq_end?, sent_at?, probe_version?}`。**checksum_sha256 = sha256(未压缩请求体的原始字节)**。响应见下。 |
| POST | `/probe/ingest/pcap` | X-Probe-Id/Secret | 原始 pcap 字节（`Content-Type: application/vnd.tcpdump.pcap` 或 octet-stream）；头：`X-File-Name`（必填，仅文件名，服务端净化）、`X-Batch-Id`（必填）、`X-File-Sha256`（必填，校验字节 sha256）。→ 201 `{id, filename, size_bytes, status:"stored"|"duplicate", pcap_file_id}`；同 `X-Batch-Id` 或同 sha256 已存在（且同节点）→ 200 `status:"duplicate"`；校验失败 422 `CHECKSUM_MISMATCH`；超限 413。存储到 `<data_dir>/pcaps/probe_<node_id>/`，记录 `pcap_files`（`probe_id`, `source="probe"`）。 |

**§9.5 ingest 响应**：
```json
{ "batch_id": "b-...", "status": "applied", "received": 120, "applied": 120, "duplicates": 0, "failed": 0,
  "errors": [{"index": 3, "message": "..."}], "server_seq": 456 }
```
- `batch_id` 已存在（`ingest_batches` 唯一）→ 200 `{batch_id, status:"duplicate", received:0, applied:0, duplicates:record_count, failed:0, errors:[], server_seq: <该节点该 data_type 的 last_seq>}`（不再处理）。
- checksum 不匹配 → 422 `CHECKSUM_MISMATCH`（该校验失败不写入 `ingest_batches`，`batch_id` 不被占用，探针修正后可用同一 `batch_id` 重试）。
- 成功/部分成功：`status="applied"`（failed=0）或 `"partial"`（部分记录校验失败，failed>0，errors≤20 条且不返回敏感内容）；逐条 upsert：flows 按 flow_key+probe_id/窗口合并，alerts 按 alert_uid 去重，logs 按 (probe_id, event_time, hash(raw)) 简易去重（同批次内不重复），dns/tls/files 按记录内容关联 flow（缺 flow_id 可自动建最小 Flow 或挂空）；入库记录数 `applied`。整个批次处理异常 → 500（不落半成品：单事务，失败的 batch 记录 `status="failed"` 后可重发）。
- `server_seq` = 该节点该 data_type 的 `probe_sync_states.last_seq`（应用后值）；`probe_sync_states` 按 `(node_id, data_type)` upsert `last_seq=seq_end`（若提供）、`last_batch_id`、`last_sync_at=now`。
- 超限（解压后 > batch_max_mb）→ 413 `PAYLOAD_TOO_LARGE`；`data_type` 非法 404。

---

## 10. assets（资产台账、被动发现、导入导出、合并）

域：assets（soc t9）｜模型：assets、asset_discovery_candidates、flows（被动发现源）｜前缀：`/assets`｜读 viewer+；写 analyst+；删除 admin。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/assets` | viewer+ | 过滤 `q`（ip/mac/hostname/os_guess/vendor/owner/department/notes）、`status`、`is_internal`、`device_type`、`importance`、`risk_level`、`group_name`、`tag`、`department`、`owner`、`sort`（`-risk_score|-last_seen|ip|hostname|-alert_count` 默认 `-risk_score`）；分页；默认排除 `status=merged`（`include_merged=true` 可含）。 |
| POST | `/assets` | analyst+ | `{ip (必填), mac?, hostname?, os_guess?, device_type? ("server"|"workstation"|"network_device"|"security_device"|"iot"|"printer"|"unknown" 默认 unknown；完整集合 `server|workstation|network_device|security_device|iot|printer|unknown`，前端与校验以本清单为准), vendor?, model?, importance? ("critical"|"high"|"medium"|"low" 默认 medium), owner?, department?, group_name?, tags?, is_internal? (按 RFC1918 自动推断), notes?, services?, status? ("confirmed" 默认，discovered|confirmed|ignored|merged 中状态枚举，用户创建置 confirmed 或 discovered；创建默认 confirmed), discovery_sources?}` → 201。`ip` 非法 422；同 ip 已存在 409 `details.existing_id`。 |
| POST | `/assets/batch-subnet` | analyst+ | 网段批量新增资产：`{cidr (必填 IPv4/IPv6 CIDR，主机位自动掩码), ...与 POST /assets 相同的资产字段（不含 ip，extra 字段 422）}` → 201 `{cidr, host_count, created_count, skipped_existing, skipped_ips, created:[asset...], created_truncated}`。展开 `ipaddress` hosts 语义：IPv4 跳过网络/广播地址（/31、/32 除外），IPv6 跳过 subnet-router anycast（/127、/128 除外）；主机数超过 `MAX_SUBNET_HOSTS=1024` 时 422（details 含 `field=cidr, host_count, max_hosts`）且零写入；已存在 IP 跳过不改动；新增行、风险分和一条 `asset.batch_subnet` 审计记录在同一事务提交；响应 `created`/`skipped_ips` 各最多 100 条（`created_truncated` 标识省略）。 |
| GET | `/assets/{id}` | viewer+ | 详情（含 `discovery_sources, services, extra`）。 |
| PATCH | `/assets/{id}` | analyst+ | 不可修改 `ip`（如需变更由 admin 删除重建或通过合并处理）；可改字段（`mac, hostname, os_guess, device_type, vendor, model, importance, owner, department, group_name, tags, is_internal, status, notes, services, discovery_sources, extra`）；`status=merged` 仅系统合并设置。200。 |
| DELETE | `/assets/{id}` | admin | 硬删；同时把 `alerts.asset_id/incidents.affected_asset_ids? (JSON 数组内去除)/logs src_asset_id dst_asset_id/flow src_asset_id dst_asset_id/dns_records.asset_id/tls_sessions.asset_id` 中引用置空或移除；`asset_discovery_candidates.asset_id` 置空 → 204。 |
| GET | `/assets/{id}/profile` | viewer+ | 资产画像：`{asset, risk:{risk_score, risk_level, factors:[{factor, weight, detail}]}, alerts:{total, open, by_severity, recent:[...≤10]}, incidents:{total, recent:[...≤5]}, flows:{total_24h, bytes_in_24h, bytes_out_24h, top_peers:[{ip, bytes, count}≤10]}, logs:{total_24h?, recent:[...≤5]}, files:[{id, filename, sha256, av_verdict, first_seen}≤10], iocs:[{ioc_id, ioc_type, value, threat_type, last_hit_at}≤10], timeline:[{time, kind, title, ref_type?, ref_id?}≤30], generated_at}`。无数据返回空数组/0，不 404（资产不存在才 404）。 |
| GET | `/assets/stats` | viewer+ | `{total, by_status:{...}, by_device_type:[{device_type, count}], by_importance:{...}, by_risk_level:{...}, internal, external, new_24h, top_risky:[{id, ip, hostname, risk_score, risk_level, alert_count}≤10], discovered_candidates_pending}`。 |

**性能说明（t3）**：`GET /assets` 的风险刷新对同页资产共用一次受限批量上下文（按资产 IP/ID 约束 alerts/incidents/iocs），响应字段与分页语义不变。

**网段批量新增（/assets/batch-subnet）**：单次上限 1024 个主机地址；拒绝非法 CIDR、不带前缀、超过上限或携带 `ip` 字段（extra=forbid）；已有 IP 不更新、不报错，只统计在 `skipped_existing`/`skipped_ips`；`is_internal` 未显式提供时按 `/assets` 内网判定设置自动推断；`status` 可编辑枚举 `discovered|confirmed|ignored`（默认 `confirmed`）；批量创建与风险分计算、审计日志同一事务原子提交，任一失败全部回滚。

### 10.1 导入导出

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| POST | `/assets/import` | analyst+ | `{format:"csv"|"json", content (string ≤ 2MB), mode:"skip"|"upsert" (默认 skip), dry_run? (默认 false)}` → 200 `{total, created, updated, skipped, failed, errors:[{line, message}], dry_run}`。CSV 表头：`ip,mac,hostname,os_guess,device_type,vendor,model,importance,owner,department,group_name,tags,is_internal,notes`（首行表头；tags 用 `|` 分隔；可选列可缺）；JSON：数组对象同 POST 字段（`ip` 必填）。按 `ip` 匹配：`skip` 已存在则跳过；`upsert` 更新非空字段。逐行校验，`ip` 非法/格式错误入 errors，不影响其余。写审计。 |
| GET | `/assets/export` | viewer+ | 过滤同列表；`format=csv`（默认）或 `json`；附件下载，上限 100000 行（超出 422 提示缩小过滤）；写审计。CSV 列同导入。 |
| GET | `/assets/import/template` | viewer+ | 下载资产导入 CSV 模板：`format=csv`（当前仅支持 csv）→ `text/csv; charset=utf-8` 附件 `assets_import_template.csv`；表头 `ip,mac,hostname,os_guess,device_type,vendor,model,importance,owner,department,group_name,tags,is_internal,notes`，附一行示例。 |
| GET | `/assets/network-settings` | viewer+ | 内网判定设置：`{internal_cidrs:[str], exclude_cidrs:[str], default_internal_cidrs:[str], default_exclude_cidrs:[str], max_cidrs:int, updated_at}`；用于资源归属/内网外网判定，不再使用硬编码网段。 |
| PUT | `/assets/network-settings` | admin | 更新内网/排除网段：`{internal_cidrs?:[str], exclude_cidrs?:[str]}`（至少提供一个，否则 422；网段须为合法 CIDR 且数量不超过 `max_cidrs`）；返回更新后的设置对象（字段同 GET），写审计。 |

### 10.2 被动发现与合并

被动发现仅基于已有数据（flows/dns/tls/logs/alerts/assets），**不做主动扫描**。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/assets/discovery-candidates` | viewer+ | 过滤 `status`（默认 `pending`；枚举 pending|confirmed|ignored）、`source`、`q`（ip/mac/hostname/suggested_values）；分页；默认 `sort=-last_seen`。 |
| POST | `/assets/discovery/run` | analyst+ | `{lookback_hours? (1–720, 默认 24), sources?: ["flows"|"dns"|"tls"|"logs"] (默认全部)}` → 200 `{scanned_flows, scanned_dns, scanned_tls, scanned_logs, candidates_created, candidates_updated, duration_ms, created_at}`。规则：流量/日志中出现且不在资产台账中的 IP（排除组播/广播/保留地址/网关）→ 生成 candidate（`source="flow"|"dns"|"tls"|"log"`，`suggested_fields={mac?, hostname? (DHCP/DNS PTR/日志 hostname), device_type?, vendor?}`），`seen_count+1, last_seen=now`。已有资产 IP 不再生成。 |
| POST | `/assets/discovery-candidates/{id}/confirm` | analyst+ | `{asset_id? (合并到已有资产，忽略建议值；缺省则用 suggested_fields 新建资产), importance?, owner?, department?, group_name?, tags?, device_type?, notes?}` → 200 `{candidate, asset, merged:bool}`。candidate 置 `confirmed` 并记录 `asset_id`；新建资产时 `discovery_sources=[candidate.source]`，`status="confirmed"`；若建议 IP 已存在且未传 asset_id → 409 `details.existing_asset_id`（提示改用合并）。 |
| POST | `/assets/discovery-candidates/{id}/ignore` | analyst+ | 可选 `{reason?}` → 200 candidate `status="ignored"`（同 IP 后续不再重新生成 pending 候选，除非 ignore 后手动重置：新建的候选被忽略后 `discovery/run` 不再为同 IP 建 pending——以 `status="ignored"` 的已存在记录为准直接跳过）。 |
| POST | `/assets/{id}/merge` | analyst+ | `{merge_asset_ids:[int...] (1–50)}` → 200 `{asset, merged_ids, updated:{alerts, flows, dns, tls, logs, files, incidents}}`。合并语义：`merge_asset_ids` 中各资产 `status="merged", merged_into_id=id`；`alerts.asset_id/incidents.affected_asset_ids(JSON)/flows.src_asset_id,dst_asset_id/dns_records.asset_id/tls_sessions.asset_id/files? (file 无 asset_id)/logs.src_asset_id,dst_asset_id` 全部改为目标 id；`alert_count/incident_count` 累加；`tags` 并集，`first_seen=min, last_seen=max`；目标不能是被合并项/自身，否则 422；被合并项已 merged → 409。**不合并** `ip`（每资产一台主机 IP 唯一）。 |

---

## 11. search（全流量回溯检索、PCAP 提取、保存的搜索）

域：search（soc t9）｜数据：flows、dns_records、tls_sessions、recovered_files、log_entries、alerts、iocs、pcap_files｜前缀：`/search`｜读 viewer+；PCAP 提取 analyst+；保存搜索本人/admin。

### 11.1 统一检索

`GET /search`

| 参数 | 说明 |
|---|---|
| `q` | 关键词（≥1 字符；≤200）。匹配语义：flows 匹配 `src_ip/dst_ip/app_protocol/http(host/uri/method/user_agent)/metadata(domain/sni)`；dns 匹配 `query_name/answers/src_ip`；tls 匹配 `sni/cert_subject/cert_issuer/ja3`；files 匹配 `filename/sha256/md5/mime_type/source_url`；logs 匹配 `message/host/user_name/raw`；alerts 匹配 `title/description/src_ip/dst_ip/rule_id`；iocs 匹配 `value/normalized_value/threat_type/description`。也接受 `ip:1.2.3.4`、`domain:example.com`、`hash:<hex>`、`file:xxx`、`user:xxx` 修饰（`字段:值` 语法，未知字段按普通文本）。多词空格=AND 子串。**空 q 时以过滤条件检索**（允许只传 ip/port 等结构化过滤）。 |
| `scope` | `all`（默认）或 `flows|dns|tls|files|logs|alerts|iocs`（单类）。也接受逗号分隔列表：`flows,alerts`（此时行为同 all 但仅这些组）。 |
| `start` / `end` | 时间窗（含 start、不含 end，UTC ISO-8601）；默认最近 24h；`end-start ≤ 90` 天（超出 422 `details.reason="time_range_too_large"`）；`start≥end` 422。各数据的时间字段：flows 用 `start_time`；dns 用 `query_time`；tls 用 `handshake_time`；files 用 `first_seen`；logs 用 `event_time`；alerts 用 `first_seen`；iocs 用 `last_seen`（无时间约束? 统一：iocs 按 `last_seen` 或不限——文档约定：iocs 不受时间窗限制，返回全部匹配）。 |
| 结构化过滤 | `src_ip, dst_ip, ip`（任一方向/任一侧）, `src_port, dst_port, port`, `protocol`, `app_protocol`, `direction`, `asset_id`（flows 的 src/dst；dns/tls 的 asset_id；logs 的 src/dst；alerts 的 asset_id）, `severity`, `status`（alerts）, `alert_type`, `source`（alerts/logs source_id）, `ioc_type`, `threat_type`, `file_type`, `mime_type`, `sni`, `query_type`, `dns_rcode`, `ja3`, `user_name`, `host`, `log_type`, `filename`, `has_file`（bool，flows 有关联文件）。不适用于当前 scope 的参数忽略（all 模式下分别作用于适用组）。 |
| `page` / `page_size` | 仅单 scope 用标准分页，默认 1 / 20，page_size ≤ 200；`all` 模式用 `per_group`（默认 5，最大 20）每组返回前 N 条，`page` 不适用（all 模式一次返回各组前 per_group 条；`groups.<scope>.total` 给总数）。 |
| `sort` | 单 scope 支持 `-time`（默认，按上述时间字段降序）、`-bytes`/`-risk_score`/`-severity` 等（适用时；不支持的忽略）。 |

**响应 `scope=all`**：
```json
{
  "scope": "all", "query": "1.2.3.4", "start": "2026-12-13T12:00:00Z", "end": "2026-12-14T12:00:00Z",
  "total": 1234, "took_ms": 87,
  "groups": {
    "flows":  {"total": 120, "items": [FlowSummary...]},
    "dns":    {"total": 0,   "items": []},
    "tls":    {"total": 5,   "items": [TlsSummary...]},
    "files":  {"total": 2,   "items": [FileSummary...]},
    "logs":   {"total": 100, "items": [LogSummary...]},
    "alerts": {"total": 4,   "items": [AlertSummary...]},
    "iocs":   {"total": 3,   "items": [IocSummary...]}
  },
  "degraded": false
}
```
item 摘要字段：FlowSummary = flow 列表项裁剪（`id, flow_key, src_ip, src_port, dst_ip, dst_port, src_mac, dst_mac, protocol, app_protocol, direction, start_time, end_time, duration_ms, packets_total, bytes_total, src_asset_id, dst_asset_id, src_country?, dst_country?, risk_score, alert_count, http:{host?,uri?,method?,status_code?,user_agent?}, metadata:{sni?,domain?}`，无 http/metadata 则省略或 null）；TlsSummary 同 /capture/tls 列表项；FileSummary 同 /capture/files 列表项；LogSummary 同 /logs/entries 列表项；AlertSummary 同 /alerts 列表项（无 evidence）；IocSummary 同 /intel/iocs 列表项。items 按各组默认时间倒序。`total` = 各组 total 之和。`degraded`：某组查询超时/出错时 true，并在 `groups.<name>.error` 给短错误信息（该组 items=[]，total=0）——整体仍 200。`took_ms` 为服务端耗时。**性能**：单组查询上限（如超时 2s/sqlite 中文搜索用 LIKE 子串；不需要全文索引，数据量演示级；对 `logs.message` 搜索 LIKE 可接受）。

**性能说明（t-search-perf，2026-12-30）**：大表关键字检索不再对全时间窗做无界 `ILIKE`/`COUNT(*)`：
- **IP 快速路径（flows，≤8 个地址）**：`q` 中完整的 IPv4 地址（`10.1.1.9`）与 `ip:1.2.3.4`（或少量地址）走索引友好的等值/IN 条件，按 `src` / `dst` 拆成两条互斥索引分支（`ix_flows_src_dst`、`ix_flows_dst_ip`），命中稀少时取两分支并集排序，命中密集时先有界计数（上限 1000，超过即 `total_is_lower_bound=true`）再按 `(start_time, id)` 索引取最新一页；`count(*)` 被 `LIMIT cap+1` 截断，不再做全表精确计数。非 IP 文本（如 `10.1.1`）保持原 LIKE 子串语义（匹配全部关键字列）；地址数超过 8 的 CIDR（如 `192.168.1.0/24`）和宽网段（如 `10.0.0.0/8`）不走索引分支并集（真机 24h 全窗索引分支计数仍会超时），改按下面的最近窗口扫描并标注 `window_truncated`。
- **最近窗口扫描（窄列物化，全 scope）**：含关键字 token 的查询先按 `(时间 DESC, id DESC)` 物化最近 `N+1` 行的窄列（`MATERIALIZED` CTE，仅 `id`、时间列与过滤/排序/分面实际引用的列，不携带 `http`/`metadata` 等大 JSON；带 `row_number()`），窗口上限 flows 3 万 / alerts 2 万 / dns·tls·files·logs 3 万 / iocs 5 万（v2.0.18：flows 5 万→3 万、alerts 3 万→2 万，降低高负载下 p95 与 503）。匹配过滤只扫描一次（`matched_scope` CTE 一次算出行号与 `count(*) OVER ()` 总数），再按 id 回表取当前页完整实体；另返回 `scanned_rows`（实际纳入计算的行数）与 `window_truncated`（时间窗内行数超过上限时为 true）。小数据量（测试/演示库）全量覆盖，结果与旧实现逐项一致；生产 7700 万行/24h 的 flows 上单次请求在秒级返回，且提示「已按新到旧限制检索范围」。
- **有界总数**：所有 scope 的 `total` 通过 `LIMIT count_cap+1` 的子查询计数（flows/alerts 1 万、dns/tls/files/logs 2 万、iocs 5 万）；超过上限时返回 `count_cap+1` 并置 `total_is_lower_bound=true`。小库仍为精确值。
- **超时与降级**：每个 scope 在保存点内设置 `SET LOCAL statement_timeout`（默认 5 秒；`scope=all` 总预算 10 秒，剩余时间不足的后续组直接标记降级）。`scope=all`/facets 的多组查询在 v2.0.18 起默认并行执行（独立数据库会话，最多 4 个并发，`NDR_SEARCH_PARALLEL=0` 可回退串行），墙钟时间由各 scope 之和变为最慢 scope；单 scope 超时返回 503 `SERVICE_UNAVAILABLE`（`details.reason="search_timeout"`），`all`/facets 模式该组为 `{error}` 且 `degraded=true`，整体仍 200。超时后会话保持可用，可继续处理后续分组/请求。
- **facets**：所有 scope 在最近窗口内（flows 5 万 / alerts 3 万 / dns·tls·files·logs 3 万 / iocs 5 万行；窄列 CTE + UNION ALL 单条语句，同窗口内各分面一次完成）计算，响应新增 `truncated_scopes`（被截断的 scope 列表）与 `scanned_rows`（`{scope: 行数}`）。单组仍只发 1 条 SQL。
- **导出**：导出计数同样有界（上限 +1 判断），关键字导出只导出最近窗口内的匹配（最多 5 万行）；超过上限返回 422 `export_too_large`（`details.total=50001, total_is_lower_bound=true`）；每个导出请求受 15 秒语句超时保护。
- 时间过滤仍使用 `(时间字段, id)` 复合索引；单 scope 响应新增加性字段 `total_is_lower_bound`、`scanned_rows`（仅窗口模式有值）、`window_truncated`；`scope=all` 响应新增 `total_is_lower_bound`，每组新增同名字段。

**响应单 scope**（`scope=flows` 等）：
```json
{ "scope": "flows", "query": "...", "start": "...", "end": "...", "total": 120, "total_is_lower_bound": false, "scanned_rows": null, "window_truncated": false, "page": 1, "page_size": 20, "pages": 6, "took_ms": 12, "items": [...], "degraded": false }
```
单 scope 时 items 字段同对应列表接口（flows 用 Flow 列表裁剪，不含 pcap 内容；单 scope=flows 时列表 `http/metadata` 是否裁剪：保留裁剪版即可（与 /capture/flows 列表一致），需要详情走 `/capture/flows/{id}`）。

### 11.2 保存的搜索

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/search/saved` | viewer+ | 返回自己的 + `is_shared=true` 的；`{items:[{id, name, description, query (对象), user_id, owner_name?, is_shared, created_at, updated_at}], total, ...}`；过滤 `q`、`is_shared`、`mine`（bool）。 |
| POST | `/search/saved` | viewer+ | `{name, description?, query:{q?, scope?, start?, end?, ...过滤参数, per_group?}, is_shared? (默认 false)}` → 201；同用户同名 409。`query` 仅存储，不校验全部字段（限制 ≤ 4KB JSON，键名白名单以外允许保留但执行时忽略）。 |
| GET | `/search/saved/{id}` | viewer+ | 自己的或 `is_shared=true`；否则统一返回 404（避免泄露存在性）。 |
| PATCH | `/search/saved/{id}` | owner/admin | `{name?, description?, query?, is_shared?}` → 200。 |
| DELETE | `/search/saved/{id}` | owner/admin | 204。 |

### 11.3 PCAP 取证提取

`POST /search/pcap/extract`（analyst+；写审计）

```json
{ "mode": "flow", "ref_id": 123, "start": null, "end": null, "bpf_filter": null, "name": "sql-injection-flow", "max_packets": 200000 }
```
- `mode="flow"`：`ref_id` = flow id；从该 flow 的 `pcap_file_id` 或 `<data_dir>/pcaps` 共享存储中按五元组+时间窗过滤提取（若存在按 flow 存储的切片/索引则直接用；否则按 BPF `host a and host b and port x and port y` 对相关 pcap 过滤；对已结束流用起止时间 ±1s 窗口）。`mode="alert"`：`ref_id` = alert id → 按 alert 的 `flow_id`/`pcap_file_id`/五元组+时间窗提取。`mode="incident"`：`ref_id` = incident id → 合并事件关联告警涉及的流，在时间窗 `[first_seen-5s, last_seen+5s]` 内按各流五元组 BPF 联合过滤提取（单输出 pcap，命名 `incident_<uid>.pcap`）。`mode="window"`：用 `start/end`（+ 可选 `bpf_filter`、`src_ip/dst_ip/port`? 不——window 模式仅支持 bpf_filter 与可选的 `flow_ids`? 保持简单：`start,end,bpf_filter`；无 bpf_filter 时提取窗口内全部流量——对演示数据/短窗口可用）从按时间切片的 pcap 存储/原始 pcap 索引中提取。`max_packets` 默认 200000，最大 1000000（超限 422）；`name` 作为输出文件名片段（净化，≤64）。 
- 输出文件保存到 `<data_dir>/pcaps/extracted/`，创建 `pcap_files` 记录（`source="slice"`，`related_flow_id/related_alert_id/related_incident_id` 按 mode 填写，`link_type` 同源，`description="Extracted by <user> at <time> mode=<mode>"`），返回 201：
```json
{ "pcap_file": {"id": 456, "filename": "flow_123_sql-injection-flow_20261214T120000Z.pcap", "size_bytes": 84523, "packet_count": 312, "sha256": "...", "start_time": "...", "end_time": "..."},
  "download_url": "/api/v1/capture/pcaps/456/download", "notice": null }
```
- 无可提取数据（无相关 pcap/无匹配包）→ 409 `PCAP_UNAVAILABLE`（`details.reason="no_pcap_source"|"no_matching_packets"`）；BPF 语法错误 → 422；提取超时/文件超大 → 409 `PCAP_UNAVAILABLE`（`details.reason="extract_too_large"`，提示缩小时间窗/加大 bpf 或 max_packets）。提取在服务端同步执行（统一同步，上限 60s；超时 → 409 `PCAP_UNAVAILABLE`，`details.reason="extract_timeout"`，不引入新错误码）。**非 Linux** 无限制（提取是纯文件/库操作；缺 tshark/dpkt 等解析库时用内置 pcap 解析器，若无法解析则 409 reason="pcap_tool_unavailable"）。

### 11.4 检索相关端点一览

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/search` | viewer+ | 统一回溯检索（参数/响应见 §11.1）：`scope` 默认 `all`，`scope=all` 时按 `per_group`（默认 5，最大 20）返回各组摘要；单 scope 用 `page`/`page_size` 分页；`start`/`end` 默认最近 24h、跨度 ≤ 90 天。 |
| GET | `/search/facets` | viewer+ | 分面统计（不返回明细）：查询参数同 `/search` 的 `q`、`scope`（默认 `all`）、`start`/`end` 与结构化过滤；200 `{scope, query, start, end, took_ms, facets:{<scope>:{<字段>:[{value, count}]}}, degraded, truncated_scopes?, scanned_rows?}`（单个 scope 失败时该组为 `{error}` 且 `degraded=true`，整体仍 200；flows/alerts 在最近窗口内计算，被截断时 scope 名列入 `truncated_scopes`）。 |
| GET | `/search/export` | viewer+ | 按当前检索条件导出单个 scope 的结果：`scope` 必填且为单组（`flows|dns|tls|files|logs|alerts|iocs`），其余过滤/排序同 §11.1；CSV 附件 `search_<scope>_<UTC时间戳>.csv`，带 `X-Export-Rows`；超过导出行上限 422（`details.reason="export_too_large"`，提示缩小时间窗/条件）；写审计 `search.export`。 |
| POST | `/search/pcap/extract` | analyst+ | PCAP 取证提取（201；请求体/响应/错误语义见 §11.3）：`{mode:"flow"|"alert"|"incident"|"window", ref_id?, start?, end?, bpf_filter? (≤1024), name? (≤128), max_packets? (1–1000000，默认 200000)}`；写审计。 |

---

## 12. alerts & incidents（告警、事件、关联规则、攻击链）

域：incidents（soc t10）｜模型：alerts、incidents、incident_comments、incident_timeline、correlation_rules、attack_chains、attack_chain_nodes、attack_chain_edges｜前缀：`/alerts`、`/incidents`、`/attack-chains`、`/correlation-rules`｜读 viewer+；写 analyst+；删除/关联规则写 admin（内置规则见下）。

### 12.1 告警

**Alert 字段**：`{id, alert_uid, title, description, severity, confidence, status, source, engine, alert_type, rule_id, rule_sid, av_signature_id, mitre_tactic, mitre_technique, kill_chain_phase, src_ip, src_port, dst_ip, dst_port, protocol, app_protocol, asset_id, incident_id, flow_id, dns_record_id, tls_session_id, file_id, pcap_file_id, ioc_id, probe_id, dedup_key, hit_count, first_seen, last_seen, evidence, tags, false_positive, acknowledged_by, acknowledged_at, resolved_by, resolved_at, assignee_id, note, created_at, updated_at}`。`severity` ∈ `critical|high|medium|low|info`；`status` ∈ `new|acknowledged|investigating|resolved|closed|false_positive`（与 enums.AlertStatus 一致）。列表/详情项新增 `rule_name`（从告警 `evidence` 的 `rule_name/signature_name/...` 提取的触发规则名称，可空）。`alert_uid` 形如 `ALT-20261214-000123` 或 uuid 短码（全局唯一）。`rule_id` 是字符串（可为 IDS 数字 id 的十进制字符串或探针不透明 id；t31 起模型列为 String(64)）；`q` 对 `rule_id` 的 ILIKE 也按文本比较。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/alerts` | viewer+ | 过滤 `q`（title/description/src_ip/dst_ip/rule_id/alert_type）、`severity`（可逗号多值）、`status`、`source`、`engine`、`alert_type`、`asset_id`、`src_ip`、`dst_ip`、`incident_id`、`probe_id`、`rule_sid`、`mitre_tactic`、`kill_chain_phase`、`false_positive`、`assignee_id`、`has_incident`（bool）、`start`/`end`（按 `last_seen`，含 start 不含 end）、`sort`（`-last_seen|-first_seen|-severity|-confidence|hit_count` 默认 `-last_seen`）；分页；默认列表项**不含 `evidence`**（`include=evidence` 可含，此时 evidence 截断为 ≤4KB 文本）。 |
| POST | `/alerts` | analyst+ | 手工创建：`{title, description?, severity, confidence? (默认 60), alert_type? (默认 "manual"), src_ip?, src_port?, dst_ip?, dst_port?, protocol?, app_protocol?, asset_id?, flow_id?, dns_record_id?, tls_session_id?, file_id?, ioc_id?, mitre_tactic?, mitre_technique?, kill_chain_phase?, evidence?, tags?, assignee_id?, note?}` → 201；`source="manual", engine="manual", alert_uid` 自动生成，`status="new"`，`first_seen=last_seen=now`；`dedup_key=null`。`ioc_id/flow_id/...` 引用不存在 422（`details.field`）。触发 `alert.created`（WS + 通知路由 + 自动关联扫描异步）。 |
| GET | `/alerts/{id}` | viewer+ | 详情（含完整 evidence）。 |
| PATCH | `/alerts/{id}` | analyst+ | `{status?, assignee_id?, severity?, note?, false_positive?, tags?}` → 200。状态机校验：`closed` 只能从 `resolved`/`false_positive` 进入；`new→acknowledged→investigating→resolved→closed`（也允许 new→resolved、acknowledged→resolved 等合理跳跃，但关闭需已解决或误报；非法 → 422 `details.allowed`）。`status=acknowledged` 自动置 `acknowledged_by=当前用户, acknowledged_at=now`；`status=resolved` 置 `resolved_by/at`；`false_positive=true` 时 status 置 `false_positive`（并记 false_positive=true；若 false_positive=false 且 status=false_positive → 置 new）。变更写 `incident_timeline`（若关联事件，`event_type="status_change"`）。发布 `alert.updated`。 |
| DELETE | `/alerts/{id}` | admin | 204；从事件的告警中解除关联并重算 `alert_count`；写审计。 |
| POST | `/alerts/{id}/escalate` | analyst+ | `{title?, summary?, severity?, incident_id?, note?}` → 201（新建事件）或 200（加入已有事件）`{alert, incident, incident_created: bool}`。已有 `incident_id` 且无 `incident_id` 指定 → 409 `details.reason="already_escalated", existing_incident_id`；指定已有 `incident_id` → 关联该事件；未指定 → 新建 Incident（`title=alert.title` 或入参，`severity=alert.severity` 或入参，`src_ip/dst_ip/asset` 取自告警，`affected_asset_ids` 合并，`alert_count=1`，`first_seen=last_seen=alert.last_seen`，`timeline` 写一条 `event_type="alert"` 链接事件，告警 `incident_id` 更新，`incident_uid` 生成）；写审计；发布 `incident.created`（新）或 `incident.updated`。`incident_created` 区分。 |
| POST | `/alerts/bulk-update` | analyst+ | `{ids:[int] (1–500), status?, assignee_id?, false_positive?, note?}` → 200 `{updated, errors:[{id, message}]}`。同 PATCH 校验逐条；不存在的 id 入 errors；返回排序后的 ids。 |
| GET | `/alerts/stats` | viewer+ | 过滤 `start`/`end`（按 last_seen，默认最近 24h）→ `{total, by_severity:{...}, by_status:{...}, by_source:[{source, count}], by_engine:[{engine, count}], open, unassigned, escalated, false_positive, new_24h, resolved_24h, mttr_seconds?, timeline:[{bucket, count, by_severity?}]}`。 |
| POST | `/alerts/batch-delete` | admin | `{ids:[int] (1–500)}` → 200 `{deleted, deleted_ids, missing_ids}`；从事件中解除关联并重算事件统计，写审计 `alert.batch_delete`，发布 `alert.updated`/`incident.updated`。 |
| GET | `/alerts/export` | viewer+ | 按 `/alerts` 同款过滤/排序条件导出明细：`format=csv`（默认，UTF-8 BOM，Excel 直接打开中文不乱码）或 `json`；CSV 列固定为「告警编号、标题、描述、告警类型、严重等级（中文）、告警置信度(%)、状态（中文）、触发规则（规则名·SID/ID/特征）、规则SID、规则ID、AV特征ID、来源、引擎、源地址、源端口、目的地址、目的端口、协议、应用协议、MITRE战术、MITRE技术、杀伤链阶段、命中次数、关联事件ID、关联资产ID、探针ID、首次发生、最近发生、是否误报、备注、标签、证据摘要」，上限 50000 行（超限 422），响应头 `X-Export-Rows`，写审计 `alert.export`。 |

**性能说明（t3）**：`GET /alerts` 与 `GET /incidents` 的筛选、排序与分页在 SQL 侧完成（不使用 Python 全量排序切片），时间/状态/ID 过滤由复合索引支撑；响应键与过滤语义不变。

**告警统计短缓存**：`GET /alerts/stats` 在默认最近 24h 视图（未传 start/end）下会缓存 15 秒结果，缓存键包含 `MAX(Alert.id)/MAX(Alert.updated_at)/COUNT(Alert.id)`，任意告警新增/更新/删除后立即失效；可用 `NDR_ALERT_STATS_CACHE_TTL`（秒，默认 15，`0` 关闭）调整。

**状态枚举/展示**：`new`（新）、`acknowledged`（已确认）、`investigating`（调查中）、`resolved`（已解决）、`closed`（已关闭）、`false_positive`（误报）。

### 12.2 事件

**Incident 字段**：`{id, incident_uid, title, summary, severity, status, priority, risk_score, confidence, attack_type, attack_stage, kill_chain_phases, mitre_tactics, src_ip, dst_ip, affected_asset_ids, alert_count, first_seen, last_seen, assignee_id, created_by, resolved_at, closed_at, tags, extra, alert_ids? (详情), latest_attack_chain? (详情摘要), created_at, updated_at}`。`status` ∈ `open|investigating|contained|resolved|closed`；`priority` ∈ `P1|P2|P3|P4`（或 critical/high/medium/low 一致性：**用 P1–P4?** 简化：`priority` 字符串 `critical|high|medium|low`，默认按 severity 映射）；`risk_score` 0–100；`attack_stage` ∈ KillChainPhase。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/incidents` | viewer+ | 过滤 `q`（title/summary/incident_uid/src_ip/dst_ip/attack_type）、`severity`（多值）、`status`（多值）、`priority`、`attack_type`、`attack_stage`、`src_ip`、`dst_ip`、`asset_id`（affected_asset_ids 数组含）、`assignee_id`、`tag`、`start`/`end`（按 `last_seen`）、`sort`（`-last_seen|-risk_score|-severity|-first_seen` 默认 `-last_seen`）；分页；列表项不含 timeline/comments。 |
| POST | `/incidents` | analyst+ | `{title, summary?, severity, priority?, attack_type?, attack_stage?, status? ("open"), src_ip?, dst_ip?, affected_asset_ids?, alert_ids?: [int] (1–200), tags?, assignee_id?, extra?}` → 201。`alert_ids` 全存在且无既有归属事件（已被其他事件关联 → 409 `details.alert_ids=[...]`）；关联后告警 `incident_id` 更新；`alert_count=len(alert_ids)`；`first_seen/last_seen` 取告警 min/max（无告警则 now）；`risk_score` 按严重度与告警数计算（如 基线 40/60/80/90 + 数量加成，上限 100）；`affected_asset_ids` 合并入参与告警 `asset_id`；timeline 写入 `event_type="note"` "事件创建" 与 `event_type="alert"` 每条；生成 `incident_uid`（`INC-YYYYMMDD-NNNN`）。发布 `incident.created`。 |
| GET | `/incidents/{id}` | viewer+ | 详情 + `latest_attack_chain`（最新 AttackChain 的 `{id, chain_uid, algorithm, confidence, phases, generated_at, node_count, edge_count}` 或 null）+ `comments_count`。 |
| PATCH | `/incidents/{id}` | analyst+ | `{title?, summary?, severity?, status?, priority?, attack_type?, attack_stage?, assignee_id?, tags?, affected_asset_ids?, risk_score?, extra?}` → 200；状态变更写 timeline（`event_type="status_change"`），`status=resolved` 置 `resolved_at`，`closed` 置 `closed_at`（closed 需从 resolved/contained 进入；非法 422）；改派写 timeline（`event_type="assignment"`）。发布 `incident.updated`。 |
| DELETE | `/incidents/{id}` | admin | 204；告警 `incident_id=null`；级联删除评论/时间线/攻击链（节点/边级联）；写审计。 |
| POST | `/incidents/batch-delete` | admin | `{ids:[int] (1–500)}` → 200 `{deleted, deleted_ids, missing_ids, deleted_entries}`；告警解除关联（保留告警），级联删除评论/时间线/攻击链；返回 `deleted_entries`=被解除关联的告警数；写审计 `incident.batch_delete`。 |
| GET | `/incidents/{id}/timeline` | viewer+ | 按 `event_time` 升序（同时间按 id 升序）：`{items:[{id, event_time, event_type, title, description, actor, ref_type, ref_id, detail}], total}`；过滤 `event_type`；不分页（上限 500 条，若更多返回前 500 并 `truncated:true`）。 |
| POST | `/incidents/{id}/timeline` | analyst+ | 手工备注（也允许? 用 `/{id}/comments` 更合适——**timeline POST 仅允许 event_type="note"**，正文 `{title?, description?, detail?}`）→ 201 `{...timeline_entry}`；写审计。发布 `incident.timeline`。 |
| GET | `/incidents/{id}/comments` | viewer+ | `{items:[{id, incident_id, user_id, author, content, created_at}], total}`（升序）。 |
| POST | `/incidents/{id}/comments` | analyst+ | `{content (1–4000)}` → 201；同时写 timeline `event_type="comment"`；发布 `incident.timeline`。 |
| DELETE | `/incidents/{id}/comments/{comment_id}` | author/admin | 204（analyst 只能删自己的；admin 可删任意）。 |
| GET | `/incidents/{id}/alerts` | viewer+ | `{items:[Alert 列表项...], total}`（按 last_seen 降序）。 |
| POST | `/incidents/{id}/alerts` | analyst+ | `{alert_ids:[int]}` → 200 `{linked, alerts, incident}`；告警已有其它事件 409（`details.alert_ids`）；已在当前事件则跳过并计入 `skipped`? 返回 `{linked, skipped, alerts}`。重算 `alert_count`、`first_seen/last_seen`、`affected_asset_ids`、`risk_score`；timeline 追加 `event_type="alert"`；发布 `incident.updated`。 |
| DELETE | `/incidents/{id}/alerts/{alert_id}` | analyst+ | 解除关联（`alert.incident_id=null`），重算计数 → 204；timeline 记 note。 |
| GET | `/incidents/{id}/attack-chain` | viewer+ | 最新链：200 `{chain: AttackChain|null, nodes:[AttackChainNode...], edges:[AttackChainEdge...]}`；无链返回 `{chain:null, nodes:[], edges:[]}`（不 404）。 |
| POST | `/incidents/{id}/attack-chain/rebuild` | analyst+ | `{algorithm? ("time_ip_mitre" 默认；可选值实现可扩展), force?}` → 200 `{chain, nodes, edges}`；覆盖语义：先删除该事件所有旧 AttackChain（节点/边级联），再新建一条最新链；生成后若事件无 `kill_chain_phases` 则更新为链的 phases 并集、`attack_stage` 取链中最早/最显著阶段；发布 `incident.updated` 与 `attack_chain.updated`。算法最少：节点包含该事件所有告警（`kind="alert", phase=告警.kill_chain_phase 或按 alert_type 推断, timestamp=告警.first_seen`）+ 关联流（`kind="flow"`）+ 资产（`kind="asset"`）；节点 `node_key` 稳定（如 `alert:{id}`、`asset:{id}`、`flow:{id}`、`ip:{ip}`）；边：告警相同 src_ip/dst_ip 连接共享 IP 节点、时间序 `leads_to`、同资产归并；阶段顺序按 KillChainPhase 定义。若事件无告警 → 409 `details.reason="incident_has_no_alerts"`（返回 409，不生成空链）。 |


**AttackChainNode 字段**：`{id, chain_id, node_key, phase, label, kind, ref_type, ref_id, timestamp, confidence, is_inferred, mitre_tactic, mitre_technique, evidence, order_index, created_at}`（`evidence` JSON，`is_inferred=true` 表示推断节点，`order_index` 为展示顺序；时间 `timestamp`）。**AttackChainEdge 字段**：`{id, chain_id, src_node_key, dst_node_key, label, relation, confidence, evidence, created_at}`（`evidence` JSON；`relation` 默认 `leads_to`）。**AttackChain 字段**：`{id, chain_uid, incident_id, title, summary, algorithm, confidence, phases, generated_at, window_start, window_end, extra, created_at, updated_at}`（`phases`、`extra` 为 JSON）；列表项的 `node_count/edge_count` 由聚合得到。

| GET | `/attack-chains` | viewer+ | 过滤 `incident_id`、`algorithm`、`start`/`end`（generated_at）、分页；列表项含 `id, chain_uid, incident_id, incident_uid?, incident_title?, title, summary, algorithm, confidence, phases, generated_at, window_start, window_end, node_count, edge_count`。 |
| GET | `/attack-chains/{id}` | viewer+ | 详情含 nodes/edges。 |

> 实现注意：`incidents.affected_asset_ids`、`mitre_tactics`、`kill_chain_phases` 为 JSON 数组；查询 `asset_id` 在 affected_asset_ids 内用 PostgreSQL JSONB 包含／展开（按实现选择 `@>` 或 `jsonb_array_elements`）。事件列表默认 `include` 无 timeline/comments。告警列表 `include=evidence` 仅对细节页。**事件状态机**：`open→investigating→contained→resolved→closed`（允许 open→contained→resolved，investigating→resolved，contained→closed 等向前跳跃；closed 仅从 resolved/contained；resolved 可 reopen 到 investigating（`resolved_at` 清空）？允许 reopened: resolved→investigating 是唯一后退；其它非法 422）。

#### 12.2.1 MITRE ATT&CK 确定性补全（加性，无新字段/无表结构变化）

旧告警常仅落库告警类型、阶段或规则网络线索，`mitre_tactic`/`mitre_technique` 为 NULL，事件汇总随之得到空 `mitre_tactics`。自 2026-12-17 起，`incidents.mitre` 提供无依赖的确定性解析并在写入、汇总、读取时补全；不新增 API 字段、不改数据库列、不需要迁移。

- **优先显式值**：已有 `mitre_tactic`/`mitre_technique`/`mitre_tactics` 保留原文（例如旧数据的 `reconnaissance`）；仅补空项。已有技术而无战术时可由技术反推战术；已有战术与技术不匹配时不拼接推导出的技术。合并按规范化战术去重（`TA####`、英文/中文/下划线别名等价），输出顺序为事件已有值在前、关联告警新增值在后。无法识别的输入返回空而不是猜测。
- **告警**：`GET /alerts`、`GET /alerts/{id}`、`POST /alerts` 返回的 `mitre_tactic`/`mitre_technique`（`alert_to_dict`），以及事件摘要内告警的 `mitre_tactic`（`alert_summary`），是补全后的有效值；`POST /alerts` 创建时会把补全结果落库为空列；升级、事件重算时只为空列回填，不覆盖原值。过滤参数（如 `/alerts?mitre_tactic=`）仍按数据库原列筛选，不扩宽历史匹配语义。AV 命中的新告警同样写入确定性映射，IDS 生成告警时补全其 `alert_kwargs`。
- **事件**：`POST /incidents`、`POST /alerts/{id}/escalate`、关联/解除告警、重建攻击链触发的重算会合并 `incident.mitre_tactics` 与各关联告警的解析战术（按告警 id 升序），为空时再按事件 `attack_type`/标题/摘要/标签/`attack_stage`/阶段推断。重算只加不删：告警被解除、失联（orphan）或无法映射时不清空既有战术历史。`GET /incidents/{id}` 只读地把关联告警并入响应（不写库），所以修复前已存在且字段为空的历史事件也能直接展示；`PATCH /incidents/{id}`、`POST /incidents`、`POST /incidents/{id}/alerts` 的响应同样带补全后的 `mitre_tactics`。`GET /incidents` 列表项不新增字段。
- **攻击链**：重建链时，告警/流/DNS/TLS 节点采用所属告警的解析战术与技术，资产节点取关联告警的有效映射，事件 `mitre_tactics` 合并；`GET /incidents/{id}/attack-chain` 读取历史节点时，若该节点两个字段仍都为空，则以其 `phase` 调用同一确定性映射补全（只读）。日志节点仅在已匹配告警时填入告警映射。

**确定性映射（按顺序匹配；代表性规则）**

1. 精确 `alert_type`（次为 `category`/证据分类）表：`sql_injection`/`sqli` → TA0001 Initial Access / T1190；`xss` → TA0002 Execution / T1059.007；`command_execution`/`command_injection`/`rce` → TA0002 / T1059；`powershell` → TA0002 / T1059.001；`webshell` → TA0003 / T1505.003；`path_traversal`/`exploit`/`web_attack` → TA0001 / T1190；`port_scan`/`scan` → TA0007 / T1046；`host_sweep` → TA0007 / T1018；`recon`/`reconnaissance` → TA0043 / T1595；`brute_force`/`failed_login`/`password_spray` → TA0006 / T1110；`c2`/`beacon`/`command_and_control`/`trojan_activity` → TA0011 / T1071；`dns_tunnel` → TA0011 / T1071.004；`dga` → TA0011 / T1568.002；`icmp_tunnel` → TA0011 / T1572；`tor` → TA0011 / T1090.003；`data_exfiltration` → TA0010 / T1041；`lateral_movement` → TA0008 / T1021；`ransomware` → TA0040 / T1486；`coin_mining` → TA0040 / T1496；`wiper` → TA0040 / T1485；`ddos` → TA0040 / T1498；`phishing` → TA0001 / T1566；`credential_dump`/`credential_theft`/`mimikatz` → TA0006 / T1003；仅有战术的 `credential_access`、`persistence`、`privilege_escalation`、`defense_evasion`、`impact`、`execution`、`discovery`、`collection` 等在表中不臆造技术。
2. 关键词（大小写不敏感，扫描 `alert_type`/阶段/标题/描述/规则名/分类/标签及证据里的 `rule_name`/`signature_name`/`malware_family`/`category`/MITRE 名称；下划线按空格归一）：勒索/ransom → TA0040 / T1486；挖矿/coin miner/xmrig → TA0040 / T1496；webshell → TA0003 / T1505.003；mimikatz/lsass → TA0006 / T1003；DNS 隧道 → TA0011 / T1071.004；DGA → TA0011 / T1568.002；一般隧道 → TA0011 / T1572；C2/Cobalt Strike/Meterpreter/beacon/木马家族 → TA0011 / T1071；反弹 shell → TA0011（无技术）；数据外泄 → TA0010 / T1041；横向/psexec → TA0008 / T1021；SQL 注入 → TA0001 / T1190；XSS → TA0002 / T1059.007；PowerShell → TA0002 / T1059.001；命令注入/代码执行 → TA0002 / T1059；目录穿越 → TA0001 / T1190；钓鱼 → TA0001 / T1566；暴力破解/登录失败 → TA0006 / T1110；端口/漏洞扫描 → TA0007 / T1046；主机发现 → TA0007 / T1018；侦察 → TA0043 / T1595；后门/持久化 → TA0003；提权 → TA0004；混淆/加壳 → TA0005 / T1027；宏/脚本投放 → TA0002 / T1059。
3. 最后用 `kill_chain_phase` 兜底：`recon` → TA0043；`initial_access` → TA0001；`execution` → TA0002；`persistence` → TA0003；`privilege_escalation` → TA0004；`defense_evasion` → TA0005；`credential_access` → TA0006；`discovery` → TA0007；`lateral_movement` → TA0008；`collection` → TA0009；`command_and_control` → TA0011；`exfiltration` → TA0010；`impact` → TA0040；`unknown` 与无匹配 → 空。

输出约定：推断值使用规范 `TA####` 战术码，前端 `tacticLabel` 按既有 `TA0043/...` 标签表渲染中文名，老值（英文 snake 名、中文名）兼容保留。测试见 `src/backend/tests/incidents/test_mitre_mapping.py`、`test_incident_mitre.py` 与 `src/frontend/src/pages/events/EventDetailPage.mitre.test.tsx`、`src/frontend/src/pages/screen/AttackChainPage.mitre.test.tsx`。

### 12.3 关联规则

**CorrelationRule 字段**：`{id, name, description, enabled, priority, conditions, group_by, window_seconds, min_alerts, severity, attack_type, mitre_stages, is_builtin, created_by, created_at, updated_at}`。

- `conditions`：`{operator:"and"|"or", items:[{field, op, value}]}`；`field` 白名单（对告警字段）：`source, engine, alert_type, severity, status, src_ip, dst_ip, src_port, dst_port, protocol, app_protocol, kill_chain_phase, mitre_tactic, mitre_technique, rule_sid, asset_id, false_positive, tags, probe_id`。`op` ∈ `eq, ne, in, not_in, contains, startswith, endswith, gte, lte, exists`（`in/not_in` 的 value 为数组；`exists` value 为 bool；`gte/lte` 用于 severity 等级序数或数值字段；`contains` 对 tags 数组或字符串子串）。未知 field/op → 422。
- `group_by`：告警字段名数组（如 `["src_ip"]`、`["asset_id","attack_type"]`、`["src_ip","dst_ip"]`）；空数组=按 `attack_type`+无分组（所有匹配告警合并到同一事件候选）— 允许空但至少需有 `min_alerts≥2`? 允许任意，`group_by=[]` 表示全部匹配告警同组（用于演示）。
- `window_seconds` 30–86400（默认 600）；`min_alerts` 2–100（默认 2）；`severity` 事件严重度（默认 high）；`attack_type`（字符串，如 "port_scan_chain"，默认规则名）；`mitre_stages` 字符串数组（默认 []）。
- 语义：关联扫描（后台每 10–30s，或手动 run）对最近 `window_seconds` 内且不符合条件/已有事件? — 规则对**未关联事件（incident_id is null）且非 false_positive** 的告警中满足 conditions 的记录，按 group_by 分组、窗口 `window_seconds`（以扫描时刻-end 或告警 first_seen 滑动窗口）、分组内告警数 ≥ `min_alerts` → 创建 Incident（若同规则同组已有 open/investigating 事件且窗口重叠则把新告警并入该事件而非新建）并关联告警；写 timeline；`attack_type` 入事件；`alert_count` 更新；`kill_chain_phases` 取告警阶段并集；发布 `incident.created/updated`；内置规则（`is_builtin=true`，如"同源多告警聚合""跨阶段攻击链""暴力破解→横向"）随代码 seed（t10 或 t18）。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/correlation-rules` | viewer+ | 列表（按 priority 升序，num 越小越先）：`{items, total, page, ...}`；过滤 `enabled`、`is_builtin`、`q`。 |
| POST | `/correlation-rules` | admin | 字段同上（除 `is_builtin`/`created_by`）→ 201；name 唯一 409；`is_builtin=false`。 |
| GET | `/correlation-rules/{id}` | viewer+ | 详情。 |
| PATCH | `/correlation-rules/{id}` | admin | 内置规则**仅可改 `enabled`、`priority`**（其它字段出现 → 409 `details.reason="builtin_immutable"`）；自定义规则可改 `name, description, enabled, priority, conditions, group_by, window_seconds, min_alerts, severity, attack_type, mitre_stages`。200。 |
| DELETE | `/correlation-rules/{id}` | admin | 仅自定义 → 204；内置 409。 |
| POST | `/correlation-rules/{id}/run` | analyst+ | `{lookback_seconds? (默认 3600，范围 60–86400)}` → 200 `{rule_id, scanned_alerts, incidents_created, alerts_linked, incidents:[{id, incident_uid, title, severity}], duration_ms}`。 |

---

## 13. dashboards（态势大屏与控制台聚合数据）

域：dashboards（soc t10）｜前缀 `/dashboards`｜读 viewer+（全部 GET）｜大屏 `/screen/*` 为前端路由，数据经这些端点 + WS `stats.tick` 等。

公共查询：`window` ∈ `5m|15m|30m|1h|6h|24h|7d|30d|realtime`（**默认 `realtime`**；新增 `5m`/`15m`/`30m` 短时窗口，桶步长分别为 15s/30s/60s；**默认 `realtime`**，固定最近 60 秒；未传 `window` 且未传 `start`/`end` 时按 realtime），可选 `start`/`end`（同时提供时优先于 window；跨度 ≤ 90 天，违规 422）。兼容规则：未传 `window` 但显式传 `start` 和/或 `end` 时按 `custom` 处理（不触发 realtime_fixed_window；仅传 `end` 时 `start = end - 24h` 保持旧回退跨度）；显式 `window=1h|6h|24h|7d|30d` 行为不变；仅当显式 `window=realtime` 且同时传 start/end 时返回 422 `details={field:"window", reason:"realtime_fixed_window"}`。响应统一带 `window`（或 start/end）、`generated_at`、`realtime`、`refresh_after_ms`（realtime 为 3000，其余为 null）、`degraded?`。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/dashboards/overview` | 概览：`{kpi:{alerts_total, alerts_open, alerts_critical, alerts_high, incidents_active, incidents_new, flows_total, bytes_total, packets_total, assets_total, assets_at_risk, probes_online, probes_total, iocs_active, iocs_hits, files_malicious, blocked_actions?}, trends:[{bucket, alerts, incidents, priority? no}], severity_distribution:[{severity, count}], top_sources:[{source, count}], top_alert_types:[{alert_type, count, engine}], recent_alerts:[AlertSummary≤10], recent_incidents:[IncidentSummary≤10], top_risky_assets:[{id, ip, hostname?, risk_score, risk_level, alert_count}≤10], health:{status, components:{database, capture, scheduler, websocket, probes:{online,total}}, degraded?}}`。`trends` 桶按窗口：1h/6h → 5min；24h → 1h；7d → 6h（或 1d? 7d 用 6h 或日——约定：24h→1h、7d→6h、30d→1d）；`kpi.flows_total/bytes_total` 取自窗口内 flows 聚合。 |
| GET | `/dashboards/traffic` | 流量态势：`{kpi:{flows, bytes, packets, avg_bytes_per_flow?, top_protocols?}, timeline:[{bucket, bytes, packets, flows}], protocol_distribution:[{protocol, bytes, flows}], app_protocol_distribution:[{app_protocol, flows}], direction_distribution:[{direction, flows, bytes}], top_conversations:[{src_ip, dst_ip, dst_port?, app_protocol, bytes, packets, flows}≤10], top_assets:[{asset_id, ip, hostname?, bytes_out, bytes_in, flows}≤10], top_ports:[{port, flows}≤10]`。 |
| GET | `/dashboards/threats` | 威胁态势：`{kpi:{alerts_total, alerts_open, alerts_critical, alerts_high, new_24h?, false_positive_rate?: number, mttr_seconds?, active_incidents, ioc_hits, ids_hits? / av_hits?}, timeline:[{bucket, count, critical?, high?}], severity_distribution, source_distribution:[{source, count}], engine_distribution:[{engine, count}], attack_type_top:[{attack_type, count, severity?}], mitre_distribution:[{tactic, technique?, count}], kill_chain_distribution:[{phase, count}], top_attackers:[{ip, count, max_severity?}≤10], top_targets:[{ip, asset_id?, count, hostname?}≤10], recent_alerts:[AlertSummary≤10], recent_incidents:[IncidentSummary≤10]`。 |
| GET | `/dashboards/topology` | 网络拓扑（供大屏拓扑图/关系图）：`{nodes:[{id, kind:"asset"|"ip"|"probe", label, ip?, hostname?, device_type?, risk_score?, risk_level?, alert_count?, status?, importance?, is_internal?, href? (/assets/{id} 或 /search?ip=...), x?, y?, group?}], edges:[{source, target, bytes, packets, flows, protocol?, app_protocol?, alert_count?, direction?, severity?}], meta:{max_nodes, truncated, scope?}, generated_at}`。节点 id 规则：`"asset:{id}"`、`"ip:{ip}"`、`"probe:{node_id}"`。聚合：窗口内 flows 按 src/dst 资产（无资产按 IP，外部 IP 归 ip 节点，仅保留 top N 有流量的 IP）聚合；边按 (src,dst) 对聚合（合并 app_protocol 取代表/计数）；节点上限默认 80（可 `limit` ≤ 200，默认 80），边上限 300；超限时按流量/告警权重截断并 `meta.truncated=true`。拓扑布局由前端力导向/同心圆计算，后端不返回 x/y（可省略）。`include_probes` 默认 true。 |
| GET | `/dashboards/geo` | 地理态势：`{points:[{ip, country_code, country_name, city?, latitude, longitude, is_internal, flows, bytes, alerts, threat_level? ("malicious"|"suspicious"|"normal"), asn?, as_org?, top_attack_types?:[string]}] (≤200), arcs:[{src_ip, dst_ip, src_latitude, src_longitude, dst_latitude, dst_longitude, src_country?, dst_country?, bytes, flows, severity?} (≤100)], countries:[{country_code, country_name, flows, bytes, alerts}], internal_assets:{with_location, total}? , degraded: bool, geo_source: "db"|"demo_seed"|"none", geoip:{available: bool, source: "builtin"|"upgrade"|null, version, record_count, source_name, updated_at}, has_traffic: bool, has_public_traffic: bool, public_ip_count: int, unmatched_public: int, generated_at}`。`geoip`/`has_traffic`/`has_public_traffic`/`public_ip_count`/`unmatched_public` 为加性诊断字段：区分「GeoIP 数据集缺失」与「GeoIP 已生效但当前时间窗无流量/仅有内网流量」；`geo_source` 与 `degraded` 旧语义保持不变（无流量或无公网命中时仍可能为 `none`/`true`）。流程：用 flows 的 src/dst country/city 或经纬度（无经纬度则查 `geoip_records` CIDR→lat/lon；无则按 country 首都近似坐标内置表）；内网 IP 标记 `is_internal=true` 不参与弧线（或归本地集群节点）；无 GeoIP 数据/未启用 → 所有公网 IP 归 "未知"（country_code="XX", lat/lon null），`degraded=true, geo_source="none"`，仍返回 200；演示数据启动时载入内置演示 GeoIP 段（`geo.demo_seed_enabled`）→ `geo_source="demo_seed"` 或实际使用内置 `geoip_records.source="demo"` 标记 `geo_source="db"`? 约定：`geo_source` ∈ `"db"`（geoip_records 有匹配）、`"demo_seed"`（仅演示种子数据）、`"none"`（完全无数据）。 |
| GET | `/dashboards/attack-chains` | 攻击链总览（大屏攻击链面板）：`{chains:[{id, chain_uid, incident_id, incident_title, title, summary, severity?, algorithm, confidence, phases:[{phase, count, label?}] 或 KillChainPhase 数组, node_count, edge_count, generated_at, nodes:[AttackChainNode], edges:[AttackChainEdge]}], window?, total, degraded?}`。取最近 `limit`（默认 5，最大 20）条最新链（可按 `incident_id`/`incident_uid`/`min_confidence` 过滤）；无链返回空数组 200。 |

**实时模式（`window=realtime`，t60 加性扩展，t77 起为默认）**：六个聚合端点（overview/traffic/threats/topology/geo/attack-chains）均接受 `window=realtime`，且未传 `window` 且未传 `start`/`end` 时默认即 realtime；固定窗口 `[now-60s, now)`、5 秒桶（12 个桶）；响应顶层新增 `realtime=true` 与 `refresh_after_ms=3000`（非 realtime 为 `false`/`null`）。realtime 请求**绕过结果缓存**（每次调用实时查询，不与其他窗口共享缓存）；同一时刻其余窗口的缓存键含窗口参数，互不串用。非 realtime 的 attack-chains 仍按 `AttackChain.generated_at ∈ [start,end)` 过滤；realtime 下按攻击链或其关联事件的 `generated_at/updated_at/last_seen` 任一落入窗口即命中。topology 的 `realtime`/`refresh_after_ms` 位于响应顶层（其 `meta` 仍只含 max_nodes/truncated/scope/include_probes/node_count/edge_count）。

**GET `/dashboards/realtime-status`**（viewer+，只读、不写审计、不新增表、永不 5xx）：`{generated_at, refresh_after_ms:3000, status:"live"|"degraded", degraded_reasons:[string], capture:{status, ready, degraded_reasons, active_task?, interface?, last_packet_at?, recent_packets, receiving, live_tasks}, websocket:{available, connections}, probes:{online, total}, traffic:{flows, bytes, packets, bytes_per_second, packets_per_second, flows_per_minute}, threats:{alerts_new, alerts_critical_new, alerts_high_new, alerts_open_critical, incidents_active, incidents_new}, latest_alert_at, latest_flow_at}`。固定窗口 `[now-60s, now)`；速率 = 窗口计数 / 60 秒，保留 2 位小数。`status="live"` 仅当 `capture.ready=true` 且 websocket 协议可用且无 `database_error`/`traffic_query_error`/`threats_query_error`；`capture` 复用 `capture.capture_health`，`websocket.available` 来自 `websocket_runtime_info()`（协议库可用性），`connections` 为当前 WS 连接数；`probes`/`traffic`/`threats` 查询异常时该项归零并追加降级原因（`database_error`、`health_error`、`websocket_unavailable`、`websocket_error`、`traffic_query_error`、`threats_query_error`），HTTP 仍 200。`latest_alert_at`/`latest_flow_at` 无数据为 `null`，不伪造。

**大屏刷新约定**：前端大屏每 15–30s 轮询对应端点 + WS 增量触发重拉（alerts/incidents 事件到达时 debounce 5s 重拉）；`stats.tick`（约 5s）只更新轻量 KPI（`alerts_last_hour, active_incidents, probes_online, flows_per_sec, generated_at`），不替代全量快照。realtime 模式建议按 `refresh_after_ms`（3000ms）轮询，并以 `GET /dashboards/realtime-status` 的 `status`/`degraded_reasons` 决定是否降级展示。

**性能说明（t3）**：非 realtime 快照缓存 TTL 由 `NDR_DASHBOARD_CACHE_TTL`（秒，默认 30，`0` 关闭）控制；相对窗口（1h/6h/24h/...）的 `start`/`end` 不进入缓存键，绝对时间窗保持独立键。数据版本戳由一条 UNION ALL 查询计算，realtime 请求始终绕过缓存；`GET /dashboards/realtime-status` 的流量/威胁聚合由 9 条语句合并为 3 条（流量 1 + 告警/事件各 1），其余健康/探针查询与响应字段不变。详见 [PERFORMANCE.md](PERFORMANCE.md)。

**性能与缓存补充（t6）**：`NDR_CACHE_BACKEND=redis` 可启用可选的共享快照 L2（Redis），与进程内 L1 组合；默认 `memory` 不引入新依赖。L2 只缓存非 realtime、TTL>0 的快照，值为 JSON，键带 `NDR_REDIS_KEY_PREFIX`（默认 `ndr:dash:`）；Redis 不可用、`redis` 包未安装、超时（默认 0.2s）或命令报错时 fail-open：进入 `NDR_REDIS_RETRY_SECONDS`（默认 30s）熔断，回退本地 L1 或重建，接口响应与错误语义不变。同一快照的并发重建等待上限由 `NDR_DASHBOARD_INFLIGHT_WAIT`（秒，默认 120，夹取 1–600）控制。响应键、分页与 facets 语义不变：`/search/facets` 每个字段的 top-10 及并列排序（count 降序，值文本升序）与旧实现逐项一致，flows 的 6 个分面字段由 6 条 GROUP BY 合并为 1 条语句；单 scope 检索的 `total` 改为不相关标量子查询计算，仍为过滤后全部匹配数，与分页无关。排序/分页语义不变；`q` 关键字仍对 flows 文本列做 LIKE 全表匹配，没有索引加速。详见 [PERFORMANCE.md](PERFORMANCE.md) §9、§12 与 [STORAGE_ARCHITECTURE.md](STORAGE_ARCHITECTURE.md)。

**大库长窗口快照（t17）**：`/dashboards/traffic`、`/dashboards/geo`、`/dashboards/topology` 在命名窗口 ≥24h 且 `max(flows.id) ≥ NDR_DASHBOARD_SNAPSHOT_MIN_FLOWS`（默认 100000）时改为“先返回本地快照、后台单飞重建”：快照在 `<data_dir>/dashboard_snapshots/` 下按 key 存 JSON。TTL（默认 300s）内的快照直接返回；过期快照仍先返回并带 `snapshot_stale: true`，由一个后台线程重建。首次没有任何快照时，请求最多等待 `NDR_DASHBOARD_SNAPSHOT_WAIT`（默认 8s，夹取 0–60），超时返回既有 `degraded: true` 形状的空占位并附加 `computing: true`（traffic：`kpi` 全 0、`timeline` 全 0 桶、各列表为空；geo：`points/arcs/countries` 为空、`geo_source: "none"`、`has_traffic: false`；topology：`nodes/edges` 为空，`meta` 保留），后台继续构建，后续请求即可命中。快照响应附加 `snapshot_age_ms`。`window/start/end/generated_at/realtime/refresh_after_ms` 等既有字段不变；小库、1h/6h、realtime 与显式 `start`/`end` 仍同步计算。设置 `NDR_DASHBOARD_SNAPSHOT=0` 可整体关闭快照路径回到同步构建。详见 [PERFORMANCE.md](PERFORMANCE.md) §9。

**t21 覆盖索引、后台刷新与统计补充**：`/dashboards/traffic` 同步路径（小库、自定义窗口或关闭快照时）改为在 `ix_flows_traffic_cover` 上由 SQL 完成 KPI、协议/应用/方向分布、时间线、端口、会话与资产聚合，不再把长窗口原始行读入 Python 累加；响应字段与形状不变。`top_ports` 同流数时仍按最早出现时间（扫描 `start_time` 顺序）再按端口升序，`top_assets` 按出站+入站字节总数降序、并列按资产 ID 升序（与旧的 Python `Counter.most_common`/稳定排序语义对齐）。`top_conversations` 的排序在合成库上 digest 等价，但极端并列次序未单独回归。若数据库尚未补建覆盖索引，服务端自动回退旧 ORM 聚合，不改变结果语义。大库长窗口快照的后台重聚合同一进程串行（同一时刻一个重构建，其它键仍是 `computing` 占位而非并行堆叠），同一快照成功构建后默认至少间隔 `NDR_DASHBOARD_SNAPSHOT_MIN_REFRESH=30s` 才允许再次刷新；响应字段、TTL stale-while-revalidate 语义不变。`GET /distributed/stats` 的 `batches_24h`/`bytes_24h`/`last_batch_at` 改由 SQL 聚合按状态求计数/字节/最大时间，返回结构（`nodes,batches_24h,records_24h,bytes_24h,backlog_total,dropped_total,last_batch_at`）与旧实现一致；旧库未补索引时回退到可移植的分组查询。新增分索引仅加速探针来源的 24h 记录统计。详见 [PERFORMANCE.md](PERFORMANCE.md) §13。

---

## 14. response（响应处置、防火墙适配器、策略）

域：response（ai-response t11）｜模型：firewall_devices、response_policies、response_actions、response_action_logs｜前缀：`/response`｜读 viewer+；创建/重试/回滚/取消 analyst+；防火墙设备/策略/审批 admin。

### 14.1 厂商与防火墙设备

`GET /response/vendors`（viewer+）→ 200 `{items:[{vendor, display_name, adapter_type, live_supported:bool, notes, default_port?, config_fields:[{name, label, type:"string"|"password"|"number"|"bool"|"textarea"|"json", required, placeholder?, help?}], supported_actions, unsupported_actions, preset_version, verified_on_device, docs_url, capabilities, response_check, field_mapping, command_templates}]}`。共 11 个预设（与 `enums.FirewallVendor` 一致：10 家国产厂商 + 1 个通用预设）：

- **6 家专用 REST 模板预设**（内置路径/请求模板与响应成功判定，可按设备编辑）：`huawei_usg`（华为 USG）、`sangfor_af`（深信服 NGAF/AF）、`qianxin`（奇安信网神）、`hillstone`（山石网科 Hillstone）、`h3c`（华三 H3C SecPath）、`dbappsecurity`（安恒信息·明御防火墙，`block_session` 不支持）。
- **3 家通用 REST 字段映射预设**：`topsec`（天融信）、`nsfocus`（绿盟）、`dptech`（迪普科技）——`adapter_type="rest"`，默认路径分别为 `/api/v1/topsec`、`/api/v1/nsfocus`、`/api/v1/dptech`，需按实际设备在 `field_mapping` 中配置动作路径/方法与请求体模板。
- **1 家 webhook 预设**：`venustech`（启明星辰，`adapter_type="webhook"`）。
- **1 个通用预设**：`generic`（通用 REST/模板适配，`adapter_type="webhook"`）。

所有预设 `verified_on_device=false`（未对真实硬件逐型号验证），能力元数据由 `field_mapping`/`response_check` 推导；`adapter_type` ∈ `rest|webhook|ssh_cli|command_template|mock`。**默认所有设备 `mode="simulated", is_simulated=true`**。

**FirewallDevice 字段**：`{id, name, vendor, model, adapter_type, mode, is_simulated, base_url, host, port, username, has_password, password? (永不回显), has_api_key, api_key? (永不回显), verify_tls, timeout_seconds, field_mapping, command_templates, device_group, enabled, last_test_at, last_test_status, last_test_message, created_at, updated_at}`。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/response/vendors` | viewer+ | 内置防火墙厂商预设列表（6 家专用 REST 模板、3 家通用 REST 映射、1 家 webhook、`generic`；字段与能力说明见本节开头）。 |
| GET | `/response/firewalls` | viewer+ | 过滤 `vendor`、`mode`、`enabled`、`q`（name/host/base_url）；分页。 |
| POST | `/response/firewalls` | admin | `{name, vendor, model?, adapter_type? (默认 mock 或按 vendor 推荐), mode? ("simulated" 默认；"live" 需环境 NDR_RESPONSE_LIVE_ENABLED=true 且设置 response.live_enabled=true，否则 409 LIVE_MODE_DISABLED), base_url?, host?, port?, username?, password?, api_key?, verify_tls? (默认 true), timeout_seconds? (1–60 默认 10), field_mapping?, command_templates?, device_group?, enabled? (默认 true)}` → 201。`mode="simulated"` 强制 `is_simulated=true`；`mode="live"` `is_simulated=false`，需提供 base_url（rest/webhook/command_template）或 host+port（ssh_cli）——缺失 422。`command_templates` 结构：`{block_ip: {steps:[{method:"POST"|"GET"|"PUT"|"DELETE", url:"/api/...", headers?:{...}, body?: "{...}"}]}, unblock_ip:{...}, block_domain:{...}, ...}` 模板变量 `{{ip}}`, `{{domain}}`, `{{url}}`, `{{target}}`, `{{action}}`；未提供则用内置默认模板（按 vendor）。`rest` 适配器使用 `field_mapping`（如 `{block_ip:{method, path, body_template, headers?, success_codes?, response_path?}}`）。 |
| GET | `/response/firewalls/{id}` | viewer+ | 详情（含 `has_password`, `has_api_key`，不含明文）。 |
| PATCH | `/response/firewalls/{id}` | admin | 可改除 `vendor` 外字段；`password/api_key` 省略不变、`""` 清空；`mode` 改为 `live` 同样校验环境与设置（409 LIVE_MODE_DISABLED）。200。 |
| DELETE | `/response/firewalls/{id}` | admin | 被 `response_actions.firewall_device_id` 或 `response_policies.device_id` 引用 → 409（`details.referenced_by`）；否则 204。 |
| POST | `/response/firewalls/{id}/test` | admin | 连通性测试（模拟模式不发起网络请求，返回 `simulated:true, ok:true`；真实模式发只读测试请求，超时 10s）：200 `{ok, status:"ok"|"failed"|"simulated", mode, message, latency_ms, simulated, checked_at}` → 更新 `last_test_*`。 |

### 14.2 响应策略

**ResponsePolicy 字段**：`{id, name, description, enabled, mode, conditions, action_type, device_id, dry_run, priority, created_by, created_at, updated_at}`。`mode` ∈ `approval|auto|dry_run`；条件结构同关联规则：`{operator:"and"|"or", items:[{field,op,value}]}`，`field` 白名单为告警字段：`severity, alert_type, source, engine, src_ip, dst_ip, dst_port, protocol, kill_chain_phase, mitre_tactic, confidence, ioc_id, asset_id`；`op` 同 §12.3。`action_type` ∈ ResponseActionType；`device_id` 必填（指向 enabled 设备）；`dry_run` 默认 true；`priority` 越小越优先（默认 100）。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/response/policies` | viewer+ | 列表过滤 `enabled`、`mode`、`action_type`、`device_id`、分页；默认按 priority 升序。 |
| POST | `/response/policies` | admin | `{name, description?, enabled? (默认 false), mode? ("approval" 默认), conditions, action_type, device_id, dry_run? (默认 true；mode="dry_run" 时强制 true), priority? (0–1000 默认 100)}` → 201；name 唯一 409；conditions 校验同规则（未知字段 422）；device 不存在 422。 |
| GET/PATCH/DELETE | `/response/policies/{id}` | admin | 同字段；DELETE：存在未终态动作（pending_approval/pending/running）引用该策略 → 409，否则把引用动作的 `policy_id` 置 null 后删除 → 204。 |

### 14.3 响应动作

**自动触发语义**（t11 实现，供后端内部）：告警创建（或升级）时，遍历 enabled 策略按 priority 升序匹配 conditions；对首个匹配策略：若 `mode="dry_run"` 或 `policy.dry_run=true` → 创建 `dry_run=true` 动作并**立即模拟执行**（不真实下发，status=`success`，`is_simulated=true`）；否则若 `response.require_approval=true`（默认）或设备/live 为真实 → 创建 `status="pending_approval"`；若 `response.require_approval=false` 且设备 `is_simulated=true` 且 `mode="auto"` → 自动执行（模拟成功）。真实(live)动作**永远** `pending_approval`（即使策略 mode=auto 或 require_approval=false）。动作创建发布 `response.updated`；完成发布 `response.updated` 并写审计。

**ResponseAction 字段**：`{id, action_uid, action_type, target_type, target_value, target_asset_id, firewall_device_id, firewall_device_name?, incident_id, alert_id, policy_id, status, approval_status, is_simulated, dry_run, parameters, result, error_message, retry_count, max_retries, rollback_of_id, requested_by, requested_by_name, approved_by, approved_by_name, approved_at, started_at, finished_at, created_at, updated_at, logs? (详情含)}`。`target_type` ∈ `ip|domain|url|session|host|asset`；映射：block_ip/unblock_ip→ip；block_domain/unblock_domain→domain；block_url/unblock_url→url；block_session→session；isolate_host/restore_host→host。`approval_status` ∈ `not_required|pending|approved|rejected`。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/response/actions` | viewer+ | 过滤 `status`（多值）、`action_type`、`firewall_device_id`、`incident_id`、`alert_id`、`is_simulated`、`dry_run`、`approval_status`、`requested_by`、`start`/`end`（created_at）、`q`（target_value/action_uid）、分页；默认 `sort=-created_at`。列表不含 `logs`（可 `include=result`）。 |
| POST | `/response/actions` | analyst+ | `{action_type, target_value?, target_asset_id?, target_type?, firewall_device_id? (或 policy_id；至少其一), incident_id?, alert_id?, policy_id?, parameters?, dry_run?, reason?, confirm_token? (也可头 X-Confirm-Token)}` → 201 `{...action}`。校验：`action_type` 合法；`target_value` 格式（ip/domain/url/session/host）非法 422；设备/policy 不存在 422；设备 enabled=false → 422；**自身保护**：禁止对管理口 IP、回环的 block_ip/isolate_host → 400 `TARGET_BLOCKED`（`details.reason="protected_target"`；保护名单：`127.0.0.0/8`、`::1`、管理口 IP、设置 `response.protected_targets` 数组可配，默认含管理口 IP）。**隔离/恢复**：`isolate_host/restore_host` 需 `X-Confirm-Token`（action=`host.isolate`/`host.restore`，target=host 标识，即 target_value 或 asset id）；且需 env `NDR_HOST_OPS_ENABLED=true` 与设置 `host.ops_enabled=true`——功能关闭 → 409 `HOST_OPS_DISABLED`；功能开启 → 校验令牌，缺失/无效 → 428 CONFIRMATION_REQUIRED；功能开启且 Linux → 真实执行（仍受审批/实时开关约束）；功能开启但非 Linux → **模拟执行**（`result.executed=false, result.simulated=true`）。审批语义：`dry_run=true` → 立即模拟执行（success, result.simulated=true, result.dry_run=true）；需审批（真实设备动作，或 `response.require_approval=true` 且非 dry_run）→ `status="pending_approval", approval_status="pending"`（不消耗 confirm_token；审批通过时若为 isolate/restore 需在 approve 时带 token）；`require_approval=false` 且模拟设备且非 dry_run → 立即执行模拟（success）。发布 `response.updated`；写审计。 |
| GET | `/response/actions/{id}` | viewer+ | 详情含 `logs:[{id, attempt, status, is_simulated, request, response, error, duration_ms, created_at}]`、`result`。 |
| POST | `/response/actions/{id}/approve` | admin | 仅 `status="pending_approval"`；`{note?}`，isolate/restore 需头 X-Confirm-Token（action 匹配、target 匹配）→ 执行（模拟或 live）：200 最终动作（模拟成功 status="success", approval_status="approved", approved_by/at；live 调用适配器，成功 success，失败 failed + error_message + logs）。非待审批 409 `details.reason="not_pending_approval"`。发布 `response.updated`。 |
| POST | `/response/actions/{id}/reject` | admin | 仅 pending_approval：`{reason?}` → 200 `{status:"rejected", approval_status:"rejected", error_message?}`；写日志（status="skipped"）。 |
| POST | `/response/actions/{id}/cancel` | requester/admin | 仅 `pending_approval|pending`（未开始执行）→ 200 `status="cancelled"`；其它 409。 |
| POST | `/response/actions/{id}/retry` | 模拟: analyst+；真实(live): admin | 仅 `status="failed"` 且 `retry_count < max_retries`：retry_count+1 重新执行（live 需已审批；isolate/restore 且 live 需请求带新 confirm_token；模拟无需）；200 最终动作；不可重试 409（`details.reason="not_retryable"|"max_retries_exceeded"`）。 |
| POST | `/response/actions/{id}/rollback` | analyst+（live 动作回滚需 admin；模拟动作 analyst+ 可） | 仅 `status="success"` 且 action_type 有反向动作（block_ip↔unblock_ip、block_domain↔unblock_domain、block_url↔unblock_url、isolate_host↔restore_host；block_session 无反向 → 409 `details.reason="not_reversible"`）；已有 `rollback_of_id` 指向它的成功补偿动作 → 409 `details.reason="already_rolled_back"`。创建补偿动作（`rollback_of_id=原 id`，目标参数同原动作，`dry_run` 继承原动作，审批语义同 POST /actions；若即时自动执行（dry_run 或 require_approval=false 且模拟）成功 → 原动作 `status="rolled_back"`；否则补偿动作进入 `pending_approval`，原动作保持 `success`，待补偿动作审批并执行成功时才置 `rolled_back`，补偿失败/被拒时原动作保持 `success`）。响应 201 `{action: 补偿动作, original_action_id, original_status}`。 |
| GET | `/response/actions/{id}/logs` | viewer+ | `{items:[ResponseActionLog...], total}` 升序。 |
| GET | `/response/stats` | viewer+ | 过滤 `start`/`end`（created_at，默认最近 7 天）→ `{total, by_status:{...}, by_action_type:[{action_type, count, success, failed}], by_device:[{device_id, name, vendor, count}], simulated, live, pending_approval, avg_duration_ms?, timeline:[{bucket, count}]}`。 |

**状态机**：`pending_approval → (approve) → running → success|failed`；`pending_approval → rejected`；`pending_approval|pending → cancelled`；`failed → (retry) → running → success|failed`；`success → rolled_back`（补偿成功后）；`pending` 用于已批准/无需审批、排队中（异步执行或 live 调用前）。所有转换写 `response_action_logs`（attempt 从 1 递增）。

### 14.4 适配器与安全边界（实现约定）

- **模拟模式（默认）**：任何 `is_simulated=true` 的设备绝不发起外部网络请求；返回确定性结果 `result={simulated:true, executed:false, vendor, adapter_type, action_type, target, message:"模拟执行成功（未下发到真实设备）", would_request?: {...}}`；`ResponseActionLog` `status="simulated", is_simulated=true`。`live` 模式调用真实设备适配器（rest/webhook/ssh_cli/command_template），失败记录错误并允许重试；**live 模式必须同时满足**：环境 `NDR_RESPONSE_LIVE_ENABLED=true`、设置 `response.live_enabled=true`、设备 `mode="live"`、管理员在 approve 时确认。保存设备时校验 env+setting（不满足 409 LIVE_MODE_DISABLED）；执行时若设置被关闭亦 409 LIVE_MODE_DISABLED。SSH CLI 仅当部署环境具备 paramiko 时可用（可选依赖；不具备 → adapter 测试失败/422 说明）。
- **SSRF 防护（T32）**：`base_url` 仅 http/https；live 模式经统一出站守卫校验（`app/core/outbound.py`）——禁止回环、私网、链路本地、云元数据、CGNAT、保留/组播/未指定地址、十进制/八进制/十六进制/简写 IPv4 混淆、IPv4-mapped IPv6、`*.localhost`/`*.local`/`*.internal` 等，主机名 DNS 解析后逐地址检查（配置期无人解析容忍，实际发送前要求解析成功且逐地址校验）；HTTP 适配器**不跟随重定向**（3xx 视为失败）；SSH 主机同样经校验，连接使用 `load_system_host_keys()` + `RejectPolicy()`（可选 `NDR_SSH_KNOWN_HOSTS` 追加已知主机），不再自动信任未知主机密钥；请求超时 `timeout_seconds`；响应体读取上限 1MB。动作目标 `url` 拒绝空白/控制字符与 shell 元字符；`session` 目标白名单 `^[A-Za-z0-9_.:@/\-]{1,1024}$`；SSH CLI 命令参数经 `shlex.quote` 转义。
- **回滚**：补偿动作是新的 ResponseAction（`rollback_of_id`），保留完整审计与日志；不修改历史日志。
- **审批**：`approve/reject` 仅 admin；live 动作的 retry/rollback 仅 admin；模拟动作 retry/rollback analyst+ 可操作。所有动作创建/审批/执行/回滚/重试写审计。

---

## 15. notifications & broadcasts（通知渠道、路由、投递、语音播报）

域：notifications（ai-response t11）｜模型：notification_channels、notification_routes、notification_deliveries、broadcasts｜前缀：`/notifications`、`/broadcasts`｜读 viewer+；渠道/路由写 admin；投递重试/手动播报 analyst+。

### 15.1 通知渠道

**NotificationChannel 字段**：`{id, name, type, enabled, config, has_config_secret, events, min_severity, timeout_seconds, last_test_at, last_test_status, last_test_message, created_at, updated_at}`。`config` 中敏感键（`secret`, `token`, `password`, `smtp_password`, `access_token`, `signing_secret`, `bot_secret`, `webhook_secret`）永不回显：GET 返回脱敏值 `"***"` 且 `has_config_secret=true`；更新时脱敏值或省略表示不变。`type` ∈ `wecom|feishu|dingtalk|webhook|email`。`events`：订阅事件类型列表（如 `["alert.created","alert.updated","incident.created","response.updated","broadcast.created","test"]`，空=全部）；`min_severity` 默认 `high`。

**渠道 config 结构**：
- `wecom`：`{webhook_url, secret?, mention_mobiles?: [str], msg_type?: "markdown"|"text"}`。
- `feishu`：`{webhook_url, secret?, mention_all?: bool}`。
- `dingtalk`：`{webhook_url, secret?, at_mobiles?: [str], at_all?: bool}`。
- `webhook`：`{url, method?: "POST"|"PUT", headers?: {name: value}, body_template?, signing_secret?, timeout_seconds?}`。
- `email`：`{smtp_host, smtp_port, username, password, from_addr, to_addrs: [str], use_tls?: bool, use_ssl?: bool}`。
- 安全（T32 统一出站 SSRF 守卫 `app/core/outbound.py`）：URL 必须 http/https 且长度受限；保存配置时与每次实际发送前均校验——主机名会做 DNS 解析并**逐地址**检查，拒绝回环、私网、链路本地、云元数据（169.254.169.254 等）、CGNAT（100.64.0.0/10）、保留/组播/未指定地址，以及十进制/八进制/十六进制/简写 IPv4 混淆、IPv4-mapped IPv6、`*.localhost`/`*.local`/`*.internal`、`metadata.google.internal` 等 → 422 `VALIDATION_ERROR` `details.reason="ssrf_blocked"`（`details.field` 指出字段）；HTTP 客户端**禁止跟随重定向**；不要求 `allow_local`，私网 Webhook 当前一律拒绝（保存即 422）；配置期无法解析的主机名暂时容忍（离线安装可先配域名），但发送时要求至少解析出一个地址并逐地址校验，否则该次发送失败并记录 error；email 类型 SMTP 主机允许私网。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/notifications/channels` | viewer+ | 列表过滤 `type`、`enabled`、`q`；分页；`config` 脱敏。 |
| POST | `/notifications/channels` | admin | `{name, type, enabled? (默认 true), config (必填，按 type 校验), events? (默认 ["alert.created","incident.created"]), min_severity? ("high"), timeout_seconds? (1–30 默认 5)}` → 201；name 唯一 409；非法 config 422。 |
| GET | `/notifications/channels/{id}` | viewer+ | 详情（脱敏）。 |
| PATCH | `/notifications/channels/{id}` | admin | `config` 浅合并：敏感键省略/脱敏值 → 不变；`""` 清除；其它键覆盖。200。 |
| DELETE | `/notifications/channels/{id}` | admin | 级联删除其 routes 与 deliveries → 204（审计记录）。 |
| POST | `/notifications/channels/{id}/test` | admin | 真实尝试发送测试消息到配置地址 → 200 `{ok, status:"ok"|"failed"|"skipped", message, latency_ms, delivery_id?}`；更新 `last_test_*`，写 `notification_deliveries`（`event_type="test"`）。失败不 5xx。 |

### 15.2 通知路由与投递

**NotificationRoute 字段**：`{id, name, channel_id, channel_name?, enabled, priority, match, quiet_hours, rate_limit_per_minute, dedup_window_seconds, template, created_by, created_at, updated_at}`。`match`：`{events?: [str], severities?: [str], sources?: [str], engines?: [str], min_severity?: str, conditions?: [{field,op,value}]}`——全部满足才路由；空对象=匹配所有。`quiet_hours`：`{start:"22:00", end:"07:00", timezone:"Asia/Shanghai", allow_priority?: "urgent"|"high"|null}`；`rate_limit_per_minute`（默认 10，0=不限，1–600）；`dedup_window_seconds`（默认 0，0–86400）；`template`（可选，变量 `{{title}} {{severity}} {{summary}} {{src_ip}} {{dst_ip}} {{alert_type}} {{incident_uid}} {{link}}`；缺省用内置 per-type 模板）。**路由语义**：事件触发时遍历所有 enabled 路由（按 priority 升序）；对每条路由检查 `match` → 若匹配：检查静默/限流/去重 → **约定：被抑制时仍创建 `notification_deliveries` 记录，`status="suppressed"`，`error="suppressed:quiet_hours"|"suppressed:rate_limit"|"suppressed:dedup"`，并写审计/日志（不实际发送）；同一抑制原因在 `dedup_window_seconds` 内不重复记录同一 ref**；通过则创建 delivery 并发送。若无任何 routes 指向某 channel，则按该渠道 `events` 与 `min_severity` 默认直发；若存在指向该 channel 的 enabled routes，则仅按其路由匹配发送（路由可控静默）。渠道 `enabled=false` 永不发送。投递为异步（事件响应不等待网络）；同步 test 除外。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/notifications/routes` | viewer+ | 过滤 `channel_id`、`enabled`、分页；按 priority 升序。 |
| POST | `/notifications/routes` | admin | `{name, channel_id, enabled? (默认 true), priority? (默认 100), match? ({}), quiet_hours?, rate_limit_per_minute? (默认 10), dedup_window_seconds? (默认 0), template?}` → 201；channel 不存在 422；name 唯一 409。 |
| GET/PATCH/DELETE | `/notifications/routes/{id}` | admin | 200/200/204。 |
| GET | `/notifications/deliveries` | viewer+ | 过滤 `channel_id`、`route_id`、`event_type`、`status`、`ref_type`、`ref_id`、`start`/`end`（created_at，默认最近 7 天）、分页；默认 `sort=-created_at`；列表 `payload` 截断 ≤2KB。 |
| GET | `/notifications/deliveries/{id}` | viewer+ | 详情（含 payload、response_code、response_body 截断 2KB、error、attempts、next_retry_at、sent_at）。 |
| POST | `/notifications/deliveries/{id}/retry` | admin | 仅 `status="failed"`（或超限停止的 retrying）→ 同步尝试发送一次 → 200 `{...delivery}`；非 failed 409 `details.reason="not_failed"`。 |
| GET | `/notifications/stats` | viewer+ | `{total, by_status:{pending,sent,failed,suppressed,retrying}, by_channel:[{channel_id, name, type, sent, failed, suppressed}], by_event_type:[{event_type, count}], last_24h:{sent, failed, suppressed}, last_sent_at}`（可选 `start/end`）。 |

**投递语义**：事件产生（alert.created/updated 等）→ 通知引擎异步创建 `notification_deliveries`（`status="pending", payload=事件摘要, title, event_type, ref_type/ref_id`）；发送失败 → `status="failed", attempts+1, error`，若 attempts < `notification.retry_max_attempts`（默认 5）→ `status="retrying", next_retry_at = now + min(30s * 2^(attempts-1), 1h)`，后台重试任务每 30s 扫描到期记录重试；成功 → `sent, sent_at, response_code, response_body(截断)`；不做无限重试。通知失败不影响告警/事件主流程。离线/演示：未配置渠道或无网络 → 事件正常入库，失败投递保留可见。

### 15.3 语音/文字播报（Broadcast）

**Broadcast 字段**：`{id, broadcast_uid, broadcast_type, text, tts_text, priority, mode, status, suppressed_reason, ref_type, ref_id, template, source, duration_seconds, scheduled_at, expires_at, spoken_at, created_by, created_at, updated_at}`。`mode` ∈ `tts|text|chime`；`priority` ∈ `low|normal|high|urgent`；`status` ∈ `pending|queued|spoken|suppressed|expired`（与 `models/enums.py` 的 `BroadcastStatus` 一致）；`broadcast_type` ∈ `alert|incident|system|manual`；`source` 如 `"auto:alert.created"`、`"manual"`。`ref_id` 为 String(64)（路由整型参数在查询时转 str）；`duration_seconds` 为浮点秒（t31 起列为 Float，小数秒按请求保存，不再截为整数）。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/broadcasts` | viewer+ | 过滤 `status`（多值）、`priority`、`broadcast_type`、`mode`、`ref_type`、`ref_id`、`start`/`end`（created_at）、`q`（text/tts_text/broadcast_uid）、分页；默认 `sort=-created_at`。 |
| GET | `/broadcasts/{id}` | viewer+ | 详情。 |
| GET | `/broadcasts/queue` | viewer+ | 待播队列：`status ∈ pending|queued` 且未过期（`expires_at is null or expires_at > now`）且 `scheduled_at <= now`，按 priority（urgent>high>normal>low）+ created_at 升序；`{items:[Broadcast...], total, server_time}`。前端播报组件轮询（或 WS `broadcast.created` 唤醒）→ 播放后调用 ack。 |
| POST | `/broadcasts` | analyst+ | `{text (1–1000), tts_text? (≤1000，否则用 text), priority? ("normal"), mode? ("tts"), broadcast_type? ("manual"), ref_type?, ref_id?, template?, scheduled_at? (默认 now), expires_at? (默认 scheduled_at+10min；最长 24h), source? ("manual")}` → 201 `{...broadcast, status:"pending"}`。校验 `ref_type/ref_id` 存在性（若给定 ref_type 则 ref_id 必填且存在，否则 422）。若设置 `broadcast.quiet_hours.enabled` 且当前时间在静默时段且 priority 不满足 `allow_priority` → 直接创建为 `status="suppressed", suppressed_reason="quiet_hours"`。发布 `broadcast.created`（WS）。写审计。 |
| POST | `/broadcasts/{id}/ack` | analyst+ | `{status:"queued"|"spoken"|"suppressed", duration_seconds?, reason?}` → 200 更新后 broadcast。合法转换：`pending → queued`；`pending|queued → spoken`（`spoken_at=now, duration_seconds`）；`pending|queued → suppressed`（`suppressed_reason=reason 或 "manual"`）。非法转换 → 409 `details.reason="invalid_status_transition"`。发布 `broadcast.updated`。 |
| POST | `/broadcasts/{id}/suppress` | analyst+ | `{reason? ("manual")}` → 仅 pending/queued，200 `{...broadcast, status:"suppressed", suppressed_reason}`；其它 409。发布 `broadcast.updated`；写审计。 |
| POST | `/broadcasts/{id}/replay` | analyst+ | 复制原 `text/tts_text/priority/mode/broadcast_type/ref_*/template` 创建**新**播报（`status="pending"`, 新 uid, `source="replay:<orig_uid>"`）→ 201 `{...new_broadcast}`。发布 `broadcast.created`。 |

**播报语义**：自动播报由引擎在事件触发时（默认：告警 `severity in (critical, high)` 且 `alert.created`、事件 `incident.created` 且 severity high+）创建 pending 播报（模板如 `"发现<severity>级告警：<title>，源<src_ip>，目的<dst_ip>"`；同对象 60s 去重；v2.0.18 起另按 `broadcast.auto_max_per_minute`（默认 20，0=不限制）限流并在 60s 内折叠同标题告警广播，避免告警风暴产生海量自动播报）。**TTS 边界**：前端用浏览器 Web Speech API（`speechSynthesis`）播报文本，服务端不做真实语音合成/音频流；`broadcast.tts_enabled=false` 时前端只显示文字+提示音（chime 用 Web Audio 生成）。**过期**：后台每 60s 将 `status ∈ pending|queued` 且 `expires_at < now` 置 `expired` 并发布 `broadcast.updated`。**静默时段**：`broadcast.quiet_hours={enabled,start,end,timezone,allow_priority}`（默认 {enabled:false,start:"22:00",end:"07:00",timezone:"Asia/Shanghai",allow_priority:"urgent"}）。

---

## 16. ai（AI 研判、助手、报告、Provider）

域：ai（ai-response t12）｜模型：ai_providers、ai_conversations、ai_messages、ai_insights、ai_reports、ai_usage｜前缀：`/ai`｜读/会话 viewer+（自己的会话）；写与生成 analyst+；Provider 配置 admin。

**降级契约（核心）**：AI 永远有本地降级——无可用远程 Provider（未配置/禁用/超时/网络失败/密钥无效）时，回退到**本地规则引擎**（基于告警/事件/文件/IOC/流量的结构化摘要与启发式模板生成研判/建议/报告），返回 `is_fallback=true, provider="fallback"`（`provider_type="local"` 的 Provider 正常执行时 `provider=<其 name>` 或 `"local"`、`is_fallback=false`）。**任何 AI 端点都不因 AI 不可用返回 5xx**（除非法入参/引用不存在）；均返回结构化结果并 `is_fallback` 标注。AI 只给建议，**绝不自动执行**响应动作（suggestions 均带 `requires_confirmation:true`）。隐私模式 `ai.privacy_mode=true` 时发送给远程 Provider 前对 payload 中的内部 IP/资产名/用户名等做脱敏替换（保留结构）；远程请求超时 = provider.timeout_seconds（默认 30，上限 120），重试 ≤ `max_retries`。远程返回必须为 JSON 时做容错解析，失败走 fallback 或把文本放 summary。

### 16.1 状态与 Provider

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/ai/status` | viewer+ | `{enabled: bool, degraded: bool, mode:"remote"|"local"|"fallback", default_provider: {id,name,provider_type,model,is_default}|null, providers:[{id, name, provider_type, model, enabled, is_default, is_available, last_test_status?, last_test_at?}], local_engine:{available:true, name:"本地规则引擎", description}, privacy_mode, context_max_tokens, features:{chat:true, triage:true, report:true, stream:true}}`。`degraded=true` 表示当前请求会走 fallback/本地。 |
| GET | `/ai/providers` | admin | 列表（`api_key` 不回显，`has_api_key`）；分页可选。 |
| POST | `/ai/providers` | admin | `{name, provider_type:"openai_compatible"|"local", base_url?, model?, api_key?, enabled? (默认 true), is_default? (默认 false，首个为 true), temperature? (0–2 默认 0.2), max_tokens? (64–8192 默认 2048), timeout_seconds? (5–120 默认 30), max_retries? (0–3 默认 1), rate_limit_per_minute? (1–600 默认 30), privacy_mode? (默认 true), system_prompt?, config?}` → 201。`openai_compatible` 需 `base_url`（仅 http/https、禁 userinfo、3xx 重定向不跟随；经统一出站守卫按 **配置期与发送期同一组 allow 标志** 校验，详见下文「Provider config 与出站安全」）+ `model` 必填；`local` 类型无需 base_url/api_key。`is_default=true` 时取消其它默认。name 唯一 409。 |
| GET/PATCH/DELETE | `/ai/providers/{id}` | admin | 同字段；`api_key` 省略不变、`""` 清空。DELETE：若是默认且还有其它启用 provider，自动选下一个为默认；否则置无默认；204。 |
| POST | `/ai/providers/{id}/test` | admin | 发一条极小测试（max_tokens=16），或 `local` 直接成功：200 `{ok, status:"ok"|"failed"|"local", message, latency_ms, model?, checked_at}`；失败不抛 5xx；更新 `last_test_*`。 |
| POST | `/ai/providers/{id}/set-default` | admin | 设为默认（其它 is_default=false）→ 200 provider；不存在/禁用 422。 |

**Provider 调用约定**：`openai_compatible` 调用 `{base_url}/chat/completions`（base_url 以 `/v1` 结尾则直接拼，否则补 `/v1/chat/completions`；`config.completions_path` 可覆盖）；请求 `{model, messages:[{role, content}], temperature, max_tokens, stream}`；头 `Authorization: Bearer <api_key>`；解析 `choices[0].message.content`；流式 SSE `choices[0].delta.content`。解析失败/超时/HTTP 非 2xx → 重试后走降级。`local` provider 调本地规则引擎（`is_fallback=false`）。`ai.enabled=false` → 所有生成型端点强制走 fallback 引擎（`is_fallback=true`）。**上下文**：`ai.context_max_tokens`（默认 6000）限制拼装上下文大小（字符≈token*4 粗略截断，优先保留摘要与最近条目）；截断需保留 `limitations` 说明。

**Provider config 与出站安全（allow_local / allow_private）**

- `config.allow_local`（布尔，默认 `false`）：**仅**放行回环地址——`127.0.0.0/8`、`::1`、`localhost`/`localhost.localdomain`/`ip6-localhost`/`ip6-loopback`（以及 `*.localhost` 后缀）。其中 `localhost` 别名在校验与实际请求时归一为 `127.0.0.1`；显式 `[::1]` 字面量保留 IPv6 目标发送（校验时以回环地址替代，规避平台对 `::1` 的保留判定）。供 Ollama 等本机模型使用。
- `config.allow_private`（布尔，默认 `false`）：显式放行 RFC1918 私网（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`）、IPv6 ULA（`fc00::/7`）与运营商级 NAT（`100.64.0.0/10`），供内网 Ollama / vLLM 等模型服务使用。**`allow_private` 不能替代 `allow_local`**：回环地址只能由 `allow_local=true` 放行（仅开 `allow_private` 时 `127.0.0.1`/`::1`/`localhost` 仍返回 422 `ssrf_blocked`）；两者均为 `false` 时私网与回环一律拒绝。
- **永久拒绝（任何组合，包括两个标志同时为 true）**：云元数据地址 `169.254.169.254`、`100.100.100.200`、`fd00:ec2::254` 及主机名 `metadata.google.internal`/`metadata.goog`/`metadata`/`instance-data`；链路本地 `169.254.0.0/16`、`fe80::/10`；组播、未指定（`0.0.0.0`、`::`）与保留地址（含 IPv4 混淆写法如十进制/八进制/十六进制及 IPv4-mapped IPv6）；`.local`/`.internal` 等内部后缀（`*.localhost` 跟随 `allow_local`）。
- **DNS 多地址逐地址校验**：域名解析出的每个地址都必须通过检查，任一地址受限即拒绝（`details.host` 为原主机名）。配置期（`POST/PATCH /ai/providers`）对暂时无法解析的域名可保存（发送期仍会校验）；**发送期**要求可解析，解析失败按 `ssrf_blocked` 拒绝。
- **配置期与发送期一致**：`POST/PATCH /ai/providers` 校验 `base_url` 与 `config.completions_path`（含 `build_completions_url` 拼接结果）时传入同一组 `allow_local`/`allow_private`；实际调用（非流式、流式 SSE、连接测试 `/test`）在发 HTTP 前再次以同一组标志执行发送期出站检查。`allow_local`/`allow_private` 必须是 JSON 布尔值；传字符串 `"true"`、数字、`null` 或数组等 → 422 `VALIDATION_ERROR`，`details.field` 为 `config.allow_local` 或 `config.allow_private`，message 说明「必须为布尔值（true 或 false）」。
- **无 API Key 的内网/本机模型**：`openai_compatible` 未配置 `api_key` 时，仅当 `allow_local=true` 或 `allow_private=true` 才视为可用（`is_available=true`，请求不携带 `Authorization` 头）；否则 Provider 不可用，`POST /ai/providers/{id}/test` 返回 `ok:false` 且 message 提示开启 `allow_local`/`allow_private`，生成请求降级到本地规则引擎（`is_fallback=true, provider="fallback"`）。本地 `provider_type="local"` 始终可用。
- **密钥**：`api_key` 加密存储（`enc:v1:` 前缀），任何响应（创建/更新/列表/详情/`/status`）、审计明细均不回显明文，只返回 `has_api_key`。Provider 配置仅 admin 可管理（非 admin → 403）。
- **错误体**：触发 SSRF 防护返回 422 `{error:{code:"VALIDATION_ERROR", message:"目标地址 <ip> 属于受限网段（<reason>），已拒绝（SSRF 防护）", details:{reason:"ssrf_blocked", field:"base_url", host:"<host>"}}}`，`reason` 取值如 `loopback`/`private`/`metadata`/`link_local`/`reserved`。

**配置示例（占位符需替换为真实值，切勿提交真实密钥）**

| 场景 | provider_type | base_url | model | api_key | config |
|---|---|---|---|---|---|
| DeepSeek（OpenAI 兼容云模型） | `openai_compatible` | `https://api.deepseek.com/v1` | `deepseek-chat` | `<YOUR_DEEPSEEK_API_KEY>` | 无需 allow 标志 |
| 通义千问 Qwen（兼容模式） | `openai_compatible` | `https://dashscope.aliyuncs.com/compatible-mode/v1` | `qwen-plus` | `<YOUR_DASHSCOPE_API_KEY>` | 无需 allow 标志 |
| 内网 Ollama | `openai_compatible` | `http://192.168.10.5:11434/v1` | `qwen2.5:14b` | 可留空 | `{"allow_private": true}` |
| 本机 Ollama | `openai_compatible` | `http://127.0.0.1:11434/v1` 或 `http://localhost:11434/v1` | `qwen2.5:14b` | 可留空 | `{"allow_local": true}` |
| 内网 vLLM | `openai_compatible` | `http://10.20.30.8:8000/v1` | `Qwen/Qwen2.5-14B-Instruct` | 服务以 `--api-key` 启动时填写，否则可留空 | `{"allow_private": true}` |
| 本地规则引擎（默认降级） | `local` | — | 可留空 | — | — |

示例请求（内网 vLLM）：

```json
POST /api/v1/ai/providers
{
  "name": "intranet-vllm",
  "provider_type": "openai_compatible",
  "base_url": "http://10.20.30.8:8000/v1",
  "model": "Qwen/Qwen2.5-14B-Instruct",
  "enabled": true,
  "config": {"allow_private": true}
}
```

**默认降级**：未配置任何可用 Provider、Provider 被禁用、密钥缺失、超时/网络错误/HTTP 非 2xx 或 `ai.enabled=false` 时，聊天/洞察/报告均回退到本地规则引擎，结果带 `is_fallback:true, provider:"fallback"`，不会因 AI 服务不可用返回 5xx（入参错误仍返回 4xx）。

### 16.2 会话与消息

**AiConversation 字段**：`{id, conversation_uid, title, user_id, kind, context_type, context_id, provider, model, message_count, is_archived, meta, created_at, updated_at}`；`kind` ∈ `assistant|triage|report`。**AiMessage 字段**：`{id, conversation_id, role, content, provider, model, tokens_prompt, tokens_completion, latency_ms, sources, is_fallback, meta, created_at}`。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/ai/conversations` | viewer+ | **仅当前用户自己的会话**（admin 也只看自己的；过滤 `kind`、`is_archived`、`context_type`、`context_id`、`q`、分页；默认 `sort=-updated_at`。他人会话 → 404）。 |
| POST | `/ai/conversations` | viewer+ | `{title? (默认 "新会话"), kind? ("assistant"), context_type?, context_id?, provider? (缺省默认), meta?}` → 201。传入 `context_type`+`context_id` 时首条消息自动附带该上下文摘要。 |
| GET | `/ai/conversations/{id}` | viewer+ (owner) | 详情 + `messages:[AiMessage...]` 升序（`?messages=false` 可不带）。 |
| PATCH | `/ai/conversations/{id}` | owner | `{title?, is_archived?}` → 200。 |
| DELETE | `/ai/conversations/{id}` | owner/admin | 204（级联消息）。 |
| POST | `/ai/conversations/{id}/messages` | owner | `{content (1–8000), stream? (默认 false)}`。非流式 → 200 `{user_message: AiMessage, assistant_message: AiMessage, provider, model, is_fallback, usage:{prompt_tokens, completion_tokens, total_tokens}, degraded?:bool, notes?:[str]}`。`stream=true` → `text/event-stream`：`data: {"type":"delta","content":"..."}\n\n`；结束 `data: {"type":"done","message_id":...,"conversation_id":...,"provider":"...","model":"...","is_fallback":false,"usage":{...}}\n\n`；错误 `data: {"type":"error","code":"...","message":"..."}\n\n`（生成中途失败：已产生内容落库，done 带 `is_fallback:true, truncated:true`；无法开始则 error）。客户端断开 → 尽量保存已生成内容。`conversation.message_count` 更新、`updated_at=now`；若标题为默认 "新会话" 且为首条用户消息 → 用内容前 30 字符作标题。写 `ai_usage`（`request_type="chat"`）。**上下文构建**：系统提示 + 可选 context 摘要（经隐私脱敏）+ 该会话最近消息（按 `context_max_tokens` 截断，默认最近 20 条，消息总数上限 200）→ 调 provider/fallback。 |

### 16.3 AI 研判洞察

**AiInsight 字段**：`{id, insight_uid, kind, ref_type, ref_id, input_hash, provider, model, summary, verdict, confidence, severity_assessment, impact, mitre_tactics, attack_chain_interpretation, next_steps, response_suggestions, false_positive_analysis, is_fallback, raw, prompt_tokens, completion_tokens, created_by, expires_at, created_at}`。

`verdict` ∈ §1.1 枚举总表 `AiVerdict`（`true_positive|likely_true_positive|suspicious|false_positive|inconclusive`，另可为 null）；`confidence` 为 0–1 浮点（远程 LLM 返回的 0–100 整数按 /100 归一）；`severity_assessment ∈ critical|high|medium|low|info`。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| POST | `/ai/insights` | analyst+ | `{kind:"alert_triage"|"incident_triage"|"response_advice"|"payload_explain"|"ioc_explain"|"summary", ref_type:"alert"|"incident"|"file"|"ioc"|"flow"|"pcap", ref_id, force? (默认 false)}` → 新建 201 / 缓存命中 200 `{...insight, cached:true}`。引用不存在 404；`kind`/`ref_type` 组合校验（alert_triage→alert；incident_triage→incident；response_advice→incident|alert；payload_explain→file|flow|pcap；ioc_explain→ioc；summary→incident|alert），非法 422。`input_hash` = sha256(kind + ref_type + ref_id + 相关对象内容哈希 + provider/model + privacy_mode)；未过期且 `force=false` 的最近同 input_hash 洞察直接返回 200。生成：构建结构化上下文摘要（经隐私脱敏）→ 远程 LLM（要求返回 JSON：`{summary, verdict:"true_positive"|"likely_true_positive"|"suspicious"|"false_positive"|"inconclusive", confidence:0-100, severity_assessment:"critical"|"high"|"medium"|"low"|"info", impact, mitre_tactics:[...], attack_chain_interpretation, next_steps:[...], response_suggestions:[{action_type?, target?, rationale, requires_confirmation:true}], false_positive_analysis}`，容错解析：非 JSON 时文本放 summary、其它字段兜底）→ 失败/解析失败/无 provider → 本地规则引擎生成（`is_fallback=true, provider="fallback"`）。**任何情况都返回 201/200 带完整字段**（失败也落库 fallback 结果，`raw.error` 记录原因）。`response_suggestions` 每项含 `requires_confirmation:true` 且**不自动创建响应动作**。`expires_at = now + ai.insight_cache_ttl_seconds`（默认 3600）。写 `ai_usage`（`request_type="triage"`）与审计；发布 `ai.insight`（WS）。 |
| GET | `/ai/insights` | viewer+ | 过滤 `kind`、`ref_type`、`ref_id`、`is_fallback`、`provider`、`start`/`end`、分页；默认 `sort=-created_at`；列表省略 `raw`。 |
| GET | `/ai/insights/{id}` | viewer+ | 详情（含 raw 截断 8KB）。 |
| DELETE | `/ai/insights/{id}` | analyst+/admin | 204。 |

### 16.4 AI 报告

**AiReport 字段**：`{id, report_uid, title, report_type, format, available_formats, status, ref_type, ref_id, period_start, period_end, content_markdown, content_json, file_path, provider, model, is_fallback, error, generated_by, created_at, updated_at}`。`available_formats` 仅在 `status="ready"` 且 `content_markdown` 非空时为 `["md","json","docx","pdf"]`，否则为 `[]`（列表与详情一致）；`content_markdown`/`content_json` 仅详情返回。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| POST | `/ai/reports` | analyst+ | `{report_type:"daily"/"weekly"/"incident"/"custom", title?, format? ("markdown" 默认，"json"，"docx"，"pdf"), ref_type? ("incident"), ref_id?, period_start?, period_end?, prompt? (≤2000)}` → 201 `{...report, status:"ready"/"failed"}`。同步生成（上限 60s；远程超时走 fallback）。数据聚合：daily=最近 24h；weekly=最近 7 天；incident=指定事件全量（ref_id 必填，缺失 422）；custom=给定周期或 24h。内容：概览 KPI、告警/事件统计与 top、关键事件分析、攻击链摘要、IOC/情报命中、响应动作、建议；`format="markdown"` → `content_markdown`；`format="json"` → `content_json={summary, kpi, top_alerts, top_incidents, attack_chains, ioc_hits, response_actions, recommendations, generated_by:"ai"/"fallback", limitations?}`，同时生成 markdown 版。失败（数据查询异常）→ `status="failed", error`，仍 201。成功时总是落盘 `<data_dir>/reports/<report_uid>.md/.json/.docx/.pdf` 四件，`file_path` 指向所选 `format` 对应文件；`format` 非法（含未知值）→ 422；`format` 经 `strip().lower()` 归一化（大小写与首尾空白不敏感）。DOCX（纯标准库 zipfile + WordprocessingML）与 PDF（纯标准库 Type0/STSong-Light/UniGB-UCS2-H + ToUnicode CMap，A4 自动分页、跨页表头重复、长行换行，不依赖系统字体）包含 Markdown 全部章节，并将「研判建议」作为醒目独立章节逐条列出。若落盘 `OSError` 则追加到 `limitations`、`file_path=null`，报告仍 `ready`（正文可下载，docx/pdf 缺失时按需重建）。`ai_usage request_type="report"`；发布 `ai.report`；写审计。 |
| GET | `/ai/reports` | viewer+ | 过滤 `report_type`、`status`、`ref_type`、`ref_id`、`start`/`end`（created_at）、分页；默认 `sort=-created_at`；列表省略 `content_markdown/content_json`。 |
| GET | `/ai/reports/{id}` | viewer+ | 详情（含内容）。 |
| GET | `/ai/reports/{id}/download` | viewer+ | `format=md`（默认，别名 `markdown`）/ `json` / `docx` / `pdf` → `Content-Disposition: attachment; filename="<report_uid>.<ext>"`，媒体类型分别为 `text/markdown; charset=utf-8`、`application/json; charset=utf-8`、`application/vnd.openxmlformats-officedocument.wordprocessingml.document`、`application/pdf`。未完成（`status != ready`）409 `details.reason="report_not_ready"`；md/json 无内容、或 docx/pdf 无 `content_markdown` → 409 `reason="report_not_ready"`；docx/pdf 落盘文件缺失或为空时按需从 `content_markdown` 重建并尽力写回 `<data_dir>/reports/<report_uid>.<ext>`，导出异常 500 `EXPORT_FAILED`；非法 format 422；写审计（`format` 归一为 `md`/`json`/`docx`/`pdf`）。 |
| DELETE | `/ai/reports/{id}` | analyst+/admin | 204（同时删除 `.md`、`.json`、`.docx`、`.pdf` 落盘文件）。 |

### 16.5 用量

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/ai/usage` | viewer+（admin 看全部，其他看自己） | 参数 `start`、`end`（默认最近 30 天）、`group_by` ∈ `day|provider|model|user`（默认 `day`）、`user_id`（仅 admin）、`provider`。响应 `{group_by, start, end, totals:{requests, success, failed, fallback, prompt_tokens, completion_tokens, total_tokens, avg_latency_ms}, items:[{key, key_type, label?, requests, success, failed, fallback, prompt_tokens, completion_tokens, total_tokens, avg_latency_ms?}]}`（`day` 的 key 为 `YYYY-MM-DD` 升序；`provider` 为 provider 名称/fallback；`user` 为 user_id 并附 label 用户名）。 |

---

## 17. system（健康、版本、系统信息、设置、GeoIP、服务、主机、确认令牌）

域：system（platform t13）+ core（t2 提供 /health、/version）｜模型：system_settings、geoip_records、confirmation_tokens、audit_logs｜读：/health、/version 公开；其余 viewer+；写 admin。

### 17.1 健康与版本（由 core t2 实现，非域 router）

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/health` | 公开 | 200 `{status:"ok"|"degraded", version, uptime_seconds, components:{database:{status:"ok"|"error", latency_ms, dialect, driver}, scheduler:{status:"running"|"stopped"}, event_bus:{status:"ok", subscribers?}, capture: CaptureHealth, tsdb: TsdbStatus, websocket:{connections, server:{available:bool, status:"ok"|"unavailable", implementation:"websockets"|"wsproto"|"none", version:string|null, supported:[str], versions:{...}}}}, degraded_reasons?:[str], timestamp}`。健康检查只读（SELECT 1）。DB 异常 → 503 标准错误体 `{error:{code:"SERVICE_UNAVAILABLE", message:"database unavailable", ...}}`。**CaptureHealth**（T47 E-02 真相语义）：`{status:"ready"|"degraded"|"unavailable", ready:bool, raw_capture:bool, simulated:bool, mode:"live"|"replay"|"demo"|"idle", reason, degraded_reasons:[str], capability:{available:bool, reason, platform:"linux"|"windows"|"other", demo_mode:bool, note}, active_task:{id,name,mode,status,interface,is_simulated,restart_policy,started_at,stopped_at,packets_captured,bytes_captured,runner_alive,recent_packets,recent_bytes,last_packet_at,receiving}|null, live_tasks:[...], active_tasks:int, running_live_tasks:int, runner_alive:bool, interface, last_packet_at, recent_packets:int, recent_window_seconds:int, receiving:bool, evaluated_at, note}`。`raw_capture = capability.available && !demo_mode`，`simulated = !raw_capture`。**仅当** 能力可用且非 demo 模式、存在运行中的实时任务、runner 存活且最近 `recent_window_seconds`（60s）内 `recent_packets > 0` 时 `status="ready"`、`ready=true`；否则 `degraded` 并给出机器可读原因：能力类 `capability.reason`（如 `non_linux_platform`/`no_raw_socket_permission`/`probe_error`）、`demo_mode`、`no_live_task`（附带 `live_task_not_running` 与 `live_task_paused|failed|pending|stopped|completed` 子原因）、`runner_not_running`、`live_task_simulated`、`awaiting_packets`、`packets_stale`；健康检查自身异常 → `degraded` + `reason="health_error"`（HTTP 仍 200）。**无流量只降级，不伪装为 ready/模拟成功**。 |
| GET | `/version` | 公开 | 200 `{name:"Sulan NDR", version (app.__version__, 如 "1.0.0"), api_version:"v1", build (字符串 "release"/"dev"), git_commit (字符串或 null), python_version, started_at, edition ("standard"|"release")}`。 |
| GET | `/ready` | 公开 | 就绪检查（t2 实现）：只读 DB ping；200 `{status:"ready", version, timestamp}`；DB 不可用 → 503 `{error:{code:"SERVICE_UNAVAILABLE", message:"database unavailable", details:{component:"database"}, ...}}`。 |
| GET | `/system/version` | 公开 | 与 `GET /version` 相同响应（t2 在 system 域提供的别名，供系统信息页使用）。 |

> **t2 实现备注**：根级别名 `GET /health`、`GET /ready`、`GET /version` 与上述 `/api/v1/*` 路径等价（`include_in_schema=False`）。WebSocket `/api/v1/ws` 不在 OpenAPI paths 中（FastAPI 不登记 WebSocket 路由）。`/health` 中 `capture` 组件由 core 调用 capture 域 `capture_health()` 生成上述 CaptureHealth 快照（探测异常时为结构化 `degraded` fallback，`reason="health_error"`，不抛错）；`status` 在 DB 正常时为 `"ok"`。`components.websocket.server` 由 `app/core/ws.py` 的 `websocket_runtime_info()` 提供，报告实时推送实现是否可用（`available`/`status`）、协议库（`websockets`/`wsproto`/`none`）、版本与支持列表；依赖缺失时 `/health` 仍返回 200，WS 握手 404/关闭并在此处显式标记 `unavailable`。

> **t32 加性字段（TimescaleDB 拓扑，不影响既有字段）**：`GET /health` 的 `components.tsdb` 与 `GET /system/info`（viewer+）顶层 `tsdb` 返回同一 `TsdbStatus` 对象：`{enabled:bool, ready:bool, status:"disabled"|"ok"|"degraded"|"error", extension_available:bool, extension_installable:bool, version:string|null, available_version:string|null, chunk_days:int, compress_after_days:int, retention_days:int, hypertables:[{name:string, partition_column:string, installed:bool, num_chunks:int, compression_enabled:bool}], policies:{compression:[{table:string, job_id:int, scheduled:bool}], retention:[{table:string, job_id:int, scheduled:bool}]}, error:string|null}`。
>
> - `status` / `ready` / `error`：`disabled` = `NDR_TSDB_ENABLED=0`（`ready=false`、`error=null`；不查询 timescaledb 目录，`hypertables=[]`、`policies` 为空；`extension_available`/`version` 仍如实反映已装扩展，`extension_installable` 取决于已装或有可用版本）；`ok` = 已启用且四张 hypertable 全部 `installed=true`（`ready=true`、`error=null`）；`degraded` = 扩展已装但四表不全（`error="hypertables_missing"`）；`error` = 扩展未安装（`error="extension_not_installed"`）或数据库探针失败（`error="database_unavailable"`，`/health` 读取状态本身异常时兜底 `error="status_probe_failed"`）。错误码为机器可读字符串，不含 DSN、口令或原始异常文本。
> - `extension_available`：`pg_extension` 已登记 timescaledb；`extension_installable`：`pg_available_extensions` 有可用版本或已安装；`version`=已装 `extversion`，`available_version`=可安装默认版本。`hypertables` 每项：`name`、`partition_column`（来自 `timescaledb_information.hypertables.primary_dimension`，表未安装时为该表设计的分区列）、`installed`（是否存在于 hypertable 目录）、`num_chunks`（未安装为 0）、`compression_enabled`（未安装为 false）。`policies` 来自 `timescaledb_information.jobs` 的 `policy_compression`/`policy_retention`：每项 `{table, job_id, scheduled}`；默认 `compress_after_days=7` 时应有 4 个压缩 job，`retention_days=0` 时无 retention job（启动时还会移除既有 retention 策略）。`chunk_days/compress_after_days/retention_days` 为当前生效配置值。
> - 只读观测语义：`/health` 的 tsdb 组件永不因 TimescaleDB 异常抛出 5xx（数据库 ping 正常时仍 200）；`/ready` 仍只做 DB ping，不检查 tsdb。启用时的 fail-fast 在应用启动 `ensure_tsdb`：缺少 timescaledb 扩展或 DDL 失败会使启动失败，不会静默降级为普通表。真实 TimescaleDB 上的行为未在本机验证（本机无扩展），详见 STORAGE_ARCHITECTURE.md `7。


### 17.2 系统信息

> T69 加性字段（见 §1.7）：`GET /health` 顶层新增 `edition`；`GET /version`/`/system/version` 新增 `edition`；`GET /system/info` 顶层与 `app` 新增 `edition`，`features` 新增 `demo_features`（`edition != "release"`）。标准版响应保持既有字段与值；正式版 `edition="release"`、`features.demo_features=false`、`features.demo_mode=false`。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/system/info` | viewer+ | `{app:{name:"溯澜 NDR", version, api_version, started_at, uptime_seconds}, platform:{system:"Linux"|"Windows"|"Darwin", release, machine, python_version, hostname, is_linux:bool}, host:{hostname, ip_addresses:[...], cpu_count, cpu_percent?, memory_total_bytes, memory_used_bytes?, disk_total_bytes, disk_used_bytes?, data_dir, data_dir_free_bytes?, load_avg?:[1,5,15]|null}, features:{demo_mode:bool, real_capture:bool, simulated_capture:bool, live_response:bool, host_ops:bool, raw_socket:bool, ai_remote:bool, ai_enabled:bool, tts_enabled:bool, notifications_enabled:bool, offline_signature_upgrade:true, online_upgrade:bool, sandbox_dynamic:false, tls_cert_parse:bool, ssh_cli:bool, env_gates:EnvGateMap}, capabilities:{tls_cert_parse:{available:bool, module:"cryptography", reason:"missing"|"import_error"|null, detail?:string, version?:string}, ssh_cli:{available:bool, module:"paramiko", reason:"missing"|"import_error"|null, detail?:string, version?:string}}, limits:{page_size_max:200, request_body_max_mb:10, capture_upload_max_mb, probe_batch_max_mb, probe_pcap_max_mb, pcap_extract_max_packets:1000000}, time:{server_time, timezone, utc_offset?}, tsdb: TsdbStatus}`；`demo_mode` = NDR_DEMO_MODE 或非 Linux 默认 true。`features.env_gates` 与 `GET /system/settings.env_gates` 结构相同（见 §17.3 `EnvGateMap`）；`features.live_response` / `features.host_ops` 仍为原组合语义（环境 + 设置 + 平台可用性），旧调用方无需改动。`features.online_upgrade`（t2 加性字段）= 在线升级 `GET /system/upgrade/online/status.available`（需离线升级能力受支持、更新源为合规 HTTPS 公网地址、且内置受信公钥文件可用；缺省 fail-closed，见 §17.10）。 |

`features.tls_cert_parse` / `features.ssh_cli` 与 `capabilities` 中对应项的 `available` 严格一致，由 `app/domains/system/info.py` 以 `importlib.import_module` 在请求时探测可选依赖；依赖缺失或导入失败只降级为 `available=false`（`reason="missing"|"import_error"`，`detail` 不含原始异常路径/消息），绝不让 `/system/info` 报 5xx：`features.dashboard_realtime=true` 为加性能力标志，表示支持 `window=realtime` 与 `/dashboards/realtime-status`。`features.env_gates` 为加性字段，逐请求读取环境与设置，说明两项双重门控的当前状态及启用步骤。
`features.online_upgrade` 为加性能力标志：`true` 当且仅当离线升级能力可用、在线更新源通过 HTTPS 公网校验且受信 Ed25519 公钥文件（`app/domains/system/trusted_release_key.pub`）可加载；不满足时 `false`，具体原因由 `GET /system/upgrade/online/status.reason/guidance` 给出，不发起任何网络请求。

- **tls_cert_parse（cryptography）**：默认发布包不包含 `cryptography`。不可用时 TLS 证书解析降级为元数据兜底（仅 `sha256`、`der_length`，不提供 subject/issuer/SAN/validity，相关字段为空/省略）；安装 `cryptography` 后自动启用完整 X.509 解析。
- **ssh_cli（paramiko）**：默认发布包不包含 `paramiko`。不可用时防火墙 `ssh_cli` 适配器标记不可用（测试/执行返回 422 或错误信息 `paramiko 不可用，无法使用 SSH CLI 适配器`），`rest`/`webhook`/`command_template`/`mock` 适配器不受影响；安装 `paramiko` 后自动可用。

### 17.2.1 批量删除约定（新增）

所有列表资源提供统一的 `POST <resource>/batch-delete`：请求体 `{ids:[int] (1–500，去重，必须为正整数)}`（`app/core/schemas.py::BatchDeleteIn`），响应 `{deleted, deleted_ids, missing_ids}`；带引用保护/内置保护的资源额外返回 `skipped:[{id, reason}]`（如采集任务运行中、PCAP/策略被引用、内置规则/特征/订阅源、最后一个管理员/当前登录用户）。权限与单条删除一致（多数为 admin 或 analyst；告警/事件/资产/用户/防火墙/策略/渠道/路由/日志源/GeoIP/路由表为 admin）。每个实现写审计 `<resource>.batch_delete`，部分实现同时逐条写单条删除审计。已覆盖：assets、ai/insights、ai/reports、ai/providers、alerts、incidents、capture/tasks、capture/pcaps、detection/ids-rules、detection/av-signatures、detection/app-signatures、intel/providers、intel/ioc-sources（以及既有 intel/iocs/batch）、logs/sources、notifications/channels、notifications/routes、response/firewalls、response/policies、network/routes、system/geoip/records、users（批量停用）。

### 17.3 设置

> 正式版（§1.7）：`demo` 分类与隐藏键 `demo.traffic_enabled`、`capture.demo_traffic_enabled`、`geo.demo_seed_enabled` 不出现在列表；`GET /system/settings?category=demo` → 403 `DEMO_DISABLED`（`feature="demo_settings_category"`）；`PUT /system/settings` 携带任一隐藏键 → 403 `DEMO_DISABLED`（`feature="demo_settings"`，`details.keys` 列出键名），整批不落库；其余键保存逻辑不变。

`GET /system/settings?category=security`（viewer+；`is_secret=true` 的 `value` 恒为 null 并返回 `is_set:bool`；当前键清单无 secret 项）：
```json
{ "items": [ { "key": "security.session.access_minutes", "value": 15, "default": 15, "type": "int",
  "category": "security", "description": "...", "is_secret": false, "options": null, "min": 1, "max": 1440,
  "updated_at": "2026-12-14T10:00:00Z", "updated_by": null } ], "total": 54, "categories": ["site","security","retention","network","capture","detection","analytics","ai","upgrade","response","host","notification","broadcast","probe","geo","demo","signature"],
  "env_gates": { "response_live_enabled": { "gate": "response_live_enabled", "env_name": "NDR_RESPONSE_LIVE_ENABLED", "env_enabled": false, "setting_key": "response.live_enabled", "setting_value": false, "effective": false, "required_for": "真实响应（live 防火墙设备、真实下发）", "how_to_enable": "1) 在服务环境设置 NDR_RESPONSE_LIVE_ENABLED=true（systemd 写入 ndr.env，Docker 写入 compose environment 或 .env，Windows 演示脚本设置同名环境变量）；2) 重启 NDR 服务；3) 在本页打开对应设置开关。" }, "host_ops_enabled": { "gate": "host_ops_enabled", "env_name": "NDR_HOST_OPS_ENABLED", "env_enabled": false, "setting_key": "host.ops_enabled", "setting_value": false, "effective": false, "required_for": "主机级真实操作（重启/关机/服务/网络等）", "how_to_enable": "1) 在服务环境设置 NDR_HOST_OPS_ENABLED=true；2) 重启 NDR 服务；3) 在本页打开对应设置开关。" } } }
```
`type` ∈ `string|int|float|bool|json|select`；未设置的键返回 `value=default`，`updated_at=null`。

**EnvGateMap**：键固定为 `response_live_enabled`、`host_ops_enabled`，每个值 `{gate, env_name, env_enabled:bool, setting_key, setting_value:bool, effective:bool, required_for:string, how_to_enable:string}`。`env_enabled` 逐请求读取进程环境变量（`1/true/yes/on`，大小写不敏感）或配置对象；`effective = env_enabled && setting_value`。受门控的设置项（`response.live_enabled`、`host.ops_enabled`）在 `items[]` 中额外带 `env_gate:<gate 键>` 指针；其他设置项不受影响。`category` 过滤时仍返回完整 `env_gates`。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/system/settings` | viewer+ | 列出已注册设置项（`category` 可选过滤）；`is_secret=true` 的 `value` 为 null 并给 `is_set`；返回 `{items, total, categories, env_gates}`（当前 62 项、17 个分类；`env_gates` 见上）。 |
| PUT | `/system/settings` | admin | 批量更新设置：`{items:[{key, value}]}`（1–300 项）→ 200 `{updated:[{key, value}]}`；校验与事务语义见下，写审计 `system.settings.update`。 |

`PUT /system/settings`（admin）：`{items:[{key, value}]}` → 200 `{updated:[{key, value}]}`。校验：键必须已注册（未知 → 422 `details.keys`）；类型/范围/选项校验（422）；`response.live_enabled=true` 在环境变量 `NDR_RESPONSE_LIVE_ENABLED` 未开启时 → 409 `LIVE_MODE_DISABLED`；`host.ops_enabled=true` 在 `NDR_HOST_OPS_ENABLED` 未开启时 → 409 `HOST_OPS_DISABLED`（双重门控保持严格：环境未开启时无论设置原值如何都拒绝保存开启；关闭开关 `false` 或其他设置键正常保存）。409 保留原错误码与中文原消息，`details` 加性包含 `{reason:"env_disabled", env, env_name, env_enabled:false, setting_key, effective:false, required_for, how_to_enable}`（`how_to_enable` 为不含凭据的可读步骤：设置环境变量 → 重启服务 → 在系统设置中打开开关）。环境已开启而设置关闭时，可直接 PUT `true`（`env_gates.<gate>.effective` 随之为 true）；环境变量状态逐请求动态读取，不冻结在导入期。全部校验通过后事务性提交（任一失败全部不改）；保存即刷新内存缓存，后续请求立即生效（不需重启）；写审计（记录 key 与新值，敏感键打码）。键清单见 §21.2。

### 17.3.1 存储与磁盘水位清理（新增）

域：storage_guard（路由前缀 `/system/storage`）｜读 viewer+；写 admin（`disk-guard` force=true 与 `purge` 需 `X-Confirm-Token`，action=`storage.purge`，target=`"system"`）。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/system/storage/overview` | viewer+ | 返回 `{generated_at, disk:{total,used,free,percent,path}|null, db_size_bytes, pcap_storage_bytes, pcap_recorded_bytes, counts:{flows,dns,tls,logs,alerts,audit,pcap,files}, retention:{flow_days,pcap_days,pcap_max_mb,pcap_disk_max_percent,log_days,alert_days,file_days,audit_days,dns_days,tls_days,disk_emergency_percent,disk_target_percent,disk_guard_enabled}, job:{name,interval_seconds,last_run_at,last_status,last_error,run_count}|null}`。 |
| POST | `/system/storage/disk-guard` | admin（`force=true` 时需确认令牌） | 请求体 `{force?:bool, confirm_token?}`。`force=false` 仅在磁盘使用率达到 `retention.disk_emergency_percent` 时清理；`force=true` 需有效确认令牌并忽略开关/阈值立即清理至 `retention.disk_target_percent`。返回 `{triggered, forced, dry_run, reason?, usage_before, usage_after, removed:{flows,dns,tls,logs,alerts,audit,files,pcaps,orphan_pcaps}, actions:[...], thresholds}`。写审计 `system.storage.disk_guard`。 |
| POST | `/system/storage/purge/preview` | admin | 请求体 `{targets:[flows|dns|tls|logs|alerts|audit|pcap|files], older_than_days (1–3650)}`；只统计不删除，返回 `{targets, older_than_days, cutoff, counts, estimated_bytes}`（PCAP/还原文件只统计未被引用的）。 |
| POST | `/system/storage/purge` | admin + `X-Confirm-Token`（action=`storage.purge`, target=`"system"`） | 请求体 `{targets, older_than_days, confirm_token?}`；执行删除并返回 `{targets, older_than_days, removed, total_removed, usage_after}`。缺少/无效令牌 → 428 `CONFIRMATION_REQUIRED`。写审计 `system.storage.purge`。 |

后台调度：`storage.disk_guard` 每 30 秒（初始延迟 15s）、`storage.retention` 每 6 小时（初始延迟 120s），启动时由 storage_guard 域 `on_startup` 注册。

### 17.4 GeoIP 数据

> 正式版（§1.7）：创建/导入 `is_demo=true` 与修改历史演示记录返回 403 `DEMO_DISABLED`（`feature="geoip_demo_record"`）；历史演示记录可查询/删除；`ensure_demo_seed` 不播种，`POST /system/geoip/reload` 仅按现存记录重建。

**GeoIpRecord 字段**：`{id, cidr, country_code, country_name, region, city, latitude, longitude, asn, as_org, is_demo, source, created_at, updated_at}`。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/system/geoip/records` | viewer+ | 过滤 `q`（cidr/country/city/as_org）、`country_code`、`is_demo`、`source`、分页；默认 `sort=cidr`。 |
| POST | `/system/geoip/records` | admin | `{cidr, country_code (ISO 3166-1 alpha-2，2 位大写), country_name?, region?, city?, latitude? (-90..90), longitude? (-180..180), asn?, as_org?, source? ("manual"), is_demo? (默认 false)}` → 201；CIDR 非法 422；同 cidr 已存在 409。 |
| PATCH/DELETE | `/system/geoip/records/{id}` | admin | 200/204。 |
| POST | `/system/geoip/import` | admin | `{format:"csv"|"json", content (≤5MB), mode:"skip"|"upsert" (默认 skip)}` → 200 `{total, created, updated, skipped, failed, errors:[{line, message}]}`。CSV 表头：`cidr,country_code,country_name,region,city,latitude,longitude,asn,as_org`；JSON 数组。逐行校验。 |
| GET | `/system/geoip/export` | admin | `format=csv|json` 附件。 |
| GET | `/system/geoip/lookup` | viewer+ | `?ip=8.8.8.8` → 200 `{ip, matched:bool, country_code?, country_name?, country_name_zh?, region?, city?, latitude?, longitude?, asn?, as_org?, cidr?, is_demo?, source?}`；`source` ∈ `manual`/`demo`/`upgrade`/`builtin`；`country_name_zh` 为按国家代码补充的中文显示名，未知代码成功查询时缺省/`null`。查询优先级：数据库记录（manual/demo）> 在线升级数据集（upgrade）> 内置离线库（builtin，DB-IP 2026-12，仅国家级 + 国家质心经纬度；`region/city/asn/as_org` 为 null，不因静态城市参考目录而有城市归属）；非法 IP 422；未命中 `matched:false`。 |
| POST | `/system/geoip/reload` | admin | 清空 GeoIP 内存索引并按当前库（及 `geo.demo_seed_enabled` 的演示种子）重建；内置演示段（`is_demo=true, source="demo"`）在启动时自动载入（若表内无 demo 记录且 `geo.demo_seed_enabled=true`）；200 `{reloaded:true, records, demo_records, duration_ms}`。 |
| GET | `/system/geoip/status` | viewer+ | 内置库与在线升级状态：`{builtin:{version,record_count,attribution,updated_at,reference:{country_count,countries_with_zh,place_count,countries_with_places,countries_without_places,attribution}}, current:{version,record_count,source("upgrade"|"builtin"),source_id,source_name,updated_at,is_builtin,previous_available}, auto_update_enabled, interval_minutes, last_check_at, last_update_at, last_status, last_error, sources:[...]}`。`reference` 为静态地理参考摘要，不是 IP 数据。 |
| GET | `/system/geoip/countries` | viewer+ | 200 `{country_count, countries_with_zh, place_count, countries_with_places, countries_without_places:[string], attribution, countries:[{country_code, country_name, country_name_zh, latitude, longitude, cities:[{country_code, name, name_ascii, region, latitude, longitude, capital, population}]}]}`；`countries` 按代码排序，`cities` 按首都、人口降序、名称稳定排序；返回副本。参考目录含 250 国/地区、849 个主要城市点，覆盖 225 国，25 国 `cities=[]`（合法空态）；`place_count`/覆盖数不随缓存调用方修改。仅供参考展示，不写入数据库，也不改变 IP `lookup` 的城市字段；国家英文/历史别名以 Natural Earth 快照为准。 |
| PUT | `/system/geoip/config` | admin | `{auto_update_enabled?, interval_minutes? (5–10080)}`；开启后由调度任务 `system.geoip_auto_update` 定期检查；默认关闭、间隔 1440 分钟。 |
| GET/POST | `/system/geoip/sources` | viewer+ / admin | 在线数据集源列表 / 新增源 `{name, url, format(auto|csv|json), enabled, verify_tls, sha256?, url 支持 {yyyy}/{mm} 占位符}`；URL 保存时与请求时均经出站 SSRF 校验（默认 HTTPS、拒绝私网/回环/元数据）。 |
| PATCH/DELETE | `/system/geoip/sources/{source_id}` | admin | 修改/删除源；默认源（id=1，DB-IP Lite 月度源）不可删除（409 `details.reason="default_source"`）。 |
| POST | `/system/geoip/sources/{source_id}/test` | admin | 下载并解析验证，不切换当前数据集；200 `{ok, record_count, format, message}`（失败仍 200 且 `ok=false`）。 |
| POST | `/system/geoip/upgrade` | admin | 可选 `{source_id?}`；同步下载→校验 sha256（可选）→解析→原子切换；成功或失败均 200（`{ok, updated, version, record_count, source_id, message, duration_ms}`）；无可用源 400 `details.reason="no_sources"`、指定停用源 400 `source_disabled`；失败保留原 `current` 并记录 `last_status="failed"`。 |
| POST | `/system/geoip/rollback` | admin | 回滚到上一版升级数据集；无上一版 409 `details.reason="no_previous"`；200 `{ok:true, rolled_back:true, version, record_count, source_id, source_name, message, previous_available}`。 |

升级数据集存放于 `<data_dir>/geoip/{config.json,current/,previous/}`（不新增数据库表）；详细格式、解析上限（2,000,000 条）、禁用重定向与测试隔离开关（`NDR_GEOIP_ALLOW_LOCAL`/`NDR_GEOIP_ALLOW_PRIVATE`）见 `docs/modules/system.md` §17。

`GET /system/geoip/countries` 的参考城市来自随包分发的 Natural Earth 1:10m 人口地物策展子集，不含 IP、CIDR 或 ASN，也不代表某 IP 的城市定位；国家质心、中文显示名、来源许可证与城市策展规则见 `backend/app/domains/system/data/README.md`。该接口只读，不需要演示开关或在线更新；参考文件损坏时国家/IP 查询继续工作，摘要显示零城市且不伪造地点。

### 17.5 服务管理

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/system/services` | viewer+ | `{items:[{name, display_name, description, status:"running"|"stopped"|"degraded"|"unknown", managed:bool, pid?, uptime_seconds?, restartable:bool, requires_confirm:true, on_linux:bool, simulated:bool, last_checked_at, detail?}], platform:{is_linux, is_docker, systemd_available}}`。服务名（稳定）：`ndr-api`（必有）、`ndr-capture`（可选）、`ndr-probe`（可选）、`postgresql`（可选）、`docker`（docker 部署时）。实现按实际存在输出（默认至少 `ndr-api`）；`status` 来自 systemd/docker/进程检查；非 Linux → `simulated:true, managed:false, restartable:false`。 |
| POST | `/system/services/{name}/restart` | admin + X-Confirm-Token（action=`service.restart`, target=`{name}`） | **非 Linux 或非托管（开发模式）**：不执行真实操作、不校验不消耗令牌，200 `{name, status:"simulated", executed:false, simulated:true, message:"当前平台不支持服务管理，已模拟重启"}`。**Linux 且 systemd/docker 托管**：必须有效令牌，缺失/无效/已用/过期 → 428 CONFIRMATION_REQUIRED；target/action 不匹配 → 422 `details.reason="mismatch"`；通过则执行重启（`ndr-api` 用后台延迟 1s 执行确保响应返回）：202 `{name, status:"restarting", executed:true, simulated:false, message}`。未知服务 404；`restartable=false` → 409 `details.reason="not_restartable"`。写审计。 |

### 17.6 主机重启

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| POST | `/system/host/reboot` | admin + X-Confirm-Token（action=`host.reboot`, target=`"host"`） | 请求体 `{delay_seconds? (0–300 默认 3), confirm_token?}`。**功能边界**：需 env `NDR_HOST_OPS_ENABLED=true` 且设置 `host.ops_enabled=true`，否则 **409 `HOST_OPS_DISABLED`**（`details.reason="host_ops_disabled"`）；功能开启但非 Linux → 200 `{executed:false, simulated:true, message:"当前平台不支持主机重启，已模拟"}`（不校验令牌）；功能开启且 Linux → 必须有有效令牌（缺失 428），通过后后台延迟 `delay_seconds` 执行 `systemctl reboot`/`shutdown -r now`，返回 202 `{executed:true, simulated:false, scheduled_at, message:"系统将在 N 秒后重启"}`；写审计。可用性见 `GET /system/info.features.host_ops`。 |

### 17.7 确认令牌

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| POST | `/system/confirmations` | admin | `{action, target, purpose? (默认 "host_action", ≤200)}` → 201 `{token (随机 32+ 字符 URL-safe，仅此一次返回), token_type:"X-Confirm-Token", action, target, purpose, expires_at, expires_in_seconds:120 (取自设置 security.confirm_token_ttl_seconds)}`。`action` ∈ `service.restart|host.reboot|network.apply|host.isolate|host.restore|dns.apply|system.offline_upgrade|system.online_upgrade|storage.purge`（未知 422）；`target` 非空（≤200；service.restart=服务名；host.reboot="host"；network.apply=接口名或 "routes"；host.isolate/restore=目标 host 标识；dns.apply="system"；system.offline_upgrade="system"；system.online_upgrade="system"）。库中只存 `token_hash=sha256(token)`，`issued_to`=user_id。写审计（签发）。 |
| GET | `/system/confirmations` | admin | 最近签发的确认令牌记录（不含明文 token：`{id, action, target, purpose, issued_to, expires_at, used_at, created_at, is_active}`），分页。 |
| （校验语义） | — | — | 受保护端点读取 `X-Confirm-Token`（或 body.confirm_token）：缺失/格式无效 → 428 `details.reason="missing"|"invalid"`；无匹配 hash → 428 "invalid"；`used_at` 非空 → 428 "used"；过期 → 428 "expired"；action/target 不匹配 → 422 `details.reason="mismatch"`；有效则执行并在成功后（或开始真实执行时）置 `used_at=now`（单次），用条件更新（`WHERE used_at IS NULL`）防重放。TTL 由 `security.confirm_token_ttl_seconds`（默认 120）控制。写审计（使用/拒绝）。 |

### 17.8 主机实时指标（t28 新增）

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/system/host/metrics` | viewer+ | 主机实时运行状态与性能指标（只读：不写库、不写审计、不执行命令、不访问网络）。查询参数：`window_seconds`（int，60–1800，默认 300）、`top_n`（int，1–20，默认 5）、`include_processes`（bool，默认 true）；越界/类型错误 → 422。返回：`{collected_at, sample_interval_seconds:2.0, window_seconds, top_n, include_processes, host:{hostname, boot_time, uptime_seconds, os, kernel, arch, cpu_model, cpu_count}, cpu:{percent, per_core[], load_avg[1,5,15]|null, logical_cores}, memory:{total, used, available, percent, swap_total, swap_used, swap_percent}, disks:[{device, mountpoint, fstype, total, used, free, percent}], disk_io:{read_bytes_per_sec, write_bytes_per_sec, read_iops, write_iops, read_bytes_total, write_bytes_total}, network:{interfaces:[{name, is_up, speed_mbps, bytes_sent_per_sec, bytes_recv_per_sec, packets_sent_per_sec, packets_recv_per_sec, err, drop, addresses[]}], total_sent_per_sec, total_recv_per_sec}, processes:{total, running, top:[{pid, name, username, cpu_percent, memory_percent, rss_bytes}], collected_at, refreshing}, sensors:{temperatures:[{chip, label, current_c, high_c, critical_c}], fans:[{name, label, current_rpm, high_rpm}], battery:{percent, power_plugged, secsleft_seconds}|null}, capabilities:{psutil_available, psutil_version, cpu, cpu_per_core, load_avg, memory, swap, disks, disk_io, network, network_speed, processes, process_username, sensors_temperature, sensors_fans, sensors_battery, rates_available}, degraded:bool, limitations:[str], notes:[str], history:[{ts, cpu_percent, memory_percent, net_sent_bps, net_recv_bps, disk_read_bps, disk_write_bps, load_1}]}`。 |

> **t28 实现备注**：上述响应字段以 `backend/app/domains/system/hostmetrics.py` 为准。① 数据仅来源于 `psutil`，进程只暴露 `pid/name/username/cpu_percent/memory_percent/rss_bytes`，不返回环境变量/命令行/密钥；② 速率字段由相邻采样计数器差分计算，首次采样/时钟回退/采集异常恢复后的首采样返回 `0.0` 且 `capabilities.rates_available=false` 并在 `notes` 说明；③ 传感器、swap、psutil 等不可用时不报错，返回降级指标（`degraded=true` + `limitations`）；`psutil` 不可用或采集异常仍返回 200；④ `include_processes=false` 时 `processes.top=[]`、`total/running/collected_at=null`，`capabilities.processes/process_username=false`；⑤ Windows 进程枚举为单飞后台线程异步刷新，首次可能 `refreshing=true` 且 `top=[]`；⑥ 采样间隔 2s、内存环缓冲最多 1024 点（约 34 分钟），GET 按需采样（缓存 2s 内复用），调度任务 `system.host_metrics` 可通过环境变量 `NDR_HOST_METRICS_SCHEDULER=0` 关闭（多 worker 部署时仅一个 worker 开启或全部关闭）。

### 17.9 离线整机升级（T74 新增；部署侧助手见 `docs/modules/system.md` §18）

管理员把正式发布 ZIP（含 SHA-256）交给系统内受控 root 助手完成整机升级；本组 API 不新增数据库表，状态落在 `<install_home>/upgrade/`（`jobs/`、`queue/`、`files/`、`status/`、`logs/`）。上传流式校验，不执行 ZIP 内任何代码；真正的安装由部署侧 root 助手（`deploy/offline_upgrade_helper.py`，systemd `sulan-ndr-offline-upgrade.path`）在队列触发后调用 `install.sh upgrade --bundle <zip> --yes` 完成。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/system/upgrade/offline/status` | viewer+ | 离线升级能力与当前状态。返回 `{supported:bool, reason:"supported"|"not_linux"|"not_installed"|"helper_not_installed"|"helper_inactive"|"layout_invalid", guidance:str, current:{version,build,edition,arch}, limits:{max_zip_bytes:536870912, max_uncompressed_bytes:1073741824, max_entries:20000}, active_job: 摘要|null, deployment:"native"|"docker"|"unknown"}`。`reason` 判定顺序：非 Linux → `not_linux`；缺少 `<install_home>/install.json` → `not_installed`；manifest `mode=docker` → `helper_not_installed`（`guidance` 指向 `ndrctl upgrade --bundle <离线包>`）；`<install_home>/upgrade` 或其子目录为符号链接/非目录 → `layout_invalid`；缺少 `<install_home>/deploy/offline_upgrade_helper.py` → `helper_not_installed`；systemd 路径单元 `sulan-ndr-offline-upgrade.path` 未激活 → `helper_inactive`（`guidance` 给出 `systemctl enable --now sulan-ndr-offline-upgrade.path`）；否则 `supported:true`。`active_job` 为最新活跃作业摘要（无则 `null`）。`GET /system/info` 的 `features.offline_upgrade` 为同一判定的布尔值。 |
| POST | `/system/upgrade/offline` | admin + `X-Confirm-Token`（action=`system.offline_upgrade`, target=`"system"`） | `multipart/form-data`：`file`=发布 ZIP（必填）；`sha256`=文本（可选，64 位十六进制或 `SHA256SUMS` 行）；`sha256_file`=文本文件（可选，≤256 KiB，同上格式）。**至少一个摘要来源**，否则 400 `SHA256_REQUIRED`；两者都给且不一致 → 422 `SHA256_MISMATCH`。校验成功后写作业 JSON 与队列触发文件，返回 **202** `{job_id, status:"queued", package:{filename,sha256,version,build,arch,edition}, current:{version,build,edition,arch}}`。详见下方规则。 |
| GET | `/system/upgrade/offline/jobs` | admin | 分页查询升级作业（`page`/`page_size` 标准分页结构 `{items,total,page,page_size,pages}`），按 `requested_at` 倒序（同刻按 `job_id` 倒序）；列表项为作业摘要，**不含** `log_tail`。 |
| GET | `/system/upgrade/offline/jobs/{job_id}` | admin | 单个作业详情：合并 `upgrade/jobs/<job_id>.json` 与 `upgrade/status/<job_id>.json`。未知或格式非法的 `job_id` → 404 `NOT_FOUND`。 |

**作业详情字段**：`job_id, status, stage, progress (0–100), message, error, active, terminal, created_at, updated_at, finished_at, filename, zip_sha256, target:{version,build,arch,edition}, current:{version,build}, backup_name, exit_code, log_tail`。
- 尚无助手状态文件时：`status="queued"`、`stage="queued"`、`progress=0`、`message="等待升级助手处理"`、`active=true`、`terminal=false`、`updated_at=created_at`、`log_tail=[]`。
- 状态文件 `status` ∈ `queued|validating|upgrading|restarting|succeeded|rolled_back|failed`；终态为 `succeeded|rolled_back|failed`（`active=false`、`terminal=true`）；`rolled_back` 表示升级失败但已恢复旧版本。
- `error` 脱敏并截断至 2000 字符；`log_tail` 先逐行脱敏（`Bearer`、URL userinfo、`password/token/secret/api_key/authorization/cookie/x-api-key/ndr_initial_admin_password/ws-ticket/confirm-token/totp` 等），仅保留末尾 50 行且不超过 8 KiB。

**提交校验规则与顺序**：
1. 确认令牌（`X-Confirm-Token`，action=`system.offline_upgrade`，target=`system`；缺失/无效/过期/复用 428 `CONFIRMATION_REQUIRED`；不匹配 422）。
2. 能力门控：`supported=false` → 409 `OFFLINE_UPGRADE_UNSUPPORTED`，`details={reason, guidance}`。
3. 活跃作业互斥：存在活跃作业 → 409 `UPGRADE_IN_PROGRESS`，`details={reason:"upgrade_in_progress", active_job_id, active_job}`；入队前在进程锁内再次检查。
4. 摘要来源：`sha256_file` 内容或 `sha256` 文本（≤256 KiB，超限 413 `PAYLOAD_TOO_LARGE`）解析为 64 位十六进制摘要，或 `SHA256SUMS` 条目（`<hex><空格>[*]<filename>`，按上传文件原始 basename 或安全文件名匹配；允许 UTF-8 BOM 与 `#` 注释）。非法 → 422 `SHA256_INVALID`；缺失 → 400 `SHA256_REQUIRED`；两源不一致 → 422 `SHA256_MISMATCH`。
5. 上传：安全文件名 `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.zip$`（不合法时回退 `upgrade-<job_id 后 12 位>.zip`）；流式写入 `<install_home>/upgrade/files/<job_id>/`（独占临时文件，校验后原子改名，0640），同时计算 SHA-256。ZIP > 512 MiB → 413 `PAYLOAD_TOO_LARGE`（`details={field:"file", max_zip_bytes}`）；空文件 → 422 `PACKAGE_INVALID`（`reason:"empty_zip"`）；读写失败 → 400 `UPLOAD_FAILED`；实算摘要与期望不一致 → 422 `SHA256_MISMATCH`（`details={expected, actual}`）。
6. 包校验（422，`details.reason`）：读取 ZIP 中央目录，拒绝绝对路径/`..`/反斜杠/NUL（`absolute_path`、`path_traversal`、`illegal_entry`）、加密条目（`encrypted_entry`）、符号链接（`symlink_entry`）、特殊文件（`special_entry`）、多顶层目录（`multiple_top_dirs`，仅允许单一顶层目录）、重复条目（`duplicate_entry`）、异常压缩（`compress_size=0` 且 `file_size>0`，`abnormal_compression`）、条目数超 20,000 或解压总大小超 1 GiB（413 `PAYLOAD_TOO_LARGE`）。必需文件：`RELEASE.json`、`VERSION`、`LICENSE`、`install.sh`、`backend/app/main.py`、`frontend/dist/index.html`（缺失 422 `PACKAGE_INVALID`，`reason:"missing_required_file"`, `missing`）。`RELEASE.json`（≤64 KiB）必须 `product="Sulan NDR"`（否则 422 `PRODUCT_MISMATCH`）、`package_format` 为 `1`（`package_format_invalid`）、`license="MPL-2.0"`（`license_invalid`）、`version`/`build` 合法（`version_invalid`/`build_invalid`）、`edition` 缺省或 ∈ `{standard, community, enterprise, all, offline, full}`（否则 422 `EDITION_INVALID`）；`arch` 必须为 `all`/`x86_64`/`aarch64` 且兼容本机（否则 422 `ARCH_MISMATCH`）。`VERSION` 必须等于 `RELEASE.json.version`（`version_mismatch`）。必须存在与 `RELEASE.json.arch` 对应的 `deploy/wheelhouse/<arch>/*.whl`（`arch=all` 时用本机架构目录；至少 1 个 wheel 且文件名通过架构/ABI 校验，否则 `wheelhouse_missing`/`wheelhouse_incompatible`）；若 `wheelhouse_arches` 存在，必须包含本机架构或 `all`（否则 `ARCH_MISMATCH`）。
7. 版本策略：拒绝降级——目标 `version` 低于当前 → 422 `VERSION_TOO_OLD`（`details.reason="version_downgrade"`）；版本相同但 `build` 按数字段比较更旧 → 422 `VERSION_TOO_OLD`（`details.reason="build_downgrade"`）；相同版本相同 build、更高版本、更高 build 允许。
8. 入队：写 `upgrade/jobs/<job_id>.json`（`schema=1, job_id, filename, zip_path, zip_sha256, sha256_source:"text"|"file", requested_by, requested_at(UTC Z), current_version, current_build, target_version, target_build, target_edition, target_arch`；`target_arch` 为本任务增量字段，助手忽略未知键）与 `upgrade/queue/<job_id>.trigger`。失败时清理作业目录/作业 JSON/trigger。

**错误码**：本组新增顶层错误码：400 `SHA256_REQUIRED`、`UPLOAD_FAILED`；409 `OFFLINE_UPGRADE_UNSUPPORTED`、`UPGRADE_IN_PROGRESS`；422 `SHA256_INVALID`、`SHA256_MISMATCH`、`PACKAGE_INVALID`、`PRODUCT_MISMATCH`、`ARCH_MISMATCH`、`EDITION_INVALID`、`VERSION_TOO_OLD`。确认令牌错误沿用 428/422 `CONFIRMATION_REQUIRED`。

**审计**：
- 提交：`system.offline_upgrade.submit`，`resource_type="offline_upgrade_job"`，`resource_id=job_id`（如有）。成功 `outcome=success,status_code=202`；校验/业务失败 `outcome=failed`（`reason=错误码`）；确认令牌/能力/活跃互斥拒绝 `outcome=denied`（`reason=confirmation_rejected|status.reason|upgrade_in_progress`）。`detail` 含 `job_id, filename, sha256, target_version, target_build, reason`，不含令牌、密码或请求体。
- 终态：核心调度器周期任务 `system.offline_upgrade_observer`（3 秒）扫描终态作业，每个作业**恰好一次**写入 `system.offline_upgrade.completed`（`status=succeeded`，`outcome=success`，`status_code=200`）或 `system.offline_upgrade.failed`（`status=failed|rolled_back`，`outcome=failure`，`status_code=500`）；`actor_type=system`，`resource_type="offline_upgrade_job"`，`detail={job_id, filename, sha256, target_version, target_build, status, outcome, current_version, current_build, backup_name, exit_code, finished_at, error(脱敏≤300)}`。去重标记 `upgrade/jobs/.audited-<job_id>`（`O_CREAT|O_EXCL` 原子创建；审计写入或校验失败则删除标记下轮重试，重启后不重复写）。

**边界**：本组 API 只负责校验、排队与观测；上传后的实际升级由部署侧 root 助手串行执行（见 `docs/modules/system.md` §18）。能力由 `<install_home>` manifest、helper 文件与 systemd 路径单元共同决定；非 Linux 或不满足条件时明确返回 `supported:false` 与原因，不模拟升级，不伪造状态。`deployment=docker` 时 API 不支持系统内升级（返回 `helper_not_installed` 与 `ndrctl upgrade` 指引）。

### 17.10 在线自动升级（t2 新增）

在管理员确认下从 Gitee Releases 检查并拉取正式发布包，验证 Ed25519 分离签名、清单与 ZIP 完整性后，复用 §17.9 的离线升级队列/作业目录/root 助手链路（不新增数据库表；检查状态仅进程内缓存）。默认更新源为 `https://gitee.com/api/v5/repos/mq5ip/sulan-ndr/releases/latest`（仓库 `mq5ip/sulan-ndr`）；环境变量 `NDR_ONLINE_UPGRADE_URL` 仅供测试/镜像覆盖，必须为 HTTPS 公网地址（经 `core.outbound.check_outbound_url` 校验，拒绝回环/私网/链路本地/元数据地址；重定向逐跳复验且最多 3 跳、目标必须 HTTPS）。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/system/upgrade/online/status` | viewer+ | 只读、不访问网络、不写审计。返回 `{available, reason, guidance, current:{version,build,edition,arch}, source:{url,default,override,repository,host}, signature:{algorithm:"ed25519", key_configured, key_fingerprint, status:"unchecked"|"valid"|"invalid"|"unavailable", message, checked_at}, update_available, latest, last_check, active_job, limits:{max_zip_bytes:536870912,max_manifest_bytes:131072,max_assets:8,max_redirects:3}, deployment}`。`available=true` 需同时满足：离线升级能力 `supported=true`、更新源 URL 结构合法且为 HTTPS 公网地址、内置受信公钥可加载；否则 `false` 且给出 `reason`（如 `not_linux`/`not_installed`/`helper_not_installed`/`helper_inactive`/`layout_invalid`/`public_key_unavailable`/`invalid_url`/`ssrf_blocked`）与 `guidance`。检查结果仅进程内缓存（按 `<install_home>` 隔离，更新源变化即失效）。 |
| POST | `/system/upgrade/online/check` | admin | 实时检查 Gitee Releases（不下载 ZIP），缓存并返回 `{ok, checked_at, reason, message, current, source, signature, update_available, latest}`；`latest` 含 `version/build/edition:"release"/product/tag/assets` 与所选本机架构 `asset:{name,arch,sha256,size}`。签名/清单/架构/抓取失败以 HTTP 200 + `ok=false` 返回（`reason` 为具体原因，验签失败时 `signature.status="invalid"`，`signature.status="valid"` 才表示已用受信公钥通过验签）；仅更新源非法/SSRF 配置返回 422 `VALIDATION_ERROR`（`details.reason=invalid_url|ssrf_blocked`）。写审计 `system.online_upgrade.check`（`resource_type="online_upgrade"`，`resource_id=null`）。 |
| POST | `/system/upgrade/online/upgrade` | admin + `X-Confirm-Token`（action=`system.online_upgrade`, target=`"system"`） | 实时重新检查后流式下载所选架构 ZIP（≤512 MiB，单请求超时 20s/总下载期限 900s），校验 SHA-256/大小/版本/build/架构/`edition=release`/产品名，并复用 §17.9 ZIP 校验与作业入队；返回 **202** `{job_id, status:"queued", origin:"online", package:{filename,sha256,version,build,arch,edition}, current}`；进度与终态复用 `GET /system/upgrade/offline/jobs/{job_id}`（该详情不新增 `origin` 字段）。写审计 `system.online_upgrade.submit`（`resource_type="offline_upgrade_job"`，`resource_id=job_id`，`detail` 含 job_id/filename/sha256/target_version/target_build/origin/source_host，不含令牌）。 |

**发布清单与分离签名**：
- Gitee Release 资产必须包含 `update-manifest.json` 与 `update-manifest.json.sig`（以及所选架构的 ZIP）。
- 签名：Ed25519，签名覆盖 `update-manifest.json` 的**精确字节**；先验签再解析清单。`.sig` 接受原始 64 字节（可带末尾 LF/CRLF）、标准 base64 文本或 128 位十六进制文本；缺失 → `signature_missing`，编码非法 → `signature_format_invalid`，验签失败/公钥不匹配/清单被篡改 → `invalid_signature`（统一 422 `SIGNATURE_INVALID`，`details.reason`）。
- 清单（严格 JSON，拒绝重复键/NaN；≤128 KiB，≤8 个资产）：`{schema:1, product:"Sulan NDR", version:"x.y.z", build:"<构建号,1..128 可打印字符>", edition:"release", assets:[{name:"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.zip$", arch:"all"|"x86_64"|"aarch64", sha256:"<64 位小写十六进制>", size:<正整数字节>}]}`。`product` 非 `"Sulan NDR"` → 422 `PRODUCT_MISMATCH`；`edition` 非 `release` → 422 `EDITION_INVALID`；清单/资产结构非法 → 422 `PACKAGE_INVALID`（`manifest_invalid`/`manifest_assets_invalid`）；单个资产 `size>512 MiB` → 413 `PAYLOAD_TOO_LARGE`（`asset_too_large`）。
- 更新源响应上限 512 KiB、清单 128 KiB、签名 4 KiB、重定向 ≤3；超限与网络失败返回 503 `SERVICE_UNAVAILABLE`（`details.reason` ∈ `update_source_unreachable`/`release_api_invalid`/`release_response_too_large`/`manifest_too_large`/`signature_too_large`/`too_many_redirects`/`redirect_invalid`/`redirect_insecure`/`download_timeout`/`release_asset_missing`/`manifest_asset_missing`）；出站校验拒绝 → 422 `VALIDATION_ERROR`（`outbound_blocked`）。

**提交校验顺序与错误**：
1. 确认令牌（缺失/无效/过期/复用 428 `CONFIRMATION_REQUIRED`；不匹配 422）。令牌在进入校验时即单次消费，后续失败需重新申请。
2. 能力/公钥门控：`available=false` → 409 `OFFLINE_UPGRADE_UNSUPPORTED`（`details={reason,guidance}`）；缺公钥/公钥非法时 `reason="public_key_unavailable"`。
3. 活跃作业互斥：存在活跃离线升级作业 → 409 `UPGRADE_IN_PROGRESS`（`details={reason:"upgrade_in_progress", active_job_id, active_job}`）；并发在线提交锁被占用 → 409 `UPGRADE_IN_PROGRESS`（`details.reason="online_upgrade_in_progress"`）。
4. 实时检查与签名/清单校验（同 `check`）：验签失败 422 `SIGNATURE_INVALID`；清单/产品/架构/版本失败分别 422 `PACKAGE_INVALID`/`PRODUCT_MISMATCH`/`ARCH_MISMATCH`/`EDITION_INVALID`；`machine` 不在支持架构 → 422 `ARCH_MISMATCH`（`arch_unsupported`）；清单无本机架构且无 `all` → 422 `ARCH_MISMATCH`（`arch_mismatch`）；目标不高于当前版本 → 409 `CONFLICT`（`already_latest`），降级 → 422 `VERSION_TOO_OLD`（`version_downgrade`/`build_downgrade`）。
5. 下载 ZIP 到 `upgrade/files/<job_id>/` 临时文件，边下边算 SHA-256 与大小：与签名清单不一致 → 422 `CHECKSUM_MISMATCH`（`sha256_mismatch`/`size_mismatch`，`details` 含期望/实际）；失败删除临时文件与作业目录，不留半成品。
6. 复用 §17.9 校验：`validate_zip_package`（ZIP 结构/路径/符号链接/压缩炸弹/必需文件/`RELEASE.json`/wheelhouse 等）+ `edition=="release"` + 清单与包内 `version`/`build` 一致（否则 422 `PACKAGE_INVALID`，`reason="manifest_mismatch"`）+ 架构一致 + 不降级；失败同样清理。
7. 写 `upgrade/jobs/<job_id>.json`（含 `origin:"online"`、`sha256_source:null`）与 `upgrade/queue/<job_id>.trigger`，由既有部署侧 root 助手执行；进度查询复用 §17.9。

**后台定时检查（及时提示新版本）**：后端启动时若未显式关闭，会向现有 scheduler 注册周期任务 `online_upgrade_auto_check`，定期只读检查 Releases 并把结果写入与 `POST /system/upgrade/online/check` 相同的进程内缓存，使前端只读 `GET /system/upgrade/online/status` 即可及时发现新版本。环境变量：`NDR_ONLINE_UPGRADE_AUTO_CHECK`（默认开启；`0/false/off/no/disabled` 关闭注册）、`NDR_ONLINE_UPGRADE_CHECK_INTERVAL_SECONDS`（默认 21600 秒 = 6 小时，夹取到 300..604800 秒）、`NDR_ONLINE_UPGRADE_CHECK_INITIAL_DELAY_SECONDS`（默认 20 秒，夹取到 1..604800 秒）。该任务**只检查、绝不下载或安装**，仍走同一更新源/出站安全/Ed25519 验签/清单校验链路；本次检查失败或异常时保留上一次成功快照（不覆盖缓存），且任务本身不抛出异常（返回 `{"ok":false,"reason":"auto_check_failed"}`）。响应键与手动 `check` 一致，不新增字段。

**受信公钥（`trusted_release_key.pub`）与用户步骤**：
- 位置：`src/backend/app/domains/system/trusted_release_key.pub`（随代码导入，运行时位于 `app/domains/system/trusted_release_key.pub`）。仓库不含任何私钥；**该文件须由用户/发布方在本地生成并写入，未提供或非法时在线升级 fail-closed（`available=false`、`reason="public_key_unavailable"`、`features.online_upgrade=false`，不发起网络请求）**。
- 支持格式（文本文件 ≤8192 字节；`#` 开头注释行与空行忽略）：① PEM `-----BEGIN PUBLIC KEY-----`（Ed25519 SubjectPublicKeyInfo）；② 64 位十六进制原始 32 字节；③ 原始 32 字节的 base64。`signature.key_fingerprint` 为原始 32 字节公钥的 SHA-256 十六进制。
- 生成步骤（在用户自己的可信机器执行，私钥离线保管、不入库/不入包/不进对话）：`python3 -c "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey; from cryptography.hazmat.primitives import serialization; k=Ed25519PrivateKey.generate(); open('ed25519_private.pem','wb').write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())); open('trusted_release_key.pub','wb').write(k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))"`（或 `openssl genpkey -algorithm ED25519 -out ed25519_private.pem` + `openssl pkey -in ed25519_private.pem -pubout -out trusted_release_key.pub`）；把 `trusted_release_key.pub` 放入上述路径后重启后端。发版时对 `update-manifest.json` 精确字节用同一私钥签名（如 `openssl pkeyutl -sign -inkey ed25519_private.pem -rawin -in update-manifest.json -out update-manifest.json.sig`），将清单、签名与 ZIP 一并上传为 Gitee Release 资产。测试使用内存临时密钥注入，不依赖仓库公钥文件。

---

## 18. network（网卡、路由、DNS 运维）

域：network（platform t13）｜模型：network_interfaces、static_routes、system_settings（network.dns）｜前缀：`/network`｜读 viewer+；写 admin。**所有真实网络配置操作仅在 Linux 且宿主具备权限时执行；否则返回模拟结果 `{simulated:true, executed:false, message}` 且不校验/不消耗确认令牌（非 Linux）**。

### 18.1 网卡

**NetworkInterface 字段**：`{id, name, role, alias, mac, is_up, speed_mbps, mtu, mode, ipv4_address, prefix_len, gateway, dns_servers, is_management, capture_enabled, promiscuous, description, last_seen, created_at, updated_at}`。`role` ∈ `management|capture|other`；`mode` ∈ `dhcp|static`。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/network/interfaces` | viewer+ | 系统实际网卡与 DB 记录合并视图：`{items:[{...NetworkInterface 字段, exists:bool, display_name?, state?}], platform:{is_linux, raw_available, simulated}, generated_at}`。默认管理口规则：配置了默认网关/路由或标记为 management 的物理网卡；若无标记，第一块有默认路由的物理网卡。非 Linux：返回模拟/演示接口数据（顶层 `simulated:true`）：至少 `lo`、管理口 `eth0`、采集口 `eth1`（DB 无记录则构造演示项并 `exists:false`；DB 记录照常返回）。Linux：通过 psutil/netlink/`ip` 命令读取（名字、MAC、up、MTU、speed、IPv4、前缀、网关、是否管理口）。 |
| PATCH | `/network/interfaces/{name}` | admin | **元数据**（`alias, role, capture_enabled, promiscuous, description, is_management`）→ 直接存 DB 并返回 200。**L3 配置**（`mode, ipv4_address, prefix_len, gateway, dns_servers`）→ 非 Linux：200 `{interface, simulated:true, executed:false, applied:{...}, message:"非 Linux 环境，已保存配置但未真实应用（模拟）"}`（DB 更新为请求值）；Linux：需 `X-Confirm-Token`（action=`network.apply`, target=`{name}`），缺失 428；执行（netplan/nmcli/ip 命令由实现选择）；成功 200 `{interface, simulated:false, executed:true, message, requires_reconnect?: bool}`；失败 409 `CONFLICT`（`details.reason="apply_failed"`）。修改管理口 IP 时提示 `requires_reconnect:true`。修改 loopback 拒绝 422。校验：`ipv4_address` 合法、`prefix_len` 1–32、`mode` ∈ dhcp|static（static 需 ip 与 prefix）、`gateway` 与 IP 同网段（若给出否则 422）、`dns_servers` 合法 IP 列表。 |
| POST | `/network/interfaces/{name}/preview` | admin | 网卡 L3 配置**演练**（不校验/不消耗确认令牌、不持久化、不执行命令）：请求体同 PATCH 的 L3/元数据字段（可带 `dry_run`/`confirm_token`，均忽略）；200 `{name, interface, dry_run:true, valid:true, simulated:!is_linux, executed:false, persisted:false, current, desired, applied, commands, changes, message}`；校验失败 422。 |

### 18.2 静态路由

**StaticRoute 字段**：`{id, destination, prefix_len, gateway, interface, metric, enabled, description, created_by, created_at, updated_at}`。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/network/routes` | viewer+ | DB 静态路由列表（过滤 `enabled`、`interface`，分页）；`include_system=true` 时追加 `system_routes:[{destination, prefix_len, gateway, interface, metric, protocol?, flags?}]`（Linux 从 ip route 读取；非 Linux 为空）。 |
| POST | `/network/routes` | admin | `{destination, prefix_len (0–32), gateway?, interface? (至少提供其一), metric? (默认 100), enabled? (默认 true), description?}` → 201；`destination` 合法 IPv4（含 0.0.0.0 default）、规范化；同 (destination, prefix_len, gateway, interface) 已存在 409；不自动应用到系统（需 `/network/routes/apply`）。 |
| PATCH/DELETE | `/network/routes/{id}` | admin | 200/204（不自动应用；已应用的删除需再次 apply）。 |
| POST | `/network/routes/apply` | admin | `{route_ids? (缺省=全部 enabled=true 的路由), confirm_token?}` → 非 Linux：200 `{simulated:true, executed:false, applied_route_ids, message}`；Linux 需 X-Confirm-Token（action=`network.apply`, target=`"routes"`）→ 写 netplan 或 `ip route replace`（实现选择）并记录 detail；成功 200 `{simulated:false, executed:true, applied_route_ids, message}`；失败 409 `CONFLICT`（`details.reason="apply_failed"`, `details.errors`）。写审计。 |
| POST | `/network/routes/preview` | admin | 静态路由应用**演练**（不校验/不消耗确认令牌、不执行）：请求体 `{route_ids? (int[], ≤500), confirm_token?, dry_run?}`；200 `{simulated:!is_linux, executed:false, dry_run:true, route_ids, commands, message}`。 |

### 18.3 DNS

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/network/dns` | viewer+ | 200 `{servers:[str], search_domains?:[str], source:"settings", system_dns?:[str] (Linux 读 /etc/resolv.conf；非 Linux 空), simulated:bool, message?}`。设置 `network.dns={servers, search_domains}`。 |
| PUT | `/network/dns` | admin | `{servers:[str] (1–5 个合法 IP), search_domains?:[str]}`；**非 Linux**：保存设置 200 `{...as GET, simulated:true, executed:false, message:"非 Linux 环境，已保存 DNS 配置（模拟）"}`；**Linux**：需 X-Confirm-Token（action=`dns.apply`, target=`"system"`）→ 写 `/etc/resolv.conf` 或 netplan，成功 200 `{..., simulated:false, executed:true}`；失败 409 `CONFLICT` reason="apply_failed"（真实失败不改设置）；`restart_required?:true` 可选字段提示后端解析器缓存需重启生效。写审计；校验失败 422。 |
| POST | `/network/dns/preview` | admin | DNS 配置**演练**（不写 `/etc/resolv.conf`、不持久化设置、不校验/不消耗确认令牌）：请求体 `{servers:[str] (1–5 个合法 IP), search_domains?:[str], confirm_token?, dry_run?}`；200 `{servers, search_domains, valid:true, dry_run:true, simulated:!is_linux, executed:false, content (渲染后的 resolv.conf 文本), path, message}`；校验失败 422。 |

---

## 19. WebSocket（实时事件推送）

**端点**：`GET /api/v1/ws?ticket=<ticket>`（WebSocket upgrade）。**安全模型（T32）**：

- 浏览器无法为 WebSocket 设置自定义头，因此先通过已认证的 HTTPS 调用 `POST /api/v1/auth/ws-ticket` 获取一次性票据，再以 `?ticket=<ticket>` 握手。票据 30 秒有效、**仅能使用一次**（在进程内存中原子取出并作废，重放与非法输入不会通过），绑定用户角色、token scopes、`token_version`、access token 到期时间与 API Token id。
- 旧的 `?token=<access_token>` 查询参数**不再接受**（避免 access token 进入 URL 与访问日志），携带 `?token=` 会被当作无凭证以 4401 关闭。
- 非浏览器客户端也可用请求头 `Authorization: Bearer <access_token>` 或 `X-API-Key: tj_...`（或 `Authorization: tj_...`）握手，无需票据。
- `must_change_password=true` 的用户不能签发 ws-ticket（403 `details.reason="password_change_required"`），也不能连接 WebSocket（4401）。
- 凭证缺失/非法/过期/票据被重放或用户 `must_change_password`：握手可成功但服务端立即以 close code **4401** 关闭（reason=`unauthorized` / `token_expired` / `token_revoked` / `user_inactive` / `password_change_required`）。
- 连接建立后服务端约每 3 秒复核凭证状态：access token 到期、`token_version` 变化（登出/改密/被重置/降级/停用）、API Token 被吊销/过期、用户被停用或强制改密 → 以 4401 关闭连接，reason 对应 `token_expired` / `token_revoked` / `user_inactive` / `password_change_required`。
- **订阅受角色与 token scopes 限制**：每个 topic 映射到资源 scope（见 §19.3），`viewer` 可连接，但只能订阅其 token scopes 允许的 topic；未知 topic 一律拒绝（fail-closed）。事件数据与 REST 列表字段同构（不做敏感字段脱敏以外的裁剪）。
- **票据存储与部署边界（t19）**：一次性票据只在**单进程有界内存**（`OrderedDict`，键为票据哈希，锁内原子弹出；TTL 30s 用单调时钟判断）。`NDR_WS_TICKET_MAX_ENTRIES` 默认 10000、夹取 1–200000；满时先清理过期项，再淘汰最久未消费的票据并记 warning／`evicted` 计数。签发不写数据库；仅在无锁时尽力写一条 `auth.ws_ticket` 审计，t31 起写审计的事务设置 `SET LOCAL lock_timeout=50ms`（PostgreSQL 事务局部超时，替代原 SQLite `busy_timeout`），等锁超时则失败回滚并 warning，票据仍返回 201。正常无锁仍保留审计记录。`GET /api/v1/health` 的 `components.websocket.server.ticket_store` 只给非敏感计数：`{backend:"memory", ttl_seconds:30, max_entries, outstanding, issued, consumed, expired, evicted}`。重启或跨 worker 会使未消费票据失效（重新签发即可）；多 worker/多实例不共享票据，默认单 worker 部署。握手仍从数据库读取 User/API Token 校验 active/角色/`token_version`/到期，只有票据写入离开了热路径。旧的 `ws_tickets` 表仅为模式兼容保留，不再写新票据。

### 19.1 客户端 → 服务端 帧

全部为 JSON 文本帧：

```json
{"action":"ping"}
```
→ 服务端 `{"type":"pong","timestamp":"2026-12-14T10:00:00Z"}`。客户端应每 25–30s 发送一次 ping；服务端 75s 内未收到任何客户端帧（含 subscribe/ping）则以 close code **1001** 关闭连接。

```json
{"action":"subscribe","topics":["alerts","incidents","broadcasts"]}
```
→ **替换**当前订阅集合为该列表（不是追加）；合法 topic：`alerts, incidents, broadcasts, probes, capture, responses, notifications, ai, stats, signatures, logs`（见 §19.3）。未知 topic 静默忽略。请求中包含但当前 token scopes 无权访问的 topic 会被忽略并**先**收到错误帧：`{"type":"error","code":"FORBIDDEN","message":"无权订阅部分主题，已忽略","denied":[...按 ALL_WS_TOPICS 顺序...]}`，随后收到回执 `{"type":"subscribed","topics":[...当前集合...]}`。**连接建立后默认订阅当前 token scopes 允许的全部 topic**（未受限制的 JWT 会话默认即全部 11 个；受限 API Token 仅其可访问的主题）。

```json
{"action":"unsubscribe","topics":["logs"]}
```
→ 从当前集合移除列出的 topic，回执 `{"type":"subscribed","topics":[...当前集合...]}`。

未知 action 或非法 JSON → `{"type":"error","code":"BAD_REQUEST","message":"..."}`（连接保持）。

### 19.2 服务端 → 客户端 帧

```json
{
  "type": "alert.created",
  "event_id": "evt_01J...",
  "topic": "alerts",
  "timestamp": "2026-12-14T10:00:00.123Z",
  "data": { "id": 42, "alert_uid": "AL-...", "severity": "high", "status": "new", "source": "ids", "title": "...", "src_ip": "10.0.0.5", "dst_ip": "203.0.113.9", "incident_id": null, "created_at": "..." }
}
```

- `type`：事件类型（§19.3）；`event_id`：唯一事件 id（ULID/UUID 字符串，供客户端日志与去重）；`topic`：所属 topic；`timestamp`：服务端发布时刻 UTC ISO-8601 毫秒；`data`：事件载荷（见 §19.3，下游可增补字段，不可改名）。
- 仅推送客户端已订阅（且其角色/token scopes 允许）topic 的事件；`stats.tick` 每约 5s 广播一次；连接数上限默认每用户 5、全局 500（超出以 close code **1013** 关闭新连接）。
- 服务端错误帧：`{"type":"error","code":"...","message":"..."}`。
- 无 `Last-Event-ID` 缓冲/重放：断线期间事件不补发，客户端重连后应**重拉 REST 快照**（如当前页面数据）。

### 19.3 事件类型与 topic 契约

| 事件 type | topic | 触发 | data 主要字段 |
|---|---|---|---|
| `alert.created` / `alert.updated` | alerts | 检测/关联/分诊 | `{id, alert_uid, severity, status, source, title, src_ip, dst_ip, incident_id, created_at}` |
| `incident.created` / `incident.updated` | incidents | 关联/人工 | `{id, incident_uid, title, severity, status, attack_type, alert_count, updated_at}` |
| `incident.timeline` | incidents | 时间线新增 | `{incident_id, entry:{id, event_type, title, event_time}}` |
| `attack_chain.updated` | incidents | 攻击链重建 | `{incident_id, chain_id, chain_uid}` |
| `broadcast.created` / `broadcast.updated` | broadcasts | 播报队列 | `{id, broadcast_uid, text, tts_text, priority, mode, status, created_at}` |
| `probe.status` | probes | 心跳/离线判定/配置变更 | `{node_id, name, status, backlog_count, cpu_usage, last_heartbeat_at}` |
| `probe.command` | probes | 命令下发/完成 | `{node_id, command_id, command, status}` |
| `capture.status` | capture | 采集任务状态 | `{task_id, status, packets_captured, bytes_captured, alerts_generated, last_error}` |
| `response.updated` | responses | 响应动作状态 | `{id, action_uid, action_type, target_value, status, is_simulated, dry_run}` |
| `notification.delivery` | notifications | 投递结果 | `{id, channel_id, event_type, status, ref_type, ref_id}` |
| `ai.insight` | ai | 研判完成 | `{id, kind, ref_type, ref_id, is_fallback}` |
| `ai.report` | ai | 报告完成 | `{id, report_uid, status}` |
| `stats.tick` | stats | 约 5s 定时 | `{alerts_last_hour, active_incidents, probes_online, flows_per_sec, generated_at}` |
| `signature.updated` | signatures | 特征包激活/回滚 | `{kind, version, package_id}` |
| `log.source.status` | logs | 日志源状态 | `{source_id, name, status, received_count}` |

订阅关系（事件 → topic）固定：alert.* → alerts；incident.* / incident.timeline / attack_chain.updated → incidents；broadcast.* → broadcasts；probe.* → probes；capture.status → capture；response.updated → responses；notification.delivery → notifications；ai.* → ai；stats.tick → stats；signature.updated → signatures；log.source.status → logs。

**topic → 资源 scope 映射**（订阅/下发前校验，未知 topic 一律拒绝）：`alerts`→`alerts`、`incidents`→`incidents`、`broadcasts`→`broadcasts`、`probes`→`distributed`、`capture`→`capture`、`responses`→`response`、`notifications`→`notifications`、`ai`→`ai`、`stats`→`dashboards`、`signatures`→`signatures`、`logs`→`logs`。JWT 会话按角色（`viewer` 及以上）以全部 scope 处理；API Token 按 `role ∩ scopes` 计算可访问主题（`read` 或 `write` scope 均可接收/订阅；通配符 `*` 不能授予未映射资源）。

### 19.4 客户端重连建议

指数退避 1s → 2s → 4s … 上限 30s（带 ±20% 抖动）；重连成功并收到 `subscribed`（或恢复默认订阅）后重拉页面快照；页面隐藏时可降频 ping 但不得停止（否则 75s 被断开）。认证失效（4401）时：`token_expired` → 用 refresh token 刷新 access 并重新 `POST /api/v1/auth/ws-ticket` 获取新票据后重连；`token_revoked` / `user_inactive` / `password_change_required`（登出、改密、被重置/降级/停用）→ 丢弃本地会话并跳转登录页，不要自动重试。刷新失败同样跳转登录页。前端封装为单例 WS 客户端（`frontend/src/realtime/`），按 topic 分发到订阅者。

---

## 20. 字段与模型映射（61 张表 → API）

所有表位于 `Base.metadata`（`backend/app/models/`），**仅支持 PostgreSQL 16（psycopg 3）**；SQLite 已移除（t31）。字符串枚举常量来自 `app/models/enums.py`。以下为每个资源 API 的**规范字段名**；API 字段与列名一致，除特别注明。

| # | 表 | API 资源（§） | 备注 |
|---|---|---|---|
| 1 | users | /auth/*, /users（§2） | 永不返回 password_hash |
| 2 | refresh_tokens | /auth（内部） | jti、token_hash 不暴露 |
| 3 | api_tokens | /api-tokens（§2） | 明文 token 仅创建时返回一次；token_hash 不暴露 |
| 4 | audit_logs | /audit-logs（§2） | 只读 |
| 5 | assets | /assets（§10） | tags 为数组 |
| 6 | asset_discovery_candidates | /assets/discovery-candidates（§10） | |
| 7 | capture_tasks | /capture/tasks（§3） | interface/status 等 |
| 8 | pcap_files | /capture/pcaps（§3） | 下载走 /capture/pcaps/{id}/download |
| 9 | flows | /capture/flows、/search?scope=flows（§3、§11） | **列 `metadata` 在 API 中名为 `metadata`**：ORM 属性为 `Flow.meta`（`mapped_column("metadata", ...)`），Pydantic 输出 alias `metadata`，输入亦用 `metadata` |
| 10 | dns_records | /capture/dns、/search?scope=dns（§3、§11） | answers 为数组 |
| 11 | tls_sessions | /capture/tls、/search?scope=tls（§3、§11） | alpn/risk_flags 数组；packet_length_stats/timing_stats 对象 |
| 12 | recovered_files | /capture/files、/detection/files/{file_id}/scan、/intel/sandbox/submissions（§3、§4、§7） | storage_path 不对 API 暴露（除下载端点）；`id` 即 file_id |
| 13 | alerts | /alerts、/incidents/{id}/alerts（§12） | evidence 仅在详情或 include=evidence 时返回 |
| 14 | incidents | /incidents（§12） | |
| 15 | incident_comments | /incidents/{id}/comments（§12） | |
| 16 | incident_timeline | /incidents/{id}/timeline（§12） | |
| 17 | correlation_rules | /correlation-rules（§12） | conditions/group_by/mitre_stages 为 JSON |
| 18 | attack_chains | /incidents/{id}/attack-chain、/attack-chains（§12） | 事件最新链 chains[0]/GET attack-chain 的 chain |
| 19 | attack_chain_nodes | 同上 nodes[]（§12） | |
| 20 | attack_chain_edges | 同上 edges[]（§12） | |
| 21 | iocs | /intel/iocs（§7） | |
| 22 | intel_providers | /intel/providers（§7） | api_key 永不回显（has_api_key） |
| 23 | intel_cache | 内部（/intel/lookup 缓存） | 不直接暴露 |
| 24 | intel_queries | /intel/queries（§7） | |
| 25 | sandbox_submissions | /intel/sandbox/submissions（§7） | report/timeline/network_indicators 列表默认省略，详情/ detail 可包含 |
| 26 | ids_rules | /detection/ids-rules（§4） | |
| 27 | av_signatures | /detection/av-signatures（§4） | |
| 28 | signature_packages | /signatures/packages（§5） | file_path 不暴露 |
| 29 | upgrade_sources | /signatures/upgrade-sources（§5） | auth_token 永不回显（has_auth_token） |
| 30 | upgrade_history | /signatures/upgrade-history（§5） | |
| 31 | firewall_devices | /response/firewalls（§14） | password/api_key 永不回显（has_password/has_api_key） |
| 32 | response_policies | /response/policies（§14） | |
| 33 | response_actions | /response/actions（§14） | |
| 34 | response_action_logs | /response/actions/{id}/logs（§14） | request/response 截断≤4KB |
| 35 | notification_channels | /notifications/channels（§15） | config 敏感键脱敏 "***"（has_config_secret） |
| 36 | notification_routes | /notifications/routes（§15） | |
| 37 | notification_deliveries | /notifications/deliveries（§15） | payload 列表截断≤2KB；response_body≤2KB |
| 38 | broadcasts | /broadcasts（§15） | status 常量 BroadcastStatus（pending/queued/spoken/suppressed/expired） |
| 39 | log_sources | /logs/sources（§8） | |
| 40 | log_entries | /logs/entries、/search?scope=logs（§8、§11） | 列表 message≤500 且不含 raw；详情含 raw |
| 41 | probe_nodes | /distributed/nodes（§9） | secret_hash 不暴露 |
| 42 | probe_enrollment_tokens | /distributed/enrollment-tokens（§9） | 明文仅创建时一次 |
| 43 | probe_commands | /distributed/commands、/probe/commands（§9） | |
| 44 | ingest_batches | /distributed/batches（§9） | |
| 45 | probe_sync_states | 节点详情 sync_states（§9） | 无独立端点 |
| 46 | ai_providers | /ai/providers（§16） | api_key 永不回显（has_api_key） |
| 47 | ai_conversations | /ai/conversations（§16） | 仅 owner 可见 |
| 48 | ai_messages | /ai/conversations/{id} 的 messages（§16） | |
| 49 | ai_insights | /ai/insights（§16） | raw 仅详情（截断 8KB） |
| 50 | ai_reports | /ai/reports（§16） | file_path 不暴露 |
| 51 | ai_usage | /ai/usage（§16） | 只读聚合 |
| 52 | system_settings | /system/settings（§17） | is_secret 键 value 恒 null |
| 53 | geoip_records | /system/geoip/*（§17） | |
| 54 | saved_searches | /search/saved（§11） | |
| 55 | confirmation_tokens | /system/confirmations（§17） | 明文 token 仅签发时一次；库仅 token_hash |
| 56 | network_interfaces | /network/interfaces（§18） | |
| 57 | static_routes | /network/routes（§18） | |
| 58 | ws_tickets | /auth/ws-ticket（§2、§19） | t19 起为兼容旧模式保留的遗留表，不再写入/读取新票据；一次性握手票据仅存进程内有界内存（TTL 30s、单 worker），非敏感计数见 `/health` 的 `ticket_store` |
| 59 | tls_session_keys | /capture/tls/keys（§3） | TLS 解密密钥元数据；secret 不回显/不返回；导入/删除需 admin 并写审计 |
| 60 | ioc_sources | /intel/ioc-sources（§7） | IOC 订阅源；端点与脱敏语义见 §7 |
| 61 | app_signatures | /detection/app-signatures（§4.4） | 应用指纹；`match` 为元数据条件 JSON；内置仅可改 enabled/severity/confidence；应用识别写 flow.meta 不改告警 |

**脱敏/不回显字段汇总**（任何列表/详情/导出/WS 均不得泄漏）：`users.password_hash`、`refresh_tokens.token_hash`、`api_tokens.token_hash`（明文仅创建返回）、`probe_nodes.secret_hash`、`probe_enrollment_tokens.token_hash`（明文仅创建返回）、`confirmation_tokens.token_hash`（明文仅签发返回）、`intel_providers.api_key`、`upgrade_sources.auth_token`、`firewall_devices.password/api_key`、`notification_channels.config` 敏感键（返回 `"***"`）、`ai_providers.api_key`、`recovered_files.storage_path`、`pcap_files.storage_path`、`signature_packages.file_path`、`ai_reports.file_path`、`intel_cache.raw`（不直接暴露）。审计日志对敏感值打码。

**响应字段完整度**：除上列脱敏/内部列外，各资源响应包含其模型全部列（含未在上文逐个点名的列：`api_tokens.last_used_ip`、`signature_packages.imported_by`、`upgrade_history.from_version/to_version/triggered_by`、`log_entries.facility` 等）。`intel_cache` 不直接作为 API 资源暴露（仅经 `/intel/lookup` 与 Provider 缓存生效，`fetched_at` 可作为 lookup 来源的 `cached` 佐证）。列表项允许省略大字段（`raw`、`evidence`、`report`、`timeline`、`network_indicators`、`content_markdown`、`storage_path`）并在对应端点注明 `include=` 或详情返回。

**不一致时的处理优先级**：`backend/app/models/`（t1 冻结） > 本文档 > 实现。发现文档与模型不一致时按 §21.4 变更流程处理，不得静默改名。

---

## 21. 附录：权限矩阵、设置键、错误码与变更流程

### 21.1 RBAC 权限矩阵

角色：`viewer`（只读）< `analyst`（分析/调查/人工播报/模拟响应）< `admin`（用户/系统/设备/策略/审批/特征库/真实响应/主机与网络操作）。API Token 的 `scopes` 与角色取交集（`<resource>:read|write`；`write` 蕴含 `read`；`*` 为全部；`viewer` 只可持有 read scope，创建时服务端拒绝越权 scope → 422）。下表为角色默认最大权限（`✓`=允许，`A`=仅 admin，`—`=不允许）：

| 资源/操作 | viewer | analyst | admin |
|---|---|---|---|
| /health, /version, /auth/login, /auth/refresh | 公开 | 公开 | 公开 |
| /auth/captcha, /auth/login/2fa | 公开 | 公开 | 公开 |
| /auth/me, /auth/change-password, /auth/logout | ✓（本人） | ✓（本人） | ✓（本人） |
| /auth/2fa/status, /auth/2fa/setup, /auth/2fa/enable, /auth/2fa/disable, /auth/2fa/recovery-codes/regenerate | ✓（本人） | ✓（本人） | ✓（本人） |
| /users/{id}/2fa/reset | — | — | A |
| /users, /api-tokens 管理 | — | — | A / 本人：任何登录用户可管理（列/建/删）自己的 API Token（scope 不超本人角色）；admin 可查看与管理全部 |
| /audit-logs | — | — | A（导出同） |
| capture：interfaces, stats, tasks list/get, pcaps list/get/download, flows, dns, tls, tls keys list（导入/删除仅 admin）, files list/get/download（下载仅 analyst+） | ✓（文件下载 —） | ✓ | ✓ |
| capture：tasks 创建/修改/启动/暂停/停止/删除、replay、pcap 上传/删除 | — | 创建/启动/暂停/停止/删除 task ✓；pcap 上传 ✓；pcap 删除 A | ✓ |
| detection：engines list、summary、rules/signatures/app-signatures list/get | ✓ | ✓ | ✓ |
| detection：ids-rules / av-signatures / app-signatures 创建/修改/删除/导入、rescan、files/{id}/scan | — | 规则/签名/应用特征 CRUD+导入 ✓；scan/rescan ✓（应用特征内置仅可 PATCH enabled/severity/confidence） | ✓ |
| detection：PATCH /detection/engines/{name} | — | — | A |
| signatures：status, packages list/get, upgrade-sources list（api_key 不回显）, upgrade-history list | ✓ | ✓ | ✓ |
| signatures：packages import/activate/rollback/delete、upgrade-sources CRUD/test、upgrade/run | — | — | A |
| analytics：detectors list/get、behavior/baselines、stats | ✓ | ✓ | ✓ |
| analytics：detectors PATCH、detectors/{name}/run、/analytics/run | — | ✓ | ✓ |
| intel：iocs list/get/export、stats、queries、providers list（只读） | ✓ | ✓ | ✓ |
| intel：iocs 创建/修改/删除/导入/batch、lookup、sandbox submissions 创建/list/get | — | ✓（lookup 为只读查询，viewer+ 可调用；提交沙箱 analyst+） | ✓ |
| intel：providers CRUD/test | — | — | A |
| logs：sources list、entries list/get、stats | ✓ | ✓ | ✓ |
| logs：sources CRUD/start/stop、logs/import | — | — | A |
| distributed：nodes list/get、commands list/get、batches list/get、stats、enrollment-tokens list（不回显明文） | ✓ | ✓ | ✓ |
| distributed：nodes PATCH/DELETE、commands 下发、enrollment-tokens 创建/吊销 | — | — | A |
| assets：list/get/profile/export/stats、discovery-candidates list、saved searches | ✓ | ✓ | ✓ |
| assets：创建/修改/删除/import、discovery/run、candidate confirm/ignore、merge | — | ✓（DELETE —） | ✓ |
| search 查询、pcap/extract | ✓（提取 —） | ✓ | ✓ |
| alerts：list/get/stats、incidents list/get/timeline get/comments get、attack-chain get、attack-chains list/get、correlation-rules list/get | ✓ | ✓ | ✓ |
| alerts：PATCH、escalate、bulk-update、创建 manual；incidents：创建/PATCH/timeline 备注/comments 增删/alerts link/unlink/attack-chain rebuild；correlation-rules CRUD/run（内置仅改 enabled/priority，不可删） | — | ✓ | ✓ |
| alerts DELETE、incidents DELETE | — | — | A |
| dashboards/* | ✓ | ✓ | ✓ |
| response：vendors、firewalls list/get、policies list/get、actions list/get/logs、stats | ✓ | ✓ | ✓ |
| response：actions 创建（模拟）、approve?（A）、reject（A）、cancel（requester 或 A）、retry（模拟 analyst+ / live A）、rollback（模拟 analyst+ / live A）；isolate/restore 创建需 host ops 开关与确认令牌 | 创建（模拟）/取消/重试/回滚（模拟） | ✓（含审批） | ✓ |
| response：firewalls CRUD/test、policies CRUD | — | — | A |
| notifications：channels/routes list/get、deliveries list/get、stats | ✓ | ✓ | ✓ |
| notifications：channels/routes CRUD/test、deliveries retry | — | — | A |
| broadcasts：list/get/queue | ✓ | ✓ | ✓ |
| broadcasts：创建/ack/suppress/replay | — | ✓ | ✓ |
| ai：status、providers list、insights list/get、reports list/get/download、usage（自己） | ✓ | ✓ | ✓（usage 全部） |
| ai：providers CRUD/test/set-default | — | — | A |
| ai：conversations 自己的 CRUD、messages、insights 生成/删除、reports 生成/删除 | — | ✓（会话属于自己） | ✓ |
| system/info、system/settings GET、geoip records/lookup/export?（export A） | ✓ | ✓ | ✓ |
| system：settings PUT、geoip 写/import/export/reload、services restart、host/reboot、confirmations 签发/列表 | — | — | A |
| network：interfaces/routes/dns 读取 | ✓ | ✓ | ✓ |
| network：interfaces PATCH、routes CRUD/apply、dns PUT | — | — | A |
| 探针面 /probe/* | 使用 X-Probe-Id + X-Probe-Secret（或 X-Enrollment-Token），不走用户 JWT/RBAC | | |
| WebSocket /ws | ✓（只读事件流） | ✓ | ✓ |

> 说明：上表"analyst 可做"的操作若实现中出现越权判断歧义，以 **最小权限 + 明确 403** 为准；任何未列出的写操作默认仅 admin。

### 21.2 设置键清单（`system_settings` 初始注册键）

> 正式版（`NDR_EDITION=release`，§1.7）隐藏 `demo.traffic_enabled`、`capture.demo_traffic_enabled`、`geo.demo_seed_enabled` 三个键与 `demo` 分类（`settings_registry.RELEASE_HIDDEN_KEYS` / `RELEASE_HIDDEN_CATEGORIES`）；其余键与默认值不变。

`category` 与 §17.3 的 categories 一致。`type` ∈ string|int|float|bool|json|select。所有键在应用启动时若库中缺失则按默认值列出（`value=default`, `updated_at=null`）；`GET /system/settings` 返回全部已注册键。

| 键 | type | 默认值 | 范围/选项 | 说明 |
|---|---|---|---|---|
| site.name | string | "溯澜 NDR" | ≤100 | 站点显示名 |
| site.timezone | string | "Asia/Shanghai" | IANA 时区 | 展示/报告/静默时段默认时区 |
| security.session.access_minutes | int | 15 | 5–120 | access token 有效期 |
| security.session.refresh_days | int | 7 | 1–30 | refresh token 有效期 |
| security.password.min_length | int | 8 | 8–64 | 密码最小长度 |
| security.password.require_complexity | bool | true | | 至少 3 类字符（大小写/数字/符号） |
| security.login.max_failures | int | 5 | 3–20 | 连续失败锁定阈值 |
| security.login.lock_minutes | int | 15 | 1–120 | 锁定时长 |
| security.login.captcha_enabled | bool | true | | 登录失败达到阈值后是否要求图形验证码（T35） |
| security.login.captcha_after_failures | int | 3 | 1–10 | 同一 IP+用户名连续失败多少次后要求验证码（T35） |
| security.two_factor.enabled | bool | true | | TOTP 二次身份验证总开关（T35）；关闭后已启用用户的登录不再要求二次验证，`setup`/`enable` 返回 409 `two_factor_disabled` |
| security.two_factor.issuer | string | "溯澜 NDR" | ≤100 | TOTP 发行方显示名（otpauth URI 与 status 返回） |
| security.two_factor.window | int | 1 | 0–2 | TOTP 校验允许的时间步偏移（±步，每步 30 秒） |
| security.confirm_token_ttl_seconds | int | 120 | 30–600 | 确认令牌 TTL |
| retention.flow_days | int | 30 | 1–365 | 流保留 |
| retention.pcap_days | int | 7 | 1–365 | PCAP 保留 |
| retention.pcap_max_mb | int | 20480 | 0–1048576（0=不限） | PCAP 总容量上限（MB）；超限时按创建时间最旧优先删除未被告警/攻击链引用的 PCAP（`capture.pcap_quota` 每 30s 检查，`capture.retention` 每 6h 也会执行） |
| retention.pcap_disk_max_percent | int | 85 | 50–95 | 数据盘使用率达到该百分比时，清理最旧 PCAP 至低于阈值 5 个百分点（滞回）；引用中的证据 PCAP 始终保留 |
| retention.dns_days | int | 30 | 1–365 | DNS 记录保留天数 |
| retention.tls_days | int | 30 | 1–365 | TLS 会话保留天数 |
| retention.disk_emergency_percent | int | 90 | 50–98 | 磁盘紧急水位（%）：达到后自动按最旧优先清理数据直到降至目标水位 |
| retention.disk_target_percent | int | 80 | 30–97 | 磁盘清理目标水位（%）：自动清理后磁盘使用率目标（需低于紧急水位） |
| retention.disk_guard_enabled | bool | true | | 磁盘水位自动清理总开关（关闭后仍可手动立即清理） |
| retention.log_days | int | 30 | 1–365 | 日志保留 |
| retention.alert_days | int | 180 | 7–3650 | 告警保留 |
| retention.file_days | int | 30 | 1–365 | 还原文件保留 |
| retention.audit_days | int | 180 | 7–3650 | 审计保留 |
| network.dns | json | {servers:[], search_domains:[]} | 1–5 服务器（apply 时校验） | /network/dns |
| capture.default_interface | string | "" | 空=自动第二网口 | 采集默认口 |
| capture.bpf_filter | string | "" | ≤500 | 默认 BPF |
| capture.snaplen | int | 0 | 0–65535（0=全包） | 抓包 snaplen |
| capture.max_upload_mb | int | 200 | 1–2048 | PCAP 上传上限 |
| capture.demo_traffic_enabled | bool | true | | 演示模式允许生成合成流量（仅 demo） |
| detection.engines | json | {ids:true,av:true,behavior:true,anomaly:true,intel:true,sandbox:true} | 布尔项 | 检测引擎开关（ids/av 通过 PATCH engines 修改；其余按同一 json 存） |
| detection.dedup_window_seconds | int | 300 | 0–86400 | 告警去重窗口 |
| analytics.detectors | json | {name:{enabled,config}} | 见 §6 | 行为/异常检测器配置 |
| ai.enabled | bool | true | | 关闭后强制本地降级 |
| ai.privacy_mode | bool | true | | 发送远程前脱敏 |
| ai.context_max_tokens | int | 6000 | 500–32000 | 上下文预算 |
| ai.insight_cache_ttl_seconds | int | 3600 | 0–86400（0=不缓存） | 洞察缓存 TTL |
| ai.report.schedule | json | {daily:{enabled:false,time:"08:00"}, weekly:{enabled:false,weekday:1,time:"08:00"}} | | 定时报告 |
| upgrade.auto_enabled | bool | true | | 自动升级总开关 |
| upgrade.interval_minutes | int | 360 | 5–10080 | 默认升级间隔（源未设时用） |
| upgrade.allow_http | bool | false | | 允许 http 升级源（仅演示） |
| upgrade.max_package_mb | int | 50 | 1–200 | 升级包大小上限 |
| response.live_enabled | bool | false | | 真实响应总开关（还需 env NDR_RESPONSE_LIVE_ENABLED） |
| response.require_approval | bool | true | | 非 dry_run 动作是否需审批 |
| response.protected_targets | json | [] | IP/CIDR 数组 | 禁止封禁/隔离的目标（回环与管理口 IP 始终受保护） |
| host.ops_enabled | bool | false | | 主机/服务/网络真实操作开关（还需 env NDR_HOST_OPS_ENABLED） |
| notification.enabled | bool | true | | 通知总开关 |
| notification.retry_max_attempts | int | 5 | 0–10 | 投递最大尝试次数 |
| broadcast.tts_enabled | bool | true | | 前端是否允许 TTS |
| broadcast.quiet_hours | json | {enabled:false,start:"22:00",end:"07:00",timezone:"Asia/Shanghai",allow_priority:"urgent"} | | 播报静默时段 |
| broadcast.auto_max_per_minute | int | 20 | 0–600 | 自动播报每分钟上限（0=不限制；防止告警风暴刷屏与大屏持续播报，v2.0.18 加性） |
| probe.heartbeat_interval_seconds | int | 30 | 10–300 | 探针心跳周期（下发配置） |
| probe.offline_timeout_seconds | int | 90 | 30–900 | 心跳超时判定离线 |
| probe.batch_max_mb | int | 50 | 1–200 | 探针批数据上限 |
| probe.pcap_max_mb | int | 200 | 1–1024 | 探针 PCAP 上限 |
| geo.demo_seed_enabled | bool | true | | 演示 GeoIP 种子 |
| demo.traffic_enabled | bool | true | | 演示流量生成（仅 demo） |
| signature.ids_version | string | 当前 active 包版本 | 只读（由特征包激活更新） | 当前 IDS 特征库版本 |
| signature.av_version | string | 当前 active 包版本 | 只读（由特征包激活更新） | 当前 AV 特征库版本 |

**设置编辑规则**：PUT 仅接受上表键（`signature.*` 只读键 PUT → 422）；未列出的键若实现需要新增，必须先按 §21.4 更新本文档 §21.2 再注册。

**环境门控启用步骤（`response.live_enabled` / `host.ops_enabled`）**：两者都是「环境变量 + 设置开关」双重门控，默认关闭，后端校验不可绕过。①在 NDR 服务进程中设置环境变量 `NDR_RESPONSE_LIVE_ENABLED=true` 或 `NDR_HOST_OPS_ENABLED=true`（native/systemd 写入 `/opt/sulan-ndr/ndr.env`，Docker 写入 compose `environment` 或 `.env`，Windows 演示脚本设置同名环境变量）；②重启 NDR 服务使环境变量生效；③重新登录系统设置，`GET /api/v1/system/settings` 的 `env_gates.<gate>.env_enabled` 应为 `true`，此时保存对应开关为 `true` 才会成功（此前保存返回 409 `LIVE_MODE_DISABLED`/`HOST_OPS_DISABLED`，`details.how_to_enable` 同步给出该步骤）。`GET /api/v1/system/settings` 与 `GET /api/v1/system/info` 的 `env_gates` 可直接用于前端展示当前门控状态，无需自行猜测环境变量。

### 21.3 错误码（索引，详见 §1.4）

`400 BAD_REQUEST / TARGET_BLOCKED / CAPTCHA_REQUIRED / SHA256_REQUIRED / UPLOAD_FAILED`；`401 UNAUTHENTICATED`；`403 FORBIDDEN / DEMO_DISABLED`；`404 NOT_FOUND`；`409 CONFLICT / UNSUPPORTED_PLATFORM / PCAP_UNAVAILABLE / FILE_UNAVAILABLE / LIVE_MODE_DISABLED / HOST_OPS_DISABLED / OFFLINE_UPGRADE_UNSUPPORTED / UPGRADE_IN_PROGRESS`；`413 PAYLOAD_TOO_LARGE`；`422 VALIDATION_ERROR / SIGNATURE_INVALID / CHECKSUM_MISMATCH / SHA256_INVALID / SHA256_MISMATCH / PACKAGE_INVALID / PRODUCT_MISMATCH / ARCH_MISMATCH / EDITION_INVALID / VERSION_TOO_OLD`；`428 CONFIRMATION_REQUIRED`；`429 RATE_LIMITED`；`500 INTERNAL_ERROR`；`503 SERVICE_UNAVAILABLE`。业务附加原因放在 `error.details.reason`（如 `builtin_immutable`、`not_pending_approval`、`not_reversible`、`already_rolled_back`、`max_retries_exceeded`、`ssrf_blocked`、`last_admin`、`protected_target`、`apply_failed`、`mismatch`、`captcha_invalid`、`invalid_two_factor`、`version_downgrade`、`build_downgrade`、`upgrade_in_progress`，以及在线升级的 `public_key_unavailable`、`invalid_url`、`outbound_blocked`、`update_source_unreachable`、`release_api_invalid`、`release_response_too_large`、`manifest_asset_missing`、`release_asset_missing`、`manifest_too_large`、`signature_too_large`、`redirect_insecure`、`redirect_invalid`、`too_many_redirects`、`download_timeout`、`signature_missing`、`invalid_signature`、`signature_format_invalid`、`manifest_invalid`、`manifest_assets_invalid`、`manifest_product_mismatch`、`edition_not_release`、`asset_too_large`、`arch_mismatch`、`arch_unsupported`、`already_latest`、`manifest_mismatch`、`online_upgrade_in_progress` 等），不得发明新的顶层错误码；确需新增须走 §21.4。

### 21.4 共享契约变更流程

1. **冻结范围**：`backend/app/models/`（表/列/索引/枚举）与本文档的路径/字段名属于共享契约。任何域需要变更（新增列、改枚举、改响应形状、改错误码、改 WS 事件名、新增设置键）时，**不得**直接改 `app/models/` 或本文件的其他域章节。
2. **提出**：向 captain 发消息并附 `docs/CONTRACT_CHANGES.md` 条目（新建，追加式）：变更点、原因、影响域/任务、向后兼容性、迁移方式（PostgreSQL 原生 `ALTER TABLE`，或仅新增可空列/新表）。
3. **批准与落地**：由 architect（或 captain 指定）统一修改 `app/models/` 与 `docs/API.md`、`docs/ARCHITECTURE.md` 对应章节，并在 `docs/CONTRACT_CHANGES.md` 记录版本/日期；实施域随后同步自己的 schemas/service。
4. **兼容规则**：只增不改不删（字段只增可选字段；枚举值只增；路径不改名，弃用走新路径并保留旧路径至少到 v1 结束）；已有字段语义不得改变；新增 NOT NULL 列必须带默认值。
5. **验证**：契约变更后必须能通过 `python -c "import app.models; Base.metadata.create_all(...)"` 冒烟与现有测试；涉及路由/字段的变更须同步 `docs/OWNERSHIP.md` 的域映射。
6. **紧急例外**：阻塞性缺陷可先由 captain 批准的小改动落地并立即补记 `CONTRACT_CHANGES.md`，下一轮评审追认。

— 文档完（v1.0，与 backend/app/models/ 同步） —

## r15 真机数据面与事件进程补充（加性）

- **事件工作子进程**：production+release（`NDR_ENV=production` 且 `NDR_EDITION=release`，或显式 `NDR_EVENT_WORKER=1`）时，`app.core.event_worker` 以 `spawn` 子进程运行原事件订阅（检测批处理、IOC 匹配、告警关联/通知/响应），父进程只保留采集/写端/API/WebSocket；子进程总线仍注册 12 个订阅槽（10 per-event + 2 batch）以保持健康字段计数，其中 per-event 告警/事件处理器在 post-commit observer 驱动的专用线程 FIFO 执行，IOC 批处理在同进程独立线程执行。父进程事件队列经 IPC（父 10k + 子 10k，总容量 20k）转发，子进程每 0.25s 回报统计快照。`/health components.event_bus` 保持既有字段，另加 `worker_alive`、`worker_pid`、`worker_detection_batch`；`diagnostics.detection_batch` 在 worker 模式下取子进程最近快照。`NDR_EVENT_WORKER=0` 可回退单进程。
- **事件批大小**：`NDR_EVENT_MAX_BATCH` 显式值优先；未设置时 production+release 默认 `1024`，其他环境（含完整本地测试门禁 `NDR_ENV=test`）保持 `256`。
- **应用识别落库**：production+release 未设置 `NDR_APP_PERSIST_ASYNC` 时启用后台线程批量写入（`NDR_APP_PERSIST_ASYNC=0` 可关闭）；`NDR_APP_PERSIST_SKIP_NO_MATCH` 仅诊断开关，默认关闭以保留 `no_match` 注释合同。
- **采集 writer/背压**：`NDR_CAPTURE_GROUP_CHUNKS` 默认 64（夹取 1..512），`NDR_CAPTURE_CHUNK_PACKETS` 默认 200（10..100000），`NDR_CAPTURE_BACKPRESSURE_RATIO` 默认 0.5（0 关闭）。当 writer 队列深度达到 `queue_capacity * ratio` 时采集读取在低水位（高水位 - capacity/8）前暂停，使已接受 chunk 不进入 `shed_chunks` 计数路径；`shed_chunks` 仍仅在队列真正满时按 t18 策略计数。writer snapshot 新增加性字段 `prepare_ms_avg/prepare_ms_max/lock_ms_avg/process_ms_avg/commit_only_ms_avg/committed_flows`；`queue_capacity` 默认 512。
- **快照保护**：启动 24h 快照预热仅在 `max(flows.id) <= NDR_DASHBOARD_WARM_MAX_FLOWS`（默认 5,000,000）时执行；单次构建耗时超过 `NDR_DASHBOARD_SNAPSHOT_AUTOREFRESH_MAX_BUILD_S`（默认 30s）的快照键不再注册/保留主动后台刷新。
- **pcap 配额**：保留/配额删除改为列投影选候选 + 批量 `DELETE` + PostgreSQL `ANY` 数组单次 distinct 路径检查，API 语义与引用保护不变。
