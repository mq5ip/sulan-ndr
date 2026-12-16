# response 响应处置域

> 域代码：`backend/app/domains/response/` ｜ 路由前缀：`/api/v1/response` ｜ 模型：`firewall_devices`、`response_policies`、`response_actions`、`response_action_logs`（`backend/app/models/response.py`）｜ 测试：`backend/tests/domains/test_response_*.py`

本域负责响应动作编排（封禁 IP/域名/URL、阻断会话、隔离主机、解封/恢复）、工单式审批、失败重试、回滚、处置策略自动触发，以及国产防火墙联动适配。所有设备**默认模拟模式**，模拟绝不伪造真实设备成功（结果显式标记 `simulated: true, executed: false`）；真实下发必须同时满足环境开关、系统设置、设备 `mode=live` 与管理员审批，并对受保护目标做硬性拦截。

## 1. 模块结构

| 文件 | 职责 |
|---|---|
| `vendors.py` | 11 家防火墙厂商预设：显示名、默认适配器、鉴权字段、`field_mapping`（REST 字段映射）、`command_templates`（命令/HTTP 步骤模板）、`ssh_templates`、能力元数据（`supported_actions` / `unsupported_actions` / `response_check` / `preset_version`）与 `PRESET_DISCLAIMER`。 |
| `adapters.py` | 适配器实现：`SimulatedAdapter`、`RestAdapter`、`WebhookAdapter`、`CommandTemplateAdapter`、`SshCliAdapter`；模板渲染 `render_template`、出站请求 `http_request`、成功判定 `evaluate_success`、请求快照脱敏 `_safe_request_snapshot`、连接测试 `test_device_connection`。 |
| `conditions.py` | 处置策略条件校验与求值（13 个白名单字段、10 种操作符、`and/or` 组合、严重级别按等级比较）。 |
| `service.py` | 设备 / 策略 / 动作全生命周期：校验、审批、取消、重试、回滚、自动策略、受保护目标、确认令牌、能力视图 `device_capabilities`、审计与事件发布。 |
| `schemas.py` | 请求体模型（设备、策略、动作、审批/拒绝）。 |
| `router.py` | 路由装配（前缀 `/response`，导出 `router` 与 `on_startup`）。 |

## 2. 权限矩阵

| 操作 | viewer | analyst | admin |
|---|---|---|---|
| 厂商目录、设备/策略/动作/日志/统计读取 | ✓ | ✓ | ✓ |
| 创建/取消动作、重试模拟动作、回滚模拟动作 | — | ✓ | ✓ |
| 重试/回滚 live 动作 | — | — | ✓ |
| 批准 / 拒绝待审批动作 | — | — | ✓ |
| 设备 CRUD、连接测试、策略 CRUD、删除他人动作 | — | — | ✓ |

审批通过时对 host 动作要求确认令牌（`X-Confirm-Token`），令牌与调用者、动作、目标绑定，一次性消费；创建时若审批尚未发生只做预校验（peek）不消费。

## 3. 厂商预设与能力元数据

### 3.1 统一能力元数据

`GET /api/v1/response/vendors` 每项在原有字段（`vendor`、`display_name`、`adapter_type`、`live_supported`、`notes`、`default_port`、`config_fields`）之外公开：

| 字段 | 说明 |
|---|---|
| `supported_actions` | 该预设模板直接支持的动作列表（`ResponseActionType` 值）。 |
| `unsupported_actions` | `[{action, reason}]`：预设明确不提供模板的动作及原因。无模板不代表运行时禁止（仍可用自定义映射），但若既无映射又非 unsupported，适配器会报“缺少动作的配置”。 |
| `preset_version` | 预设模板版本（当前 `2026.12`）。 |
| `verified_on_device` | 是否在真实设备上验证过；当前所有预设均为 `false`。 |
| `docs_url` | 官方接口文档地址；当前为 `null`（不臆造链接）。 |
| `response_check` | 成功判定说明：`{mode: success_field, field, value, fallback: "http_status", success_codes}` 或 `{mode: "http_status", success_codes}`。 |
| `field_mapping` / `command_templates` | 预设的可编辑模板深拷贝，供前端展示与测试。 |
| `capabilities` | 聚合对象：`adapter_type`、`live_supported`、`supported_actions`、`unsupported_actions`、`preset_version`、`verified_on_device`、`simulation_default: true`、`auth_fields`、`response_check`、`docs_url`。 |

设备序列化（`GET/POST/PATCH /response/firewalls*`、连接测试后的响应）新增顶层字段 `vendor_display_name`、`preset_version` 与 `capabilities`（含 `vendor`、`display_name`、`adapter_type`、`mode`、`live_supported`、`supported_actions`、`unsupported_actions`、`preset_version`、`verified_on_device`、`docs_url`、`response_check`）。设备当前 `field_mapping` / `command_templates` 决定其 `supported_actions`：映射含 `default` 的 Webhook 视为支持全部动作；否则取映射中出现的动作；命令模板/SSH 适配器叠加模板中定义的动作。未覆盖动作放入 `unsupported_actions`（预设声明的原因优先，否则提示“可通过 field_mapping / command_templates 自定义”）。

> **声明**：内置预设是按常见北向接口风格整理的可编辑模板，**非厂商官方认证**；不同型号/固件版本的接口路径、鉴权方式、字段名与返回码可能不同。启用 live 前请在目标设备上测试并调整 `field_mapping` / `command_templates`。

### 3.2 六家国产防火墙 REST 模板（T37）

| vendor | display_name | 路径前缀 | 解封风格 | 成功判定 | 支持动作 | 不支持 |
|---|---|---|---|---|---|---|
| `huawei_usg` | 华为 USG | `/restconf/data/huawei-usg` | `DELETE /blacklist/<dim>/{{target}}`（2xx/404） | JSON `code == 0` | 除 `block_session` 外 8 项 + `test` | `block_session` |
| `sangfor_af` | 深信服 NGAF/AF | `/api/v1/af` | `POST /blacklist/<dim>/remove`（`code == 0`） | JSON `code == 0` | 除 `block_session` 外 8 项 + `test` | `block_session` |
| `qianxin` | 奇安信网神 | `/api/v1/qianxin` | `DELETE`（2xx/404） | JSON `code == 0` | 除 `block_session` 外 8 项 + `test` | `block_session` |
| `hillstone` | 山石网科 Hillstone | `/rest/api/v1/hillstone` | `DELETE`（2xx/404） | JSON `code == 0` | 除 `block_session` 外 8 项 + `test` | `block_session` |
| `h3c` | 华三 H3C SecPath | `/api/v1/h3c` | `DELETE`（2xx/404） | JSON `code == 0` | 除 `block_session` 外 8 项 + `test` | `block_session` |
| `dbappsecurity` | 安恒信息·明御防火墙 | `/api/v1/dbappsecurity` | `POST /blacklist/<dim>/remove`（`code == 0`） | JSON `code == 0` | 除 `block_session` 外 8 项 + `test` | `block_session` |

六家预设的共同约定：

- 请求头 `X-NDR-Integration: sulan-ndr`；鉴权沿用 `api_key` → `X-API-Key`、`username/password` → Basic Authorization。
- `test`：`GET <prefix>/status`，`success_field=code, success_value=0`。
- 封禁类 `POST`：`block_ip`（body 含 `ip`/`action: block`/`rule: sulan-ndr-{{ip}}`/`ttl`/`source: sulan-ndr`）、`block_domain`、`block_url`（同构，`rule: sulan-ndr-{{domain|url}}`）、`isolate_host`、`restore_host`（body 含 `host`/`action`/`source`）。
- `block_session` 在六家预设中显式标记为不支持（常见北向接口按 IP/域名/URL/主机维度下发黑名单，不提供按会话 ID 阻断）；模板不会为它生成请求，dry-run 预览返回 `would_request.supported=false` 与原因，live 执行返回明确错误而非伪造成功。
- `isolate_host` / `restore_host` 依赖设备固件的终端隔离接口或联动策略，若不支持可改用 `block_ip` / `unblock_ip` 或自定义模板。

### 3.3 其余五家（保持兼容）

| vendor | 默认适配器 | 模板 | 支持动作 | 成功判定 |
|---|---|---|---|---|
| `topsec` 天融信 | rest | 通用 REST 前缀 `/api/v1/topsec` | 全部 9 项 + `test` | HTTP 状态码（2xx，`unblock_*` 含 404） |
| `venustech` 启明星辰 | webhook | 通用 Webhook 模板（`base_url` 固定 POST） | 全部动作（`default`） | HTTP 状态码 |
| `nsfocus` 绿盟 | rest | 通用 REST 前缀 `/api/v1/nsfocus` | 全部 9 项 + `test` | HTTP 状态码 |
| `dptech` 迪普科技 | rest | 通用 REST 前缀 `/api/v1/dptech` | 全部 9 项 + `test` | HTTP 状态码 |
| `generic` 通用 | webhook | 通用 Webhook 模板 | 全部动作（`default`） | HTTP 状态码 |

 > 注：其余兼容模板与既有 SSH/Webhook 默认文本仍使用旧品牌标识，属于既有内容，将由全仓更名任务（T42）统一替换；T37 新增的六家 REST 模板、测试与本文档均使用新品牌 `sulan-ndr`。

## 4. 适配器与成功判定

| 适配器 | 触发条件 | 说明 |
|---|---|---|
| `SimulatedAdapter` | `is_simulated=true` 或 `mode != live` | 零网络 I/O。执行返回 `{simulated: true, executed: false, would_request?}`；`would_request` 由 `field_mapping`（或默认预设）渲染：`{action, target, method?, path?, headers?, body?, success_field?, success_value?}`；动作不在预设支持列表时返回 `{action, target, adapter_type, supported: false, note}`。 |
| `RestAdapter` | `adapter_type=rest` | 按 `field_mapping[action]` 发起请求：`method`、`path`（`{{var}}` 渲染，路径参数 URL 编码）、`headers`（叠加设备鉴权头）、`body_template`（dict → JSON；str → 原文并带 `Content-Type: application/json`）；`POST/PUT/PATCH` 无 body 时发送 `{}`。`test()` 默认 `GET base_url`，映射含 `test` 时使用 `test` 的 `method/path/headers/body_template`。 |
| `WebhookAdapter` | `adapter_type=webhook` | 固定 POST `base_url`（忽略 `path`），按 `field_mapping[action]` 或 `default` 渲染 body 与 headers。 |
| `CommandTemplateAdapter` | `adapter_type=command_template` | 按 `command_templates[action].steps` 顺序执行 HTTP 步骤；任一步失败立即停止并报告第 N 步；`test()` 取 `test`/`test_connection`/`ping` 模板，否则 `GET base_url`。 |
| `SshCliAdapter` | `adapter_type=ssh_cli` | 需 paramiko；严格 host key（`load_system_host_keys` + 可选 `NDR_SSH_KNOWN_HOSTS`，`RejectPolicy`）；命令参数经 `shlex.quote` 渲染；非零退出码判失败。 |

### 4.1 成功判定 `evaluate_success(spec, status_code, text)`

HTTP 200 不等于业务成功。规则按顺序：

1. **HTTP 层**：状态码必须在 `spec.success_codes`（默认 `[200,201,202,204]`）或 `200 ≤ code < 300` 内，否则失败：`设备返回 HTTP {code}`。
2. **业务层**：若 `spec.success_field` 非空：
   - 响应体不是合法 JSON → `设备响应不是合法 JSON，无法读取成功判定字段 {field}（HTTP {code}），未确认设备执行成功`；
   - 字段缺失（支持点号路径与列表索引，如 `data.ok`）→ `设备响应缺少成功判定字段 {field}（HTTP {code}），未确认设备执行成功`；
   - 配置了 `success_value`（非 `null`）→ 宽松等值（bool 特判，数值/字符串容错，字符串不区分大小写），不等 → `设备返回业务失败（{field}={value!r}，HTTP {code}）`；
   - 未配置 `success_value` → 真值判定（`false/0/""/"false"/"0"/"no"/null/[]/{}` 为假）。
3. 可选 `response_path`：从响应 JSON 提取字段到结果 `response_data`（缺失时不设置该键）。

### 4.2 自定义映射字段

`field_mapping` 每项支持：`method`、`path`（或完整 `url`）、`headers`、`body_template`、`success_codes`、`success_field`、`success_value`、`response_path`。Webhook 额外支持 `default`。示例：

```json
{
  "block_ip": {
    "method": "PUT",
    "path": "/custom/block",
    "headers": {"X-Custom": "1"},
    "body_template": {"target": "{{ip}}"},
    "success_field": "ok",
    "success_value": true
  }
}
```

`command_templates` 从映射派生时保留每步的 `headers` / `success_codes` / `success_field` / `success_value` / `response_path`。

### 4.3 请求记录与脱敏

动作日志 `response_action_logs.request` 保存请求快照，敏感请求头（`Authorization` / `Proxy-Authorization` / `Cookie` / `Set-Cookie` / 名称含 `token`、`secret`、`api-key`、`api_key`、`apikey`、`password`）值一律替换为 `***`；`X-NDR-Integration`、`X-Custom`、`Accept`、`Content-Type` 等保留。实际发送仍使用配置值。设备响应摘要保留最近结果（`response` 截断 2000 字符于结果字段，完整文本不超过 1MB）。

## 5. 直播（live）门控与 SSRF

真实设备下发必须同时满足：

1. 环境变量 `NDR_RESPONSE_LIVE_ENABLED=true`；
2. 系统设置 `response.live_enabled=true`；
3. 设备 `mode=live`（`is_simulated=false`）；
4. 动作经管理员审批（`pending_approval → approve`）；
5. 执行时上述开关仍开启（运行中关闭 → 409 `LIVE_MODE_DISABLED`，动作保持原状态）。

设备创建/更新为 live 时校验：默认适配器不可为 `mock`；`ssh_cli` 需 `host`；REST/Webhook/命令模板需 `base_url`。`base_url` 仅允许 `http/https`、禁止内嵌凭证；live 设备走统一出站守卫 `app.core.outbound`（`allow_local=False, allow_private=False`），回环、私网、链路本地、云元数据地址（`169.254.169.254`、`metadata.google.internal` 等）、`0.0.0.0`、IPv6 映射形式均返回 422，`details={reason: "ssrf_blocked", field: "base_url", host}`。发送时 `http_request` 再次校验，且不跟随重定向、响应体上限 1MB、超时取设备 `timeout_seconds`（1–60 秒）、`verify_tls` 可关闭自签校验。

## 6. 动作状态机、审批、重试与回滚

- 状态：`pending_approval → approve → running → success | failed`；`pending_approval → rejected`；`pending_approval | pending → cancelled`；`failed → retry → running → success | failed`；`success → rolled_back`。
- 模拟设备且 `response.require_approval=false`、策略非 `approval` 时可自动模拟执行（结果仍标注 `simulated`）。live 动作永远 `pending_approval`。
- `dry_run=true` 立即模拟执行，`result.dry_run=true`。
- 重试仅允许 `failed` 且 `retry_count < max_retries`；live 动作重试需管理员且已审批；host 动作需新的确认令牌；失败原因 `not_retryable` / `max_retries_exceeded`。
- 回滚基于反向动作（`block_ip↔unblock_ip`、`block_domain↔unblock_domain`、`block_url↔unblock_url`、`isolate_host↔restore_host`；`block_session` 不可逆），生成补偿动作（`rollback_of_id` 指向原动作）；补偿成功执行后原动作置 `rolled_back`；重复回滚返回 409 `already_rolled_back`。live 回滚需管理员。
- 受保护目标：`block_ip` / `isolate_host` 针对 `127.0.0.0/8`、`::1`、管理口 IP、`response.protected_targets` 配置的网段/IP 返回 400 `TARGET_BLOCKED`（`details.reason="protected_target"`）；解封不拦截。
- host 动作（`isolate_host` / `restore_host`）需 `NDR_HOST_OPS_ENABLED=true` 且设置 `host.ops_enabled=true`，否则 409 `HOST_OPS_DISABLED`；需 `X-Confirm-Token`（action 为 `host.isolate` / `host.restore`，绑定目标，一次性）；非 Linux 或模拟设备上执行结果为模拟（`executed=false`）。

## 7. 自动处置策略

`ResponsePolicy` 的 `conditions` 按告警记录求值（字段白名单：`severity, alert_type, source, engine, src_ip, dst_ip, dst_port, protocol, kill_chain_phase, mitre_tactic, confidence, ioc_id, asset_id`；操作符 `eq, ne, in, not_in, contains, startswith, endswith, gte, lte, exists`，`severity` 按等级比较）。告警 `alert.created` / `alert.updated` 时按 `priority` 升序取首个匹配的启用策略（同一告警不重复触发）；`mode` 为 `approval` / `auto` / `dry_run`：dry-run 立即模拟执行；真实设备或 `require_approval=true` 进入 `pending_approval`；否则模拟执行。目标解析：`block_ip/unblock_ip` 取告警 `src_ip`（否则 `dst_ip`）；`isolate_host/restore_host` 取 `asset_id` 对应资产 IP（否则 `dst_ip`）；domain/url/session 取自告警 `evidence`。

## 8. 事件与审计

- 事件：`response.updated`（topic `responses`），数据 `{id, action_uid, action_type, target_value, status, is_simulated, dry_run}`，在事务提交后发布。
- 审计动作：`response.action.create/execute/approve/reject/cancel/retry/rollback/rolled_back`、`response.firewall.create/update/delete/test`、`response.policy.create/update/delete/skipped`。
- 通知衔接：通知域订阅 `response.updated`，可按事件/严重级别/来源路由到企业微信、飞书、钉钉、Webhook、邮件渠道并生成播报（详见通知域文档与 `docs/API.md` §15）。

## 9. 测试与验证记录

- `backend/tests/domains/test_response_vendors_6.py`（9 用例，T37 新增）：六家厂商目录与能力元数据、`block_session` 显式不支持、模拟设备零网络 I/O 与 dry-run 预览、8 动作逐一预览（六家 × delete/post_remove 两种解封风格）、自定义映射与 `success_field` 业务失败/缺字段/非 JSON/嵌套路径/`response_path`/响应头脱敏、live 设备自定义映射连接测试与审批下发、live 默认关闭与 SSRF/私网拦截、`response.live_enabled` 设置门控、六家 live 模拟传输全链路（测试/封禁/业务失败/重试/Post-remove 解封）、本地 HTTPServer 真实请求（华为 DELETE 解封含 404、深信服 Post-remove、H3C 命令模板、启明星辰 Webhook 自定义 `success_field`）。
- 回归：`tests/domains/test_response_devices.py`（12）与 `tests/domains/test_response_actions.py`（20）保持全绿。
- 运行命令：

```bash
cd backend
python -X utf8 -m pytest tests/domains/test_response_devices.py tests/domains/test_response_actions.py tests/domains/test_response_vendors_6.py -q -p no:cacheprovider
# 41 passed
```

- 未验证边界：未对接真实防火墙设备（所有 live 链路均使用 mock 传输或本地 HTTP 测试服务器）；六家厂商的接口路径/字段为模板，需按现场固件调整；`verified_on_device=false`。SSH 适配器未在真实设备验证。
