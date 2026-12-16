# logs 日志接入域

> 域代码：`backend/app/domains/logs/` ｜ 路由前缀：`/api/v1/logs` ｜ 模型：`log_sources`、`log_entries`（`backend/app/models/log.py`）｜ 测试：`backend/tests/logs/`

本域负责多源日志接入、多格式解析归一化、落库检索、统计与导出，并通过事件总线把日志摘要发布给 SOC 关联与资产发现等下游。**日志内容只作为惰性数据处理，绝不执行、求值或命令替换**（详见“安全边界”）。

## 1. 模块结构

| 文件 | 职责 |
|---|---|
| `parser.py` | 纯函数解析器：格式识别（`auto`）、RFC3164 / RFC5424 / CEF / LEEF / JSON / key=value 解析、字段归一化、严重级别映射、时间解析、演示日志生成。任何输入都不抛异常（失败返回 `parse_status="failed"`）。 |
| `listeners.py` | Syslog UDP / TCP 监听器与 `ListenerManager`（后台守护线程、端口占用检测、TCP 帧切分、收到日志回调入库）。 |
| `service.py` | 业务逻辑：日志源 CRUD/启停/删除、HTTP 推送、文件上传与目录导入、日志检索/统计/导出、解析预览、资产关联、保留清理、后台任务、启动钩子 `on_startup`。 |
| `schemas.py` | 请求体校验模型（`SourceCreate` / `SourceUpdate` / `ParsePreviewRequest` / `ImportDirRequest`）。 |
| `router.py` | 路由装配（导出 `router` 与 `on_startup`，由 `app.core.routing` 自动挂载到 `/api/v1`）。 |
| `__init__.py` | 导出 `router`、`on_startup`、`service`、`parser`、`listeners`。 |

## 2. 统一字段命名

归一化后统一使用以下字段（对应 `LogEntry` 列，API 与事件负载同名）：

| 字段 | 含义 | 说明 |
|---|---|---|
| `event_time` | 事件发生时间（UTC） | 解析自日志；缺失或解析失败时回退为接收时间；API 输出 ISO-8601 `Z`。 |
| `received_at` | 服务端接收时间（UTC） | 入库时间基准。 |
| `src_ip` / `dst_ip` | 源 / 目的 IP | 同时支持 `src`、`dst`、`source.ip`、`destination.ip`、`sip`/`dip`、`spt`/`dpt` 等别名。 |
| `src_port` / `dst_port` | 源 / 目的端口 | 整数。 |
| `src_asset_id` / `dst_asset_id` | 关联资产 ID（`asset_id` 语义） | 入库时按 `src_ip` / `dst_ip` 精确匹配 `assets.ip`（排除 `status="merged"` 的合并资产）；未匹配为 `null`。资产发现由下游订阅事件完成，本域只做已有资产的回填。 |
| `host` | 主机名 / 设备主机 | 来自 syslog 头、RFC5424 SD、JSON `host.name` / `dvchost` 等。 |
| `device` / `vendor` / `product` | 设备 / 厂商 / 产品 | Syslog 头 appname 也映射到 `device`（如 `sshd`）。 |
| `facility` | 设施 | 名称（如 `auth`、`local0`）。 |
| `severity` | 归一化严重级别 | 枚举 `critical|high|medium|low|info|unknown`。 |
| `level_raw` | 原始级别 | syslog 数字码字符串（如 `"8"`）或 CEF/LEEF 原值（如 `"High"`）。 |
| `user_name` / `action` | 用户 / 动作 | 别名 `suser`、`user.name`、`act`、`event.action` 等。 |
| `log_type` | 日志类型 | `firewall|ids|web|database|auth|system|other` 等（按设备/动作/正文关键词推断，可被显式字段覆盖）。 |
| `message` | 归一化消息 | 列表接口截断 500 字符。 |
| `raw` | 原始日志全文 | 详情接口截断 16KB（`raw_truncated` 标记）；失败日志保留原文。 |
| `format` | 命中的解析格式 | `rfc3164|rfc5424|cef|leef|json|kv`；失败可为 `null`。 |
| `parse_status` / `parse_error` | 解析成功与否 / 失败原因 | `parsed` / `failed`；失败原因截断 500 字符。 |
| `fields` | 扩展字段（JSON） | 保留未映射字段、RFC5424 SD 参数、JSON 嵌套扁平化字段等（值截断 4000 字符、嵌套深度 ≤4、字段数 ≤300）。 |

> 说明：`LogSource.received_count` / `parsed_count` / `parse_failed_count` 为累计计数，`last_received_at` 为最近一次接收时间。API 中的“资产”字段为 `src_asset_id` / `dst_asset_id`（不暴露裸 `asset_id`）。

## 3. 采集方式

| `source_type` | 接收方式 | 行为 |
|---|---|---|
| `syslog_udp` | UDP Syslog 监听（应用内默认端口 **5514**，生产可由端口映射到 514） | 守护线程 `recvfrom(65535)`；单个数据报内多行拆分为多条记录；空行忽略；解析失败只标记失败，监听不中断。 |
| `syslog_tcp` | TCP Syslog 监听（默认 5514） | 每连接独立线程；支持换行分帧与 RFC 6587 octet-counting（`长度 SP 消息`），缓冲上限 8MB；连接关闭时残余缓冲按行冲洗。 |
| `http` | `POST /logs/sources/{id}/ingest`（analyst+） | 仅 `http` 源；请求体文本/JSON 日志 ≤ 5MB；`Content-Type` 可为 `text/plain`、`application/json`、`application/x-ndjson`、`application/cef` 等。 |
| `file` | 文件回放 / 目录导入 | `file_path` 必须位于 `<data_dir>/logs` 内（规范化校验）；启用后后台每 15s 增量轮询（每源独立偏移、每次最多读 2MB）；`POST /logs/import`（上传文件）与 `POST /logs/import/dir`（目录批量导入）为一键离线导入。 |
| `demo` | 演示日志 | 仅在 `NDR_DEMO_MODE` 开启时可用，每 30s 生成一批演示日志（轮换 RFC5424 / RFC3164 / CEF / LEEF / JSON / kv 模板），格式跟随源 `format`。 |

### 3.1 源端口与监听

- syslog 端口解析优先级：显式 `port` > `config.port` > 环境变量 `NDR_SYSLOG_PORT` > 默认 `5514`；范围 1–65535，非法值 422。
- 端口冲突（含监听地址重叠：`0.0.0.0` 通配与 `127.0.0.1` 局部地址视为重叠）返回 **409**，`error.details.reason="port_in_use"`，`details.port` 为冲突端口。**UDP 与 TCP 是独立传输**：同一数值端口可同时分别创建一个 `syslog_udp` 源与一个 `syslog_tcp` 源（如 5514/UDP 与 5514/TCP 并存）；相同传输、相同数值端口的重叠仍返回 409。
- 绑定失败（非端口冲突，如地址不可用）时：`POST /logs/sources` 仍返回 **201**，但 `status="error"` 且写入 `last_error`；`start` 失败则 409/422 并回滚状态。
- 源状态：`running` / `stopped` / `error`；`status="deleted"` 仅出现在删除后的 `log.source.status` 事件中。启动（`on_startup`）时先 `manager.stop_all()` 清理残留监听，再自动启动所有 `enabled` 的源，启动失败标记 `error` 并发布事件。

## 4. 支持格式与解析

| 格式 | 识别要点 | 主要提取 |
|---|---|---|
| RFC5424 | `<PRI>VERSION TIMESTAMP HOST APP PROCID MSGID SD MSG` | 时间、主机、app→`device`、`facility`/`severity`；结构化数据 SD 元素解析为 `fields[sd_id]` 并把常见参数（`src`/`dst`/`spt`/`dpt`/`suser` 等）映射到归一化字段；无消息时 `message` 回退为原文；SD 带空格/多元素/未闭合均有处理（未闭合标记失败不崩溃）。 |
| RFC3164 | `<PRI>Jan 15 10:00:00 host tag[pid]: msg` | 时间（年份缺省补当前年，未来超过 1 天回退一年）、`host`、tag→`device`、`facility`；`level_raw` 为 syslog 数字码。 |
| CEF | `CEF:Version|Vendor|Product|DeviceVersion|SignatureID|Name|Severity|Extension`（7 个竖线分隔头） | `vendor`/`product`/`device`（缺失时取 `product`，再回退 `vendor`；无 @@@ 头字段时可为 `null`）、`action`（SignatureID/Name）、扩展键 `src`/`dst`/`spt`/`dpt`/`suser`/`act`/`rt`/`msg` 等；扩展转义（`\=`、`\n`、`\|` 等）还原。允许外层带 syslog 头（RFC3164/RFC5424 前缀）时继承 syslog 的 `event_time`/`host`/`facility`，格式判定为 `cef`，内嵌解析失败记录 `fields.embedded_parse_error` 但外层仍为 `parsed`。 |
| LEEF | `LEEF:Version|Vendor|Product|Version|EventID|...` | v1（制表符/键值）与 v2（`^`、`\t`、`|` 等分隔符）均支持；字段 `sev`/`severity`、`src`、`dst`、`spt`/`dpt`、`usrName`、`action`/`cat`/`msg` 归一；`eventId` 可作为 `action` 回退；无时间字段时 `event_time` 回退接收时间。 |
| JSON | 以 `{` / `[` 开头的对象或数组；也支持 ECS 风格嵌套 | 嵌套对象扁平化为点号路径（如 `source.ip`、`user.name`）并支持别名组（`@timestamp`/`ts`、`host.name`/`dvchost`、`event.severity`、`event.action`、`event.category` 等）；非法 JSON 标为失败。 |
| key=value | `key=value` 对（空格/逗号分隔） | 常见键 `src`、`dst`、`spt`、`dpt`、`user`、`action`、`sev`/`severity`、`msg`、`vendor`、`product`、`device`、`host`、`ts` 等。 |
| `auto` | 自动检测 | 顺序：JSON 对象/数组 → 带 syslog 前缀的 CEF/LEEF → RFC5424 → RFC3164 → key=value；均不匹配则 `parse_status="failed"`，`parse_error="无法识别的日志格式"`。源上配置具体 `format` 时按指定格式强制解析。 |

### 4.1 严重级别映射

归一化目标集合：`critical|high|medium|low|info|unknown`。

| 来源 | 映射 |
|---|---|
| syslog 数字码（RFC3164/RFC5424 PRI） | 0–2 → `critical`；3 → `high`；4 → `medium`；5–7 → `info`；`level_raw` 保存数字码字符串，`fields.syslog_severity` 保存短名（`crit` / `err` / `warning` / `notice` / `info` / `debug`）。 |
| CEF / LEEF / 通用级别 | 字符串：`critical`/`fatal`/`emergency` → critical；`high`/`error`/`major` → high；`medium`/`warning`/`warn` → medium；`low`/`minor` → low；`info`/`notice`/`informational` → info；`unknown` → unknown。数字 0–10：≤3 low，≤6 medium，≤8 high，>8 critical。 |
| 缺失级别 | 解析成功但无级别 → `info`（`level_raw` 为空）；解析失败 → `unknown`。 |

### 4.2 解析失败行为

- 解析器为纯函数且永不抛出：任意畸形输入返回 `parse_status="failed"`、`severity="unknown"`、`raw=`原文、`message=`原文、`parse_error` 为原因（≤500 字符），仍入库并计入 `parse_failed_count`。
- 批量接入（HTTP 推送 / 导入 / 监听）中单条失败不影响其余条目，接口始终返回 200（请求体超限等协议错误除外）。
- 源详情 `GET /logs/sources/{id}` 附带 `recent_failures`：最近 5 条失败样本（`raw_preview` 脱敏并截断 500 字符，含 `parse_error` / `format` / `event_time` / `received_at`）。

## 5. API 一览（前缀 `/api/v1/logs`）

权限约定：读 `viewer+`；HTTP 推送 / 导入 / 解析预览 `analyst+`；日志源配置 / 启停 / 删除 `admin`。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/logs/sources` | viewer+ | 过滤 `source_type`、`enabled`、`status`、`q`（name/description 不区分大小写）；分页。 |
| POST | `/logs/sources` | admin | 创建源，201；`enabled=true` 时立即尝试启动。 |
| GET | `/logs/sources/{id}` | viewer+ | 详情 + `recent_failures`（≤5）。 |
| PATCH | `/logs/sources/{id}` | admin | 可改 `name/description/enabled/format/file_path/config`；运行中修改 `source_type/bind_host/port` → 409 `details.reason="running"`、`details.field`。`enabled` 切换会启动 / 停止源。 |
| DELETE | `/logs/sources/{id}` | admin | 先停监听，**级联删除该源 `log_entries`**，返回 204；审计记录删除条数；发布 `log.source.status`（`status="deleted"`）。 |
| POST | `/logs/sources/{id}/start` | admin | 启动；已运行返回 200 幂等 `{id,status:"running",started:true,already_running:true}`；正常 `{id,status:"running",started:true}`。同时置 `enabled=true`。 |
| POST | `/logs/sources/{id}/stop` | admin | 停止；200 `{id,status:"stopped",stopped:true}`（重复停止 `already_stopped:true`）；同时置 `enabled=false`。 |
| POST | `/logs/sources/{id}/ingest` | analyst+ | 仅 `http` 源；≤5MB；200 `{received,parsed,failed,entries:[{id,event_time,host,severity,short_message}] (≤10)}`。 |
| POST | `/logs/import` | analyst+ | multipart：`file`（≤50MB）+ `format`（可选）+ `source_id`（可选）；不传 `source_id` 自动创建/复用 `source_type="file"`、`name="upload:<filename>"`（去路径化、截断 128）；200 `{source_id,source_name,total,imported,parsed,failed,errors:[{line,message}] (≤20),duration_ms}`。 |
| POST | `/logs/import/dir` | analyst+ | **扩展端点**：`{path,format?,source_id?}`；`path` 必须位于 `<data_dir>/logs` 内且为目录；递归导入 ≤200 个文件 / 合计 ≤50MB；自动源名 `dir:<目录名>`；返回含 `files`、`file_results`。 |
| GET | `/logs/entries` | viewer+ | 过滤 `source_id,severity,level,src_ip,dst_ip,user_name,action,log_type,host,device,vendor,start,end,q,parse_status`；分页（`page`、`page_size`≤200）；默认 `sort=-event_time`；可选 `sort=` 前缀 `+/-`，字段 `event_time|received_at|id|severity`。列表项截断 `message`≤500、不含 `raw`/`fields`。 |
| GET | `/logs/entries/{id}` | viewer+ | 全字段（含 `raw`≤16KB、`raw_truncated`、`fields`、`parse_error`、`src_asset_id`/`dst_asset_id`、`facility`）。 |
| GET | `/logs/stats` | viewer+ | 过滤 `source_id,start,end`；返回 `total`、`by_severity`（6 键）、`by_source`、`by_log_type`（前 50）、`top_src_ips` / `top_dst_ips`（前 10）、`timeline`、`parse_failed`、`updated_at`。 |
| GET | `/logs/export` | viewer+ | **扩展端点**：`format=csv|json`（默认 csv）+ 与 `/entries` 相同的过滤参数；最多 50000 行，超出 422；`Content-Disposition: attachment`、`X-Content-Type-Options: nosniff`、`X-Export-Rows`；CSV 固定列（id, source_id, source_name, received_at, event_time, host, device, vendor, product, facility, severity, level_raw, src_ip, dst_ip, src_port, dst_port, user_name, action, log_type, message, parse_status, format），UTF-8 编码无 BOM；审计 `logs.export`。 |
| POST | `/logs/parse/preview` | analyst+ | **扩展端点**：`{raw?, lines?, format?="auto"}`（`raw` 与 `lines` 二选一；`lines` ≤50 条、`raw` ≤1MB）；返回 `{format,count,parsed,failed,results:[{line,raw_preview,parse_status,parse_error,format,event_time,...,fields}]}`；**不落库**。 |

### 5.1 过滤语义

- `severity`：归一化级别精确匹配（非法值 422）。
- `level`：匹配 `severity` 或 `level_raw`（不区分大小写）——例如 `level=8` 命中 CEF 8、`level=high` 命中归一化 high。
- `src_ip/dst_ip/user_name/action/log_type/parse_status`：精确匹配；`host/device/vendor`：不区分大小写子串；`q`：在 `message / host / user_name / raw` 上不区分大小写子串（SQL 通配符自动转义）。
- `start/end`：严格 ISO-8601 带时区（`Z` 或偏移）；左闭右开 `[start, end)`；`start ≥ end` 返回 422。
- 分页响应统一为 `{items,total,page,page_size,pages}`。

### 5.2 统计桶

`timeline` 按查询时间跨度自动选择桶大小：跨度 ≤6h → 5 分钟；≤24h → 1 小时；>24h → 1 天；桶数上限 2000，超过时回退到数据实际跨度。`end` 为开区间语义（最后一个桶起点为 `end - 1s` 向下取整）。未传 `start/end` 时统计全部数据（总量不过滤时间）。SQLite 使用 `strftime`，PostgreSQL 使用 `extract(epoch)`，其他方言回退到 Python 分桶。

## 6. 后台任务与保留策略

| 名称 | 间隔 | 说明 |
|---|---|---|
| `logs.retention` | 3600s（首次延迟 600s，抖动 ±30s） | 读取设置 `retention.log_days`（默认 30）；≤0 跳过；删除 `event_time` 早于截止时间的 `log_entries`；审计 `logs.retention`（`actor_type="system"`，记录 days 与 deleted）。 |
| `logs.file_poll` | 15s（抖动 ±2s） | 轮询已启用的 `file` 源，按路径保存偏移，每源每次最多读 2MB；文件缺失标记 `error` 并记录 `last_error`，恢复后可继续。 |
| `logs.demo_tick` | 30s（抖动 ±3s） | 仅在演示模式下生成 `DEMO_BATCH=4` 条演示日志并入库；非演示模式为空操作。 |

源配置变更（`file_path` 改变）会重置该源的轮询状态。服务启动钩子 `on_startup(app)` 会清理旧监听、注册任务并自动启动 `enabled` 源。

## 7. 事件总线与 WebSocket

事件主题均归入 `logs`（`app.core.events` 的 `log.` 前缀映射）；通过 `publish_after_commit` 在事务提交后发布，WebSocket 前端订阅 `logs` 主题即可收到。

| 事件 | 触发 | payload 摘要 |
|---|---|---|
| `log.source.status` | 源创建 / 启动 / 停止 / 出错 / 删除 | `{source_id, name, status, received_count}`；删除时 `status="deleted"`。 |
| `log.ingested` | 任意接入方式入库后 | `{source_id, source_name, source_type, received, parsed, failed, entry_ids(≤200), src_ips(≤50), dst_ips(≤50), hosts(≤30), users(≤30), received_at}`。供 SOC 关联扫描（订阅后按 `entry_ids`/时间窗聚合）与资产发现（`src_ips/dst_ips/hosts` 发现新资产）使用。 |

> 关联扫描在本域内不直接调用 SOC 域，避免循环依赖；由下游订阅 `log.ingested` 异步完成。事件处理失败不影响日志入库。

## 8. 审计动作

| 动作 | 触发 |
|---|---|
| `logs.source.create` / `logs.source.update` / `logs.source.delete` / `logs.source.start` / `logs.source.stop` | 日志源管理（用户操作，带 request/user） |
| `logs.ingest` / `logs.import` / `logs.import_dir` / `logs.export` | HTTP 推送 / 文件导入 / 目录导入 / 导出（带调用者） |
| `logs.retention` | 保留清理任务（`actor_type="system"`） |

## 9. 安全边界

- **日志内容只作惰性文本处理**：解析器只做正则/JSON 解析/字符串切分与字段映射，不调用 `eval`/`exec`、不启动子进程、不解析引用/模板、不发起任何网络连接；日志里的 `$(...)`、反引号、命令片段都只作为数据保存与展示（见 `test_parser.py::test_log_content_is_never_evaluated`）。nginx 等日志中出现的脚本/命令字面量不会被执行。
- **路径约束**：`file_path` 与 `POST /logs/import/dir` 的 `path` 规范化后必须位于 `<data_dir>/logs` 之内（拒绝 `..` 穿越与目录本身）；上传文件名去路径化。
- **输入限制**：HTTP 推送 ≤5MB（413）；上传 ≤50MB（413）；解析预览 ≤50 行 / 1MB；导出 ≤50000 行；目录导入 ≤200 文件 / ≤50MB；TCP 缓冲上限 8MB；预览行数与批处理避免阻塞事件循环。
- **数据最小化**：列表摘要截断 500 字符；详情 `raw` 截断 16KB；失败样本 `raw_preview` 经 `mask_text` 脱敏（常见密码/令牌键值掩码）并截断 500 字符；`fields` 值截断 4000 字符。
- **权限**：所有端点均要求认证（Bearer JWT 或 API Token，`logs` 资源域）；写日志源仅 admin；写入日志 `analyst+`；读取 `viewer+`。
- **权限契约决策**：`docs/API.md§8` 标题行写“日志源配置/启停/导入 analyst+（定义/配置源为 admin，见 §21.1；实现按 admin 管理、analyst 可导入与查询）”，而 §8.1/§8.2 表格为“导入 analyst+”。实现遵循 §8.1/§8.2 表格（sources 写操作 admin、`ingest`/`import`/`import/dir` analyst+、读 viewer+），已记录于 `docs/CONTRACT_CHANGES.md`。
- **不修改冻结契约**：本域不修改 `backend/app/models/log.py` 与 `app/core/**`；新增能力仅通过本域路由与 `docs/CONTRACT_CHANGES.md` 追加记录。

## 10. 环境变量与设置键

| 名称 | 默认 | 说明 |
|---|---|---|
| `NDR_SYSLOG_PORT` | 5514 | syslog 源默认端口（显式 port / config.port 优先）。 |
| `NDR_DEMO_MODE` | 关 | 开启后允许 `demo` 源与演示日志生成（也接受 `settings.demo_mode`）。 |
| `retention.log_days`（设置键） | 30 | 日志保留天数，`logs.retention` 任务按此清理。 |
| `data_dir/logs` | `<data_dir>/logs` | 文件源与目录导入的根目录，`settings.ensure_data_dirs()` 负责创建。 |

## 11. 测试

测试位于 `backend/tests/logs/`（任务书指定路径；`docs/OWNERSHIP.md` 中按 `backend/tests/domains/test_logs*` 命名，二者等价，以任务书为准）：

| 文件 | 覆盖 |
|---|---|
| `test_parser.py` | RFC5424（含 SD 空格/多元素/未闭合、nil SD）、RFC3164、CEF（含 syslog 前缀）、LEEF、JSON ECS、kv、畸形输入永不抛异常、严重级别映射、时间解析、`format=auto` 检测与强制格式、`as_kwargs` 字段集合、无 eval 执行验证。 |
| `test_sources.py` | 权限矩阵、源 CRUD/启停/删除级联、端口优先级（显式 > config > env > 5514）、端口冲突 409、同端口 UDP/TCP 独立监听（`test_udp_and_tcp_can_share_same_port`）、运行中禁止改绑定字段、文件路径校验、demo 源与演示生成、非法载荷校验、删除后端口复用、详情 `recent_failures`。 |
| `test_ingest_search.py` | HTTP 推送 RFC5424/CEF/JSON 与检索过滤、畸形日志标记失败仍 200、详情字段/`raw`/`fields`/`parse_error`、分页与排序、统计聚合与 `timeline`、CSV/JSON 导出与响应头、上传导入（自动源名/格式/错误列表/413）、目录导入、解析预览与限额、资产关联（排除 merged）、事件总线 `log.ingested` 与 `log.source.status`、保留清理任务。 |
| `test_listeners.py` | UDP 监听接收 CEF 与多行数据报、畸形数据报入库失败且监听存活、TCP 换行分帧与 RFC6587 octet-counting（含半帧拆分、畸形行后继续）、停止/重启/删除监听与端口复用。 |

运行：

```bash
cd backend
python -m pytest tests/logs -q
```

## 12. 已知限制与后续

- 文件上传/目录导入为同步处理（受 50MB/200 文件上限保护）；大文件批量可后续迁移到后台任务并回传进度。
- `log.ingested` 的 SOC 关联扫描与资产自动发现由下游域订阅实现；本域仅负责发布与已有资产回填。
- 日志源状态以应用内监听线程为准（单进程/单实例内有效）；多实例部署时 Syslog 端口由各实例独立监听，端口冲突校验仅在当前进程内生效。
- 未实现日志脱敏字段级策略与自定义解析规则（超出 t7 范围；可由后续设置键扩展）。
- 已知环境依赖：`tests/core/test_health.py::test_unknown_api_paths_404` 在 `frontend/dist` 已构建时因 SPA 兜底返回 200（与 logs 域无关），由 core 维护者按“存在前端构建产物时非 API 路径返回 index.html”调整断言。
