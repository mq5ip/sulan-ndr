# system / network 系统运维与网络配置域

> 域代码：`backend/app/domains/system/`、`backend/app/domains/network/` ｜ 路由前缀：`/api/v1/system`、`/api/v1/network` ｜ 模型：`SystemSetting`、`GeoIpRecord`、`ConfirmationToken`（`backend/app/models/system.py`），`NetworkInterface`、`StaticRoute`（`backend/app/models/network.py`）｜ 测试：`backend/tests/domains/test_system_*.py`、`tests/domains/test_system/**`、`test_network_*.py`、`backend/tests/core/test_confirm_audit.py` ｜ 契约：`docs/API.md` `17`、`18` ｜ 数据来源：`backend/app/domains/system/data/README.md`

本域负责系统设置注册表、系统信息与能力开关、GeoIP 库、服务状态与重启、主机重启、二次确认令牌，以及网卡 / 静态路由 / DNS 的网络配置。**所有真实主机操作只在 Linux + 双重功能开关 + 一次性确认令牌下执行**；非 Linux 平台一律返回显式 `simulated` / `executed` 标记并只持久化配置。

## 1. 模块结构

| 文件 | 职责 |
|---|---|
| `system/settings_registry.py` | 设置键单一事实来源（`SETTINGS_REGISTRY` / `SETTINGS_BY_KEY` / `CATEGORIES`，17 个分类）。纯数据模块，不导入 `app.core`；由 core 的 `settings_service` 读取并补齐缺省行。 |
| `system/schemas.py` | 请求体模型：`GeoIpCreateIn` / `GeoIpUpdateIn` / `GeoIpImportIn` / `GeoIpConfigIn` / `GeoIpSourceCreateIn` / `GeoIpSourceUpdateIn` / `GeoIpUpgradeIn` / `ConfirmationCreateIn` / `HostRebootIn` / `ServiceRestartIn`（`extra="forbid"`，布尔字段 `StrictBool`）。 |
| `system/info.py` | `get_system_info`：`app/platform/host/features/limits/time` 汇总；`features` 反映 `demo_mode`、真实采集、`live_response`、`host_ops`、AI/播报/通知开关等能力。 |
| `system/geoip.py` | GeoIP 记录 CRUD、CSV/JSON 导入导出、内存索引（最长前缀匹配）、启动种子（`geo.demo_seed_enabled`）；`lookup_ip` 优先级为数据库记录 > 在线升级数据集 > 内置库。 |
| `system/geoip_data.py` | 溯澜 NDR GeoIP 内置离线库（DB-IP Lite，懒加载区间二分索引）+ 在线升级数据集管理：`status`/`config`/升级源 CRUD/`test`/`upgrade`/`rollback`、文件配置（`<data_dir>/geoip/`）、出站校验与下载限制、原子切换与回滚、自动更新调度任务 `system.geoip_auto_update`；另加载静态国家中文名/质心/主要城市参考目录（`country_name_zh`/`get_reference_catalog`），不写入查询数据库。不新增数据库表。 |
| `system/data/geoip_builtin.csv.gz`、`system/data/geoip_countries.json`、`system/data/geoip_places.json`、`system/data/README.md` | 内置国家级区间库（DB-IP Lite 2026-12，CC BY 4.0，711,225 条有效区间）、250 个国家/地区名称（含 `name_zh`）/质心映射，以及 Natural Earth 1:10m 策展的 849 个主要城市参考点（覆盖 225 国）；来源、哈希、许可、空国家与精度边界见 `system/data/README.md`。 |
| `system/services.py` | 服务状态列表（systemd/docker/进程探测）与重启；非 Linux/非托管为模拟，托管单元必须确认令牌。 |
| `system/host.py` | 主机重启（环境变量 + 设置双重门禁 + 确认令牌）。 |
| `system/hostops.py` | 底层命令封装：`validate_argv`（禁用 `\x00/\r/\n`、长度上限）、`run_command`（`shell=False` + argv 白名单调用）、`schedule_background`、`host_ops_available`（需 `NDR_HOST_OPS_ENABLED` 且 `host.ops_enabled`）。 |
| `system/router.py` | `/system` 路由与 `on_startup`（GeoIP 种子与索引重建；GeoIP 升级配置初始化与自动更新调度恢复）。 |
| `system/hostmetrics.py` | 主机实时指标：`PsutilCollector` 只读采集（psutil，不执行 shell、不访问网络）+ `HostMetricsSampler` 环形缓冲/速率计算/线程安全缓存；`GET /system/host/metrics` 按需采样，可选 2s 调度采样任务 `system.host_metrics`。 |
| `system/online_upgrade.py` | 在线自动升级（t2）：默认 Gitee Releases 源检查（`NDR_ONLINE_UPGRADE_URL` 仅测试/镜像覆盖；HTTPS 公网 + `core.outbound` 校验、逐跳重定向复验）、Ed25519 分离签名验签（清单精确字节，先验签后解析）、清单/ZIP 的 SHA-256/大小/版本/架构/`edition=release`/产品名校验、流式下载与失败清理；复用 `offline_upgrade` 作业/队列/root 助手链路；检查状态仅内存缓存，不新增 DB 表。 |
| `system/trusted_release_key.pub` | 内置受信 Ed25519 公钥文件（由用户/发布方本地生成公钥后提供；仓库不含私钥；缺失/非法时在线升级 fail-closed）。支持 PEM、64 位 hex、原始 32 字节 base64。 |
| `network/schemas.py` | `InterfaceUpdateIn` / `RouteCreateIn` / `RouteUpdateIn` / `RoutesApplyIn` / `DnsUpdateIn`；布尔字段全部为 `StrictBool`（拒绝 `"yes"` 等字符串）。 |
| `network/executor.py` | 纯函数：接口名/域名/网关校验（正则以 `\Z` 结尾防止末尾换行绕过）、`ip` 命令构造、`resolv.conf` 渲染、安全解析 `ip addr/route` 输出（解析器不做去重，`parse_default_routes` 按接口取第一条）。 |
| `network/service.py` | 网卡合并视图（Linux 实时基线 + DB 记录）、更新/演练/回滚、静态路由 CRUD 与应用、DNS 配置读写、审计。 |
| `network/router.py` | `/network` 路由；额外提供三个 `preview` 端点与 `PUT /interfaces/{name}` 隐藏别名。 |
| `core/confirm.py` | 确认令牌签发/消费（t2 提供；t13 经 captain 授权仅修复成功消费分支为 `db.commit()` 提前持久化并释放 SQLite 写锁，详见 `12`）。 |

## 2. 权限与通用约定

- 角色等级：`viewer < analyst < admin`。读接口（`GET`）一般 `viewer+`；写接口与确认令牌接口 `admin`。
- 错误体统一 `{error:{code,message,details,request_id}}`；参数校验失败 `422 VALIDATION_ERROR`，资源不存在 `404`，冲突 `409 CONFLICT`（`details.reason` 区分原因）。
- 分页统一 `{items,total,page,page_size,pages}`（`PageParams`：`page` 从 1 起，`page_size` 1–200，默认 20）；时间统一 UTC ISO-8601 `Z` 字符串。
- 审计通过 `core.audit.write_audit` 写入并在业务提交时一并落库（动作清单见 `11`）。

## 3. 系统设置

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/system/settings?category=` | viewer+ | 返回 `{items:[{key,value,default,type,category,description,is_secret,options,min,max,updated_at,updated_by}], total, categories}`；未设置的键返回 `value=default`、`updated_at=null`；`is_secret=true` 的 `value` 恒为 `null` 并给出 `is_set`。未知 `category` → 422。 |
| PUT | `/system/settings` | admin | 请求体 `{items:[{key,value}]}` → 200 `{updated:[{key,value}]}`。事务性：任一键未知/类型/范围/选项/只读校验失败 → 422 且不写入任何键；环境门禁开关（如 `response.live_enabled=true` 而 `NDR_RESPONSE_LIVE_ENABLED=false` → 409 `LIVE_MODE_DISABLED`；`host.ops_enabled=true` 而 `NDR_HOST_OPS_ENABLED=false` → 409 `HOST_OPS_DISABLED`）。保存即刷新缓存并立即生效；写审计 `system.settings.update`。 |
| GET | `/system/version` | 公开 | 与 `GET /version` 相同（版本信息别名）。 |

分类：`site/security/retention/network/capture/detection/analytics/ai/upgrade/response/host/notification/broadcast/probe/geo/demo/signature`。与本域直接相关的键：`site.timezone`、`security.confirm_token_ttl_seconds`（默认 120，最小 30）、`network.dns`（`{servers,search_domains}`）、`host.ops_enabled`（默认 false）、`retention.log_days`、`geo.demo_seed_enabled`（默认 true）、`signature.ids_version/av_version`（只读，由特征库激活流程维护）。完整清单见 `backend/app/domains/system/settings_registry.py` 与 `docs/API.md `21.2`。

## 4. 系统信息

`GET /system/info`（viewer+）返回：

- `app`：`name/version/api_version/started_at/uptime_seconds`；
- `platform`：`system/release/machine/python_version/hostname/is_linux`；
- `host`：`hostname/ip_addresses/cpu_count/cpu_percent?/memory_total_bytes/memory_used_bytes?/disk_total_bytes/disk_used_bytes?/data_dir/data_dir_free_bytes?/load_avg?`（psutil 采集，缺失字段可省略）；
- `features`：`demo_mode/real_capture/simulated_capture/live_response/host_ops/raw_socket/ai_remote/ai_enabled/tts_enabled/notifications_enabled/offline_signature_upgrade/online_upgrade/sandbox_dynamic`；
- `limits`：`page_size_max/request_body_max_mb/capture_upload_max_mb/probe_batch_max_mb/probe_pcap_max_mb/pcap_extract_max_packets`；
- `time`：`server_time/timezone/utc_offset?`。

## 5. GeoIP 数据

记录字段：`{id, cidr, country_code, country_name, region, city, latitude, longitude, asn, as_org, is_demo, source, created_at, updated_at}`。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/system/geoip/records` | viewer+ | 过滤 `q`（cidr/country_name/city/as_org，忽略大小写）、`country_code`、`is_demo`、`source`，分页；`sort` 默认 `cidr`，可选 `cidr/country_code/country_name/region/city/asn/created_at/id`，`-` 前缀降序；非法 `sort` → 422。 |
| POST | `/system/geoip/records` | admin | `{cidr, country_code, country_name?, region?, city?, latitude?, longitude?, asn?, as_org?, source?, is_demo?}` → 201；CIDR/IP 校验、ISO alpha-2 2 位大写、纬度 `-90..90`、经度 `-180..180`；同 `cidr` 已存在 409 `details.reason="cidr_exists"`；写审计 `system.geoip.create`。 |
| PATCH | `/system/geoip/records/{id}` | admin | 部分更新（`exclude_unset`），空变更 422，冲突 409；刷新索引；写审计 `system.geoip.update`。 |
| DELETE | `/system/geoip/records/{id}` | admin | 204；写审计 `system.geoip.delete`。 |
| POST | `/system/geoip/import` | admin | `{format:"csv" 或 "json", content (`≤5MB`), mode:"skip" 或 "upsert" (默认 skip)}` → 200 `{total, created, updated, skipped, failed, errors:[{line,message}]}`。CSV 表头 `cidr,country_code,country_name,region,city,latitude,longitude,asn,as_org`；JSON 为对象数组；逐行校验并收集错误；超过 5MB → 413 `PAYLOAD_TOO_LARGE`；写审计 `system.geoip.import`。 |
| GET | `/system/geoip/export` | admin | `format=csv` 或 `format=json` 附件（`geoip_YYYYmmdd_HHMMSS.csv/.json`，`X-Export-Rows`；JSON 导出不含 `id`/`updated_at`，可直接回灌导入）；写审计 `system.geoip.export`。 |
| GET | `/system/geoip/lookup?ip=` | viewer+ | 200 `{ip, matched, country_code?, country_name?, country_name_zh?, region?, city?, latitude?, longitude?, asn?, as_org?, cidr?, is_demo?, source?}`；`country_name_zh` 按命中国家代码补充，未知代码缺省/`null`；非法 IP 422；未命中 `matched:false`。 |
| POST | `/system/geoip/reload` | admin | 清空并按当前库重建内存索引（表为空时按 `geo.demo_seed_enabled` 补演示种子）；200 `{reloaded:true, records, demo_records, duration_ms}`；写审计 `system.geoip.reload`。 |

启动钩子 `on_startup`：按 `geo.demo_seed_enabled` 载入内置演示段（`is_demo=true, source="demo"`）并重建索引；种子/重建失败仅记日志不影响启动。

查询优先级（t34 起）：数据库记录（手工 / demo）> 在线升级数据集（`source="upgrade"`）> 内置离线库（`source="builtin"`）。内置库仅提供国家级代码与质心近似坐标（无城市/ASN）；未命中返回 `matched:false`。新端点与升级流程见 `17`。

静态参考目录（见 §17.5）：`GET /system/geoip/countries` 提供全部国家的中文显示名与策展城市点，供界面选择/展示；它不参与 IP 地点归属，IP `lookup` 不会因此把 `city` 填成参考城市。

## 6. 服务管理

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/system/services` | viewer+ | `{items:[{name, display_name, description, status, managed, pid?, uptime_seconds?, restartable, requires_confirm:true, on_linux, simulated, last_checked_at, detail?}], platform:{is_linux, is_docker, systemd_available}}`。稳定服务名：`ndr-api`（必有）、`ndr-capture`、`ndr-probe`、`postgresql`、`docker`；非 Linux 恒 `simulated:true, managed:false, restartable:false`。 |
| POST | `/system/services/{name}/restart` | admin（Linux 托管单元需 `X-Confirm-Token`：action=`service.restart`、target=`{name}`，也可 `body.confirm_token`） | 非 Linux 或非托管：不校验/不消耗令牌，不执行真实操作 → 200 `{name, status:"simulated", executed:false, simulated:true, message:"当前平台不支持服务管理，已模拟重启"}`。未知服务 404；`restartable=false` → 409 `details.reason="not_restartable"`。Linux 且 systemd/docker 托管：通过令牌校验后消费令牌并 `commit`，执行 `systemctl restart <unit>`（`ndr-api` 延迟 1s 后台执行以确保响应返回）；成功 202 `{name, status:"restarting", executed:true, simulated:false, message}`；失败 409 `details.reason="restart_failed"`。写审计 `system.service.restart`（含 `simulated/executed`）。 |

## 7. 二次确认令牌与主机重启

确认令牌（`core/confirm.py`）只保存 `token_hash=sha256(token)`，明文仅签发时返回一次：

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| POST | `/system/confirmations` | admin | `{action (`≤32`，非空), target (`≤200`，非空), purpose? (默认 `"host_action"`，去空白、截断 32)}` → 201 `{token, token_type:"X-Confirm-Token", action, target, purpose, expires_at, expires_in_seconds}`。TTL 取 `security.confirm_token_ttl_seconds`（默认 120s）。写审计 `system.confirmation.issue`。 |
| GET | `/system/confirmations` | admin | 分页列出签发记录（不含明文）：`{id, action, target, purpose, issued_to, expires_at, used_at, created_at, is_active}`。 |

消费语义（受保护端点读取 `X-Confirm-Token` 头，或请求体 `confirm_token`；头优先）：

- 缺失/格式无效/哈希不匹配 → 428 `CONFIRMATION_REQUIRED`，`details.reason="missing"|"invalid"`；
- 已使用 → 428 `reason="used"`；过期 → 428 `reason="expired"`；
- `action` 或 `target` 不匹配 → 422 `reason="mismatch"`（不消费令牌）；
- 校验通过后条件更新 `WHERE used_at IS NULL` 置 `used_at`，**并立即 `db.commit()` 持久化消费、释放 SQLite 写锁**，再执行独立会话写 `confirm.use` 审计（成功/拒绝均审计）；若随后的业务动作失败，令牌仍为已用状态（单次消费不可重放）。调用方在真实执行前会再 `db.commit()` 确保令牌消费先于外部命令。
- 常用动作与目标：`service.restart`/服务名、`host.reboot`/`"host"`、`network.apply`/接口名或 `"routes"`、`dns.apply`/`"system"`。

主机重启 `POST /system/host/reboot`（admin）：

- 请求体 `{delay_seconds (0–300，默认 3), confirm_token?}`；
- 双重门禁：环境变量 `NDR_HOST_OPS_ENABLED=true` **且** 设置 `host.ops_enabled=true`，否则 409 `HOST_OPS_DISABLED`（`details.reason="host_ops_disabled"`）；
- 功能开启但非 Linux → 200 `{executed:false, simulated:true, message:"当前平台不支持主机重启，已模拟"}`（不校验令牌）；
- 功能开启且 Linux → 必须有效令牌（action=`host.reboot`、target=`"host"`），后台延迟 `delay_seconds` 执行 `systemctl reboot` / `shutdown -r now`，返回 202 `{executed:true, simulated:false, scheduled_at, message:"系统将在 N 秒后重启"}`；写审计 `system.host.reboot`。

## 8. 网卡

`GET /network/interfaces`（viewer+）返回系统实际网卡与 DB 合并视图：`{items, platform:{is_linux, raw_available, simulated}, simulated, generated_at}`。条目字段：`id, name, role(management|capture|other), alias, mac, is_up, speed_mbps, mtu, mode(dhcp|static), ipv4_address, prefix_len, gateway, dns_servers, is_management, capture_enabled, promiscuous, description, last_seen, created_at, updated_at, exists, display_name, state`。Linux 通过 psutil / `ip` 命令读取实时值并与 `network_interfaces` 表合并；非 Linux 返回演示接口（`lo`、`eth0` 管理口、`eth1` 采集口，未落库则 `exists:false`）；DB 中不在基线的记录照常输出。**DB 行存在时 `alias`/`description` 直接以 DB 值为准（可为 `null`），不再回退演示基线。**

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| POST | `/network/interfaces/{name}/preview` | admin | 请求体同 PATCH（`dry_run`/`allow_reconnect`/`confirm_token` 被忽略并剔除）；返回 `{dry_run:true, simulated, executed:false, persisted:false, current, desired, applied, commands, changes, message}`；不校验令牌、不落库、不执行任何命令、无审计。 |
| PATCH | `/network/interfaces/{name}` | admin | 元数据字段 `alias, role, capture_enabled, promiscuous, description, is_management` 直接存库；L3 字段 `mode, ipv4_address, prefix_len, gateway, dns_servers` 按平台处理（见下）。额外控制字段：`dry_run`（等价演练，不持久化不执行）、`allow_reconnect`（允许修改管理口）、`confirm_token`。未知字段/空变更 422；`lo` 或角色 `other` 且地址 `127.*` → 422 拒绝。 |
| PUT | `/network/interfaces/{name}` | admin | PATCH 的同义别名，`include_in_schema=False`（不出现在 OpenAPI）。 |

更新行为：

- **仅元数据**（无 L3 字段）：非 Linux 与 Linux 都直接保存并返回 200 `{name, interface, simulated:false, executed:true, message:"网卡元数据已保存"}`（非 Linux 下未改 L3 也不标模拟）。
- **含 L3、非 Linux**：保存到 DB 并返回 200 `{name, interface, simulated:true, executed:false, applied:{mode,ipv4_address,prefix_len,gateway,dns_servers}, message:"非 Linux 环境，已保存配置但未真实应用（模拟）"}`（不校验/不消耗令牌）。
- **含 L3、Linux**：先校验；若为管理口且会话相关键（`mode/ipv4_address/prefix_len/gateway`）将变化而 `allow_reconnect` 不为 true，返回 409 `details.reason="management_session_protected"`；随后要求有效确认令牌（action=`network.apply`、target=`{name}`，缺失 428），提交令牌消费，再依次执行构造的 `ip` 命令（`addr replace/del`、`route replace` 等）。成功 200 `{name, interface, simulated:false, executed:true, applied, commands, message}`；任一命令失败 → 回滚到**变更前实时基线**（如基线为 dhcp 则 `ip addr flush` + `ip link set up`），返回 409 CONFLICT `details.reason="apply_failed"`，`details` 含 `command/errors/rollback_attempted/rollback_errors`；DB 保留上次成功应用的 L3 配置。写审计 `network.interface.update`（成功/失败）。
- 演练（`dry_run=true` 或 preview）：返回 `current/desired/commands`，不校验令牌、不持久化、不审计，管理口保护不生效。

校验：`ipv4_address` 合法 IPv4、`prefix_len` 1–32、`mode` ∈ `dhcp|static`（static 须有地址与前缀）、`gateway` 与 IP 同网段（若给出）、`dns_servers` 为合法 IP 列表、接口名匹配 `^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,62}\Z`；所有布尔字段为严格布尔。

## 9. 静态路由

路由字段：`{id, destination, prefix_len, gateway, interface, metric, enabled, description, created_by, created_at, updated_at}`（`gateway` 可为 `null`）。

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/network/routes` | viewer+ | 过滤 `enabled`、`interface`，分页；`include_system=true` 时追加 `system_routes:[{destination, prefix_len, gateway, interface, metric, protocol?, flags?}]`（Linux 读 `ip route`，非 Linux 为空数组；实现不做去重，解析结果按原始行返回）。 |
| POST | `/network/routes` | admin | `{destination, prefix_len (0–32), gateway?, interface? (至少提供其一), metric? (0–65535，默认 100), enabled? (默认 true), description?}` → 201；`destination` 合法 IPv4 并规范化；同 `(destination,prefix_len,gateway,interface)` 已存在 409；只保存不应用；审计 `network.route.create`。 |
| PATCH | `/network/routes/{id}` | admin | 部分更新，不自动应用；审计 `network.route.update`。 |
| DELETE | `/network/routes/{id}` | admin | 204，不自动应用；审计 `network.route.delete`。 |
| POST | `/network/routes/preview` | admin | `{route_ids?}` → 演练结果 `{dry_run:true, simulated, executed:false, commands, ...}`，无副作用。 |
| POST | `/network/routes/apply` | admin | `{route_ids?, dry_run?, confirm_token?}`。`route_ids` 缺省=全部 `enabled=true` 路由；空数组 422；不存在 id 404。非 Linux（或 `dry_run`）→ `simulated:true, executed:false` 不执行真实命令；Linux 需确认令牌（action=`network.apply`、target=`"routes"`），消费后逐条执行 `ip route replace`；失败 409 `details.reason="apply_failed"` 并返回 `errors`；成功 200 `{simulated:false, executed:true, applied_route_ids, commands, ...}`。审计 `network.route.apply`。 |

## 10. DNS

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/network/dns` | viewer+ | 200 `{servers, search_domains, source:"settings", system_dns (`Linux` 读 `/etc/resolv.conf`；非 Linux 为空), simulated}`；配置持久化在设置键 `network.dns={servers, search_domains}`。 |
| POST | `/network/dns/preview` | admin | 请求体同 PUT（剔除令牌/`dry_run`）→ 演练结果（`dry_run:true, simulated, executed:false, commands/当前与目标配置`）。 |
| PUT | `/network/dns` | admin | `{servers (1–5 个合法 IP，去重), search_domains? (`≤8` 个合法域名), confirm_token?, dry_run?}`。`dry_run=true` 时等价预览。非 Linux：保存 `network.dns` 设置并返回 `simulated:true, executed:false`（不校验令牌）；Linux：需有效确认令牌（action=`dns.apply`、target=`"system"`），消费后写入 `RESOLV_CONF_PATH`（默认 `/etc/resolv.conf`，可用环境变量覆盖，供测试/容器使用），失败 409 `details.reason="apply_failed"` 且不改设置；成功 `simulated:false, executed:true`。审计 `network.dns.update`。 |

## 11. 审计动作清单

`system.settings.update`、`system.geoip.create|update|delete|import|export|reload`、`system.service.restart`、`system.host.reboot`、`system.confirmation.issue`、`confirm.use`（成功 / denied，写在核心 `confirm.py`）、`network.interface.update`、`network.route.create|update|delete|apply`、`network.dns.update`。

t34 新增：`system.geoip.config.update`、`system.geoip.source.create|update|delete|test`、`system.geoip.upgrade`（成功/失败均记录）、`system.geoip.rollback`；自动更新触发的升级审计 `actor_type="system"`、`detail.trigger="auto"`。

## 12. 安全边界与实现备注

- **命令执行**：所有真实主机操作经 `hostops.run_command`，仅接受 argv 列表（`shell=False`），参数逐项校验（禁止 NUL/CR/LF、长度 ≤512，网卡名/域名/网段/IP 正则白名单）；绝不拼接 shell 字符串。非 Linux 平台不调用真实命令。
- **双重门禁**：主机级真实操作（重启、托管服务重启）要求 `NDR_HOST_OPS_ENABLED=true` 与服务设置 `host.ops_enabled=true` 同时开启，否则 409 `HOST_OPS_DISABLED`；网络写操作在 Linux 上另需确认令牌。
- **确认令牌**：一次性、哈希存储、TTL 可配、条件更新防重放；action/target 不匹配（422 mismatch）不消费令牌；消费成功后立即提交（见 `7`）。`core/confirm.py` 的成功消费由 t13 经 captain 授权修复（`db.flush()` → `db.commit()` 后再写独立会话审计），避免持有 SQLite 写锁时新连接等待锁超时；回归测试见 `backend/tests/core/test_confirm_audit.py`。
- **管理口保护**：修改管理口会话相关 L3 字段必须显式 `allow_reconnect=true`，否则 409 `management_session_protected`；校验发生在令牌消费之前。
- **回滚**：Linux 网卡应用失败时回滚到应用前实时基线，并保留 DB 中上次成功的 L3 配置；错误响应中给出 `rollback_attempted` 与 `rollback_errors`。
- **严格输入校验**：所有 schemas `extra="forbid"`；布尔字段 `StrictBool`；接口名/域名正则以 `\Z` 结尾避免 `$` 匹配末尾换行；CIDR/IP/端口/前缀长度逐项校验；文件写入 `resolv.conf` 前检查路径合法性，失败不改设置。
- **演练隔离**：`preview` 端点与 `dry_run=true` 一律不写库、不审计、不消耗令牌、不执行命令；返回 `commands` 供前端展示。
- **非 Linux 显式模拟**：模拟路径均返回 `simulated:true` / `executed:false`（其中仅元数据更新在非 Linux 也返回 `executed:true` 且仅写库），不声称真实执行。

## 13. 契约补充与偏差（已记录于 `docs/CONTRACT_CHANGES.md`）

- 新增演练端点：`POST /network/interfaces/{name}/preview`、`POST /network/routes/preview`、`POST /network/dns/preview`（admin，无副作用，`commands` 预演）。
- 新增隐藏别名：`PUT /network/interfaces/{name}`（`include_in_schema=False`）。
- `PATCH /network/interfaces/{name}`、`POST /network/routes/apply`、`PUT /network/dns` 请求体支持 `dry_run`/`allow_reconnect`/`confirm_token` 控制字段；`PUT /network/interfaces/{name}` 与 PATCH 等价。
- 确认令牌签发 `purpose` 去空白后截断 32 字符；`purpose` 仍可省略（默认 `host_action`）。
- 静态路由 `gateway` 可空（可仅按接口路由）。
- 审计动作新增 `network.dns.update` 等（见 `11`）；`RESOLV_CONF_PATH` 环境变量可覆盖 resolv.conf 路径（默认 `/etc/resolv.conf`）。
- `core/confirm.py` 成功消费分支改为先 `commit` 再写独立审计（修复 SQLite 写锁死锁；captain 授权，仅此 core 文件）。
 - 新增 `GET /system/host/metrics`（见 `16`、`docs/API.md` §17.8）；只读、不审计、不写库；调度任务 `system.host_metrics`（2s，环境变量 `NDR_HOST_METRICS_SCHEDULER=0` 可关闭注册与采样）。
- t34（溯澜 NDR / Sulan NDR）新增 GeoIP 端点：`GET /system/geoip/status`、`PUT /system/geoip/config`、`GET/POST /system/geoip/sources`、`PATCH/DELETE /system/geoip/sources/{source_id}`、`POST /system/geoip/sources/{source_id}/test`、`POST /system/geoip/upgrade`、`POST /system/geoip/rollback`（见 `17`）；未新增数据库模型/表，配置与数据集文件存放在 `<data_dir>/geoip/`；新增环境变量 `NDR_GEOIP_ALLOW_LOCAL`、`NDR_GEOIP_ALLOW_PRIVATE`（仅测试/受限内网出站用途，默认不设置）。

## 14. 测试

| 文件 | 覆盖 |
|---|---|
| `backend/tests/domains/test_system_info_geoip.py` | 系统信息能力开关、GeoIP CRUD/校验/导入导出/查询/重载。 |
| `backend/tests/domains/test_system_services_host_confirm.py` | 服务列表与模拟/托管重启、主机重启双重门禁、确认令牌签发/列表/消费语义。 |
| `backend/tests/domains/test_network_interfaces.py` | 网卡合并视图、元数据保存、演练、Linux 应用/失败回滚、管理口保护。 |
| `backend/tests/domains/test_network_routes.py` | 路由 CRUD/校验/去重冲突、`include_system`、演练与应用。 |
| `backend/tests/domains/test_network_dns.py` | DNS 读取、校验、非 Linux 模拟保存、Linux 写 `resolv.conf` 与令牌校验。 |
| `backend/tests/core/test_confirm_audit.py` | 确认令牌消费耗时（<5s）、`used_at` 持久化、`confirm.use` 审计、单次使用、过期、mismatch 不消费。 |
| `backend/tests/domains/test_system_host_metrics.py` | 主机实时指标：权限（401/200 且不写审计）、参数边界 422、首采样与第二次采样（CPU/磁盘/网卡速率）、`include_processes`/`top_n`、传感器缺失降级、psutil 不可用降级、采集异常恢复、窗口切片与缓冲上限、并发安全、调度注册幂等与 `NDR_HOST_METRICS_SCHEDULER=0`、真实 psutil snapshot 结构。 |
| `backend/tests/domains/test_system/test_geoip_data.py` | 内置库（DB-IP Lite）加载与 IPv4/IPv6/未命中/质心缺失查询；CSV/GZ/JSON 解析、表头与两列/重排格式、`ZZ` 跳过、区间重叠/非法代码/非法 IP/UTF-8/gzip 错误、大小与解压上限。 |
| `backend/tests/domains/test_system/test_geoip_api.py` | 本地回环 mock HTTP 源（不联网）：status/权限矩阵、手工记录优先、config 校验与调度、源 CRUD/SSRF/默认源不可删、`test` 不改状态、升级成功原子切换/失败保留旧库/回滚、模板源当前月回退上月、重定向/SHA-256/格式/大小/运行时出站复验拒绝、自动更新 tick 与审计。 |
| `backend/tests/domains/test_system/test_geoip_reference.py` | 静态国家/城市参考（6 项）：250 国均有中文名/质心、849 城来源哈希/结构/排序/空国家、缺文件或坏条目不拖垮国家/IP 查询、缓存副本隔离、`/geoip/countries` 权限与 status/lookup 中文名；不声称 IP 城市级定位。 |
| `backend/tests/domains/test_system_online_upgrade.py` | 45 项确定性用例（临时 Ed25519 密钥 + 注入假 HTTP，不联网）：status/权限/features.online_upgrade、不可用原因（缺公钥/离线能力/非法源/私网/元数据）、默认源与覆盖、公钥格式、check 成功/缓存/审计、签名失败矩阵与编码、清单校验矩阵、版本策略（降级/已最新/更高 build）、架构选择与不匹配、确认令牌 428/422/复用、成功入队与离线作业详情复用、哈希/大小/清理、ZIP 与清单不一致/edition/产品、活跃作业与并发 409、SSRF/重定向、抓取失败/大小上限/超时、审计无敏感信息。 |

运行：

```bash
cd backend
python -m pytest tests/domains/test_system tests/domains/test_system_info_geoip.py tests/domains/test_system_services_host_confirm.py tests/domains/test_system_host_metrics.py tests/domains/test_network_interfaces.py tests/domains/test_network_routes.py tests/domains/test_network_dns.py tests/core/test_confirm_audit.py -q
```

## 15. 已知限制

- `host_ops` 与 `systemd` 真机路径仅在 Linux 下启用；自动化测试在 Windows 上以 monkeypatch `hostops` 覆盖命令构造与失败回滚，不涉及真实重启/改网卡。
- 非 Linux 平台 `system_routes` 为空、`dns.system_dns` 为空；数据库 GeoIP 演示种子仅用于演示（`is_demo=true`）；t34 起其后的兜底为随包分发的内置离线库（DB-IP Lite，`source="builtin"`，仅国家级）。
- 中文 / 国际化展示文案在前端；本域错误信息为中文并带结构化 `details` 供前端映射。

## 16. 主机实时运行状态与性能指标（t28）

### 16.1 端点与参数

`GET /api/v1/system/host/metrics`（`viewer+`，只读不写库、不写审计）：

| 参数 | 类型 | 默认 | 约束 | 说明 |
|---|---|---|---|---|
| `window_seconds` | int | `300` | `60..1800` | 历史序列窗口（秒）；超出返回 422（FastAPI 校验） |
| `top_n` | int | `5` | `1..20` | 返回的进程数（按 CPU、内存、RSS 降序，pid 升序兜底） |
| `include_processes` | bool | `true` | 严格布尔 | `false` 时清空 `processes`（`top=[]`、`total/running/collected_at=null`），并把 `capabilities.processes/process_username` 置 `false`，`limitations` 去掉进程相关项，`notes` 追加提示 |

### 16.2 响应结构

- `collected_at`（UTC ISO-8601 `Z`）、`sample_interval_seconds`（2.0）、`window_seconds`、`top_n`、`include_processes`。
- `host`: `{hostname, boot_time, uptime_seconds, os, kernel, arch, cpu_model, cpu_count}`。
- `cpu`: `{percent, per_core[], load_avg[1,5,15]|null, logical_cores}`；`percent`/`per_core` 来自相邻采样 CPU 时间差分，首采样/时钟回退为 `0.0`。
- `memory`: `{total, used, available, percent, swap_total, swap_used, swap_percent}`（字节）。
- `disks[]`（≤64）: `{device, mountpoint, fstype, total, used, free, percent}`。
- `disk_io`: `{read_bytes_per_sec, write_bytes_per_sec, read_iops, write_iops, read_bytes_total, write_bytes_total}`。
- `network`: `{interfaces:[{name, is_up, speed_mbps, bytes_sent_per_sec, bytes_recv_per_sec, packets_sent_per_sec, packets_recv_per_sec, err, drop, addresses[]}], total_sent_per_sec, total_recv_per_sec}`。
- `processes`: `{total, running, top:[{pid, name, username, cpu_percent, memory_percent, rss_bytes}], collected_at, refreshing}`。Windows 上进程枚举在单飞后台线程中按自适应间隔刷新（2s–60s），最新缓存合并进采样；`refreshing=true` 且 `top=[]` 时 `limitations` 标记 `进程指标暂不可用（首次采集进行中或权限不足）`。Linux 每次采样同步刷新。只返回 `pid/name/username/cpu_percent/memory_percent/rss_bytes`，绝不返回环境变量、命令行或密钥。
- `sensors`: `{temperatures:[{chip, label, current_c, high_c, critical_c}], fans:[{name, label, current_rpm, high_rpm}], battery:{percent, power_plugged, secsleft_seconds}|null}`。
- `capabilities`: `{psutil_available, psutil_version, cpu, cpu_per_core, load_avg, memory, swap, disks, disk_io, network, network_speed, processes, process_username, sensors_temperature, sensors_fans, sensors_battery, rates_available}`。
- `degraded`（`limitations` 非空即 true）、`limitations[]`、`notes[]`。
- `history[]`: 窗口内采样点 `{ts, cpu_percent, memory_percent, net_sent_bps, net_recv_bps, disk_read_bps, disk_write_bps, load_1}`（`ts_epoch` 仅内部使用，不输出）。

### 16.3 采样、缓冲与降级

- `HostMetricsSampler` 使用 `deque` 环形缓冲，最多 1024 点；2s 间隔约覆盖 34 分钟，大于最大查询窗口 1800s；`window_seconds` 按最新采样时间回看切片。
- 调度任务 `system.host_metrics` 每 2s 采样一次，通过 `scheduler.has_job` 防重复注册；`on_startup` 只注册任务、不做同步首采样；GET 请求在缓冲为空或最新采样超过 2s 时按需采样一次（1.5s 内复用缓存）。
- 速率类字段来自相邻采样计数器差除以时间间隔；无前值（首次采样、时钟回退、上次采集异常）时为 `0.0` 且 `capabilities.rates_available=false`，`notes` 说明原因；采集异常时重置前值，恢复后的首个采样同样 `rates_available=false`。
- 采集只通过 `psutil`；`psutil` 不可用或采集抛异常时仍返回 200（基础主机信息 + 全 `null`/空指标 + `degraded=true` + `limitations` 说明）。传感器缺失（平台不支持/权限不足）不会导致 5xx。
- 环境变量 `NDR_HOST_METRICS_SCHEDULER`（默认开启，`0/false/no/off` 关闭）：关闭后不注册任务、tick 与 `on_startup` 不采样；多 uvicorn worker 部署时只应让一个 worker 开启（或全部关闭，由 GET 按需采样，部署脚本按单 worker 运行）。

### 16.4 安全边界

- 只读端点：不写数据库、不写审计、不消耗确认令牌、不要求额外功能开关；不执行任何 shell 命令、不发起网络访问。
- 不暴露环境变量、进程命令行、密钥等敏感信息；仅输出进程 `pid/name/username/cpu_percent/memory_percent/rss_bytes`。

### 16.5 已知限制

- 自动化测试在 Windows 上用 Fake 采集器/假时钟覆盖确定性逻辑；真实 `psutil` 仅在当前 Windows 开发机做过冒烟验证（温度/风扇传感器为空并如实标记 `degraded`），Linux/openEuler 的 psutil 传感器与负载路径未在真机验证。
- Windows 上首次进程枚举约需数秒（异步缓存，首次响应可能 `processes.refreshing=true` 且 `top=[]`）。
- 多 worker 场景不做跨进程共享采样，每个 worker 独立内存缓冲；历史序列最多覆盖约 34 分钟（1024 点 × 2s）。

## 17. GeoIP 内置离线库与联网升级（t34，溯澜 NDR / Sulan NDR）

### 17.1 内置库与数据来源

- 文件：`backend/app/domains/system/data/geoip_builtin.csv.gz`（DB-IP IP to Country Lite **2026-12**，CC BY 4.0，署名 **IP Geolocation by DB-IP (https://db-ip.com)**）与 `data/geoip_countries.json`（250 个国家/地区代码的英文名、中文显示名与质心；质心由 Natural Earth 1:110m 最大多边形派生，当前 250 条均有数值型坐标）。来源、许可、SHA-256 与格式详见 `backend/app/domains/system/data/README.md`。
- 格式 `start_ip,end_ip,country_code`（无表头）：711,243 行 = IPv4 366,769 + IPv6 344,474；`ZZ` 共 18 行跳过，有效索引 **711,225** 条。版本常量 `BUILTIN_GEOIP_VERSION="2026-12"`。
- 懒加载：首次查询时解析并构建 IPv4 `array('I')` 区间二分索引与 IPv6 整数对区间二分索引；进程内缓存，不写入数据库。
- 精度边界：仅国家/地区级代码；`region/city/asn/as_org` 为 `null`；经纬度为国家级质心近似值，`country_name_zh` 是中文显示名补充。未分配/保留/私网及未收录区间未命中。
- 查询优先级：数据库 `geoip_records`（`manual`/`demo`，保留城市/ASN 等字段）> 在线升级数据集（`source="upgrade"`）> 内置库（`source="builtin"`）。响应字段加性扩展为 `{ip, matched, country_code, country_name, country_name_zh?, region, city, latitude, longitude, asn, as_org, cidr, is_demo, source}`：中文名只来自国家代码映射，未知代码缺省/`null`。静态 `geoip_places.json` 城市只供参考目录，不注入 IP 查询结果。

### 17.2 端点

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/system/geoip/status` | viewer+ | 200：`{builtin:{version,record_count,attribution,updated_at}, current:{version,record_count,source("upgrade"|"builtin"),source_id,source_name,updated_at,is_builtin,previous_available}, auto_update_enabled, interval_minutes, last_check_at, last_update_at, last_status, last_error, sources:[源对象...]}`。`last_status` 可为 `null`/`success`/`failed`/`rolled_back`。 |
| PUT | `/system/geoip/config` | admin | 请求体 `{auto_update_enabled? (StrictBool), interval_minutes? (StrictInt, 5–10080)}`，空请求体 422；200 返回 `{auto_update_enabled, interval_minutes}`。开启时通过 core scheduler 注册/更新任务 `system.geoip_auto_update`（间隔 `interval_minutes*60`，首延迟同为间隔），关闭即取消任务。审计 `system.geoip.config.update`（`resource_type="geoip_config"`，`detail.changes`）。 |
| GET | `/system/geoip/sources` | viewer+ | 200 `{items:[{id,name,url,format,enabled,verify_tls,sha256,is_default}], total}`。默认内置源 id=1：`DB-IP Lite 月度源`，URL 模板 `https://download.db-ip.com/free/dbip-country-lite-{yyyy}-{mm}.csv.gz`。 |
| POST | `/system/geoip/sources` | admin | 201。请求体 `{name (1–128), url (1–2048), format (auto|csv|json, 默认 auto), enabled (默认 true), verify_tls (默认 true), sha256? (64 位 hex, 可空)}`；未知字段/非法值 422；保存时经核心 `outbound.validate_outbound_url` 校验（默认要求 HTTPS，拒绝元数据/链路本地等；`file://`、userinfo 等 422）。审计 `system.geoip.source.create`。 |
| PATCH | `/system/geoip/sources/{source_id}` | admin | 200；可改 `name/url/format/enabled/verify_tls/sha256`；显式 `null` 对必填字段 422；`sha256: null` 或空串清空校验；空变更 422；404 不存在。默认源可改但 `is_default` 保持不变。审计 `system.geoip.source.update`（`detail:{fields, name}`）。 |
| DELETE | `/system/geoip/sources/{source_id}` | admin | 204；默认源不可删（409 `CONFLICT`，`details.reason="default_source"`）；不存在 404。审计 `system.geoip.source.delete`。 |
| POST | `/system/geoip/sources/{source_id}/test` | admin | 200 `{ok, record_count, format, message}`；仅下载并解析验证，不写入 `current`/`previous`、不改 `config` 的 `last_*` 状态、不轮换数据集；失败仍 200 且 `ok=false`。审计 `system.geoip.source.test`（outcome success/failed）。 |
| POST | `/system/geoip/upgrade` | admin | 可选请求体 `{source_id?}`（≥1）；同步执行一次升级。成功 200 `{ok:true, updated:true, version, record_count, source_id, message, duration_ms}`；下载/校验/解析失败仍 200 `{ok:false, updated:false, version(仍为当前生效版本), record_count, source_id, message, duration_ms}`，并记录 `last_status="failed"`、`last_error`。无可用源 400 `BAD_REQUEST`（`details.reason="no_sources"`）；显式指定已停用源 400（`reason="source_disabled"`）；source 不存在 404；参数非法 422。每次均写审计 `system.geoip.upgrade`（成功/失败、`detail.trigger="manual"`）。 |
| POST | `/system/geoip/rollback` | admin | 200；无上一版 409 `CONFLICT`（`details.reason="no_previous"`）。交换 `current`/`previous` 并原子生效，返回 `{ok:true, rolled_back:true, version, record_count, source_id, source_name, message, previous_available:true}`；`last_status="rolled_back"`。审计 `system.geoip.rollback`。 |

### 17.3 升级流程、安全与持久化

- 文件布局（不新增数据库表/模型）：`<data_dir>/geoip/config.json`（源列表、自动更新开关/间隔、`last_*` 状态）、`current/{data.csv.gz,meta.json}`（当前升级数据集与版本元数据）、`previous/`（上一版）；临时目录 `.staging-*`/`.rollback-*` 用于原子切换，失败时保留原 `current` 不切换。
- 下载：使用 Python `urllib` opener（禁用代理、**禁止重定向**、按 `verify_tls` 创建 SSL 上下文；User-Agent `sulan-ndr/1.0 (geoip-upgrade)`），单文件上限 30MB（同时检查 `Content-Length` 与流式累计字节），超时 30s；保存时与**发送时**均通过核心 `app.core.outbound.check_outbound_url` 逐地址校验（默认强制 HTTPS、拒绝回环/私网/链路本地/元数据/保留地址；仅当环境变量 `NDR_GEOIP_ALLOW_LOCAL` 为真时允许回环、`NDR_GEOIP_ALLOW_PRIVATE` 允许私网，用于隔离测试或受限内网源）。
- URL 模板：源 URL 可含 `{yyyy}`/`{mm}` 占位符，升级时先尝试当前 UTC 年月，失败（如 404）再回退到上一个月（跨年处理 1 月→上年 12 月）；两候选的下载/校验/解析错误汇总后写入失败消息；未含占位符则直接请求给定 URL。
- 校验与解析：可选 `sha256`（大小写不敏感，十六进制 64 位）先校验再解析；支持 `auto/csv/json`，自动识别 gzip 魔数（`.csv.gz` 解压上限 128MB）；CSV 支持 `start_ip/end_ip/country_code`（可带表头、别名列、`cidr` 两列形式）或 `cidr,country`；JSON 支持数组、`{records|data|items:[...]}` 包装（可带 `version`），记录可含 `start_ip/end_ip` 或 `cidr` + `country/country_code`；国家代码必须为 2 位字母，`ZZ` 跳过；区间按 IP 排序且**拒绝重叠**；最多 2,000,000 条；任何解析/校验失败都不替换现有生效库。
- 版本：JSON 包装中的 `version` 优先；否则从 URL 中 `dbip-country-lite-YYYY-MM` 推断（如 `2026-11`）；否则生成 `upgrade-<UTC 时间戳>`。
- 自动更新：默认 **关闭**（`auto_update_enabled=false`，`interval_minutes=1440`）；开启后由 core scheduler 任务 `system.geoip_auto_update` 定期调用 `auto_update_tick()`，无可选源或失败仅记录状态/错误（不抛出）；自动更新在无源或离线环境下不会外呼到公网（默认源已停用/无可用源时不发起请求）。`on_startup` 确保配置文件存在并按配置恢复调度。
- 读取性能：`current` 升/回滚后刷新进程内缓存；未变化时按 `(version, updated_at, record_count)` 复用解析结果；内置库首次加载约数秒，之后内存二分查询。

### 17.4 测试与已知限制

- 自动化测试全部使用本地回环 `ThreadingHTTPServer` mock（`backend/tests/domains/test_system/test_geoip_api.py`，通过 `conftest.py` 设置 `NDR_GEOIP_ALLOW_LOCAL=1`），**不访问公网**；`test_geoip_data.py` 覆盖内置库加载、解析器与错误路径。
- 未验证边界：自动化测试不断言真实公网 DB-IP 月度源的实际下载与内容变化（仅在开发期可人工可选验证源可达性）；内置库为国家级近似，无城市/ASN 精度；JSON/CSV 解析以内存构建索引，超大真实数据集（>2M 条）会被拒绝。

### 17.5 静态国家/城市参考目录（GeoIP 完整化）

- 数据文件：`data/geoip_countries.json` 的 250 个代码均含 `name`、`name_zh`、`latitude`、`longitude`；`data/geoip_places.json` 为 Natural Earth 1:10m 人口地物策展的主要城市子集（`adm0cap=1 or worldcity=1 or scalerank<=3 or top-3 by pop_max per country`），排除南极科考站与源字段冲突记录 `ne_id=1159149391` 后 849 条、225 国、199 个首都。25 国/地区暂无城市点（`AI,AQ,BL,BQ,BV,CC,CX,GG,HM,IO,JE,MF,MS,NF,NR,NU,PM,PN,SH,SX,TF,TK,UM,VG,WF`），合法返回空 `cities=[]`，不编造。
- 来源与许可证：Natural Earth Admin 0 Countries（质心）与 Populated Places（城市），公有领域；原始 1:10m GeoJSON 快照 SHA-256 `fd3fa867a320cbd5c5b6bb5bc550afeec2939fb2cef688e508007282a55ac42f`；中文名由产品既有显示映射补充（`XK` 科索沃）。详细字段、筛选、更新步骤与名称历史拼写说明见 `backend/app/domains/system/data/README.md`；DB-IP Lite 的 CC BY 4.0 署名仍保留。
- `GET /system/geoip/countries`（viewer+）：200 `{country_count:250, countries_with_zh:250, place_count:849, countries_with_places:225, countries_without_places:[...], attribution, countries:[{country_code, country_name, country_name_zh, latitude, longitude, cities:[{country_code, name, name_ascii, region, latitude, longitude, capital, population}]}]}`；国家按代码、城市按首都/人口/名称稳定排序。每次返回独立副本。只读，无数据库/审计写入，不走在线更新，不新增设置与权限。
- `GET /system/geoip/status` 的 `builtin.reference` 返回同一摘要（不含完整国家列表）；`GET /system/geoip/lookup` 的 `country_name_zh` 为加性字段（人工、升级、内置命中都补；`matched=false`/未知代码为空）。此为静态参考：**城市参考点不是 IP 城市定位**，不改变既有 `city/region/asn/as_org` 语义，不自动发现 IP 真正城市。前端国家/城市下拉可用该端点，空国家显示空态；后端本轮不改前端。
- 读取稳健性：`geoip_places.json` 逐条校验代码、字符串、有限且不越界的经纬度、非负整数人口、布尔语义与 `schema=1`；文件缺失/损坏/任一非法条目则整份城市参考置空（告警、摘要零城市、接口不 500），不生成部分/伪造点；国家区间查询按原逻辑继续。不是运行时上游实时数据，不在请求中联网。
- 测试：`test_geoip_reference.py` 6 项覆盖来源哈希/计数、结构/排序/冲突排除/无 `AQ`、缓存隔离、坏文件/缺文件、权限与查询中文名且不把参考城市写入 IP。改后内置库/API 36 项与参考 6 项实跑通过（开发机 Windows Python 3.14，`-B` 零 pyc）；未对其他地区/名称作官方现势性验证，坐标不是 IP 级实测位置。
- 开发机性能复测（Windows Python 3.14，`-B`，单进程串行非隔离基准，不代表 SLA）：同机改前 20,000 次内置 `_dataset_lookup`（4 个 IPv4/IPv6 地址循环）386.1 ms / 19.30 µs 每次，改后 395.6 ms / 19.78 µs 每次，查询同量级；首次加载内置库另有 4,719.6 ms（历史基线 5,148 ms，受系统负载影响）。`get_reference_catalog` 首次（含加载 849 城与国家/中文映射）14.18 ms，200 次热调用均值 2.966 ms；仅开发期测量，不是生产容量承诺。

## 18. 系统内离线升级（T75 部署侧能力 + T74 后端 API）

> 本节描述部署侧的「系统内离线升级」：管理员在 Web 端把发布 ZIP 交给受控的 root 助手，由助手校验、排队并调用 `install.sh upgrade`；不要求人工 SSH。后端上传/状态/审计 API 已在 §18.7 落地，前端页面由 T74 交付，本节的助手、作业文件格式、systemd 单元与安装器行为为部署侧契约。

### 18.1 组件与文件布局

- 助手：`deploy/offline_upgrade_helper.py`（纯 Python 3.11 标准库，随发布包分发并复制到 `<install_home>/deploy/offline_upgrade_helper.py`，root:root、755）。
- systemd 单元模板：`deploy/systemd/sulan-ndr-offline-upgrade.path.in`、`deploy/systemd/sulan-ndr-offline-upgrade.service.in`；安装时用 `@INSTALL_DIR@`/`@PYTHON@` 渲染到 `/etc/systemd/system/`。
  - `sulan-ndr-offline-upgrade.path`：`ConditionPathExists=@INSTALL_DIR@/deploy/offline_upgrade_helper.py`、`ConditionPathIsDirectory=@INSTALL_DIR@/upgrade/queue`；`PathChanged=@INSTALL_DIR@/upgrade/queue`，触发配套 service；`WantedBy=multi-user.target`；安装后 `systemctl enable --now sulan-ndr-offline-upgrade.path`。
  - `sulan-ndr-offline-upgrade.service`：`Type=oneshot`、`User=root`、`Group=root`、`ExecStart=@PYTHON@ -B @INSTALL_DIR@/deploy/offline_upgrade_helper.py`、`Environment=PYTHONDONTWRITEBYTECODE=1`、`UMask=0027`、`PrivateTmp=true`、`TimeoutStartSec=3600`、`NoNewPrivileges=false`（仅用于 root 调受控 `install.sh upgrade`，不改变主服务安全属性）。
- 目录（`<install_home>/upgrade/`，native 模式安装时创建，750，属主 `ndr:ndr`）：`jobs/`（作业 JSON）、`queue/`（`*.trigger`）、`files/<job_id>/`（暂存的发布 ZIP）、`status/<job_id>.json`（状态）、`logs/<job_id>.log`（日志）。未安装该能力时目录仍建立但不启用 path 单元。
- `ndr.env` 增加 `NDR_INSTALL_HOME=<install_home>` 供上层服务定位作业目录；助手**绝不**从环境变量推导安装目录或安装脚本，只从自身路径（必须位于 `<home>/deploy/`）推导，避免越权。

### 18.2 安装、升级、卸载与旧包兼容

- 安装/升级：`install.sh` 的 `install_offline_upgrade_assets` 在发布源含助手时复制助手到安装目录与 release 的 `deploy/`（755、root:root），渲染并启用两个单元（`daemon-reload` + `enable --now sulan-ndr-offline-upgrade.path`）；渲染或启用失败仅告警不阻断主流程。
- 旧发布包兼容：发布源缺少助手时告警 `发布源未包含离线升级助手 deploy/offline_upgrade_helper.py（旧发布包兼容）：跳过系统内离线升级能力安装` 并正常完成安装；不写单元、不启用 path；缺模板时同样告警跳过监听。
- 卸载：`install.sh uninstall` 停用并删除两个 offline 单元（含 `systemctl disable --now`）、删除队列 trigger，并做 `daemon-reload`；已有单元和 trigger 清理后不残留。

### 18.3 作业与触发格式

- 作业文件：`upgrade/jobs/<job_id>.json`。`job_id` 必须匹配 `^upg-[0-9]{8}-[0-9]{6}-[0-9a-f]{12}$`；字段：`schema=1`、`job_id`、`filename`（`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.zip$`）、`zip_sha256`（64 位十六进制）、`sha256_source`（`text|file|null`）、`zip_path`（必须等于 `<home>/upgrade/files/<job_id>/<filename>`）、可选 `target_version`/`target_build`/`target_edition`/`current_version`/`current_build`。
- 触发：在 `upgrade/queue/` 写入 <job_id>.trigger（内容可为空），path 单元触发 service；助手获取锁后按顺序处理队列中全部 `.trigger`（符号链接 trigger 直接删除不跟随），处理完在 `finally` 中删除 trigger 与 `files/<job_id>` 暂存目录。
- 串行：POSIX `flock` / Windows `msvcrt` 锁，并发作业串行执行；助手需 root（POSIX `geteuid()==0`，否则退出 1）。
- 注意：助手只接受由部署侧/后端写入的作业文件；作业目录与状态目录权限、属主由安装器保障，接收上传的接口由 T74 负责鉴权与审计。
- 注意：助手只接受由部署侧/后端写入的作业文件；作业目录与状态目录权限、属主由安装器保障，接收上传的接口由后端 API（§18.7）负责鉴权与审计。

### 18.4 校验与执行流程

1. 读取作业 JSON 并校验 schema/路径/ID/文件名；拒绝越界路径、非本机暂存目录等。
2. 流式校验 ZIP 的 SHA-256 与 `zip_sha256` 一致。
3. ZIP 静态校验：拒绝符号链接、特殊文件条目、绝对路径、`..`、多个顶层目录、重复条目、加密条目、压缩异常；限制条目数（20,000）、暂存 ZIP 大小（512 MiB）与解压总大小（1 GiB）。
4. 包内容校验：顶层必须为单一目录，包含 `RELEASE.json`、`VERSION`、`LICENSE`、`install.sh`、`backend/app/main.py`、`frontend/dist/index.html`；`RELEASE.json` 必须 `product="Sulan NDR"`、`package_format="1"`、`license="MPL-2.0"`，`version`/`build`/`edition`/`arch` 合法；`VERSION` 与 `RELEASE.json.version` 一致；若作业声明 `target_version/target_build/target_edition` 必须匹配；`arch` 必须为 `all` 或本机架构且包内 `deploy/wheelhouse/<arch>/*.whl` 存在并通过 Python 3.11/本机架构文件名校验（`wheelhouse_arches` 若存在必须包含本机架构或 `all`）。
5. 运行 `<home>/install.sh upgrade --bundle <staged_zip> --yes`（参数数组、不经 shell；清理敏感环境变量；不读取用户口令）。成功后校验 `install.json` 的 version/build 与目标一致 → `succeeded`。
6. 失败分类：`install.sh` 返回非 0 且日志出现回滚信号（`开始回滚`/`回滚成功`/`回滚到旧版本`/`旧版本仍未通过`/`已恢复`）且 `install.json` 版本/构建回到旧值、返回码非 5，或返回码 1 且存在回滚信号 → `rolled_back`；返回码 5 视为回滚未成功 → `failed` 并提示；其余 → `failed`（`error` 带 `HELPER_ERROR: <类名>` 仅未知异常）。

### 18.5 状态、日志与脱敏

- 状态文件 `upgrade/status/<job_id>.json`：原子写入、0640、属主为安装 manifest 用户；字段 `schema=1`、`job_id`、`status`（`validating|upgrading|restarting|succeeded|rolled_back|failed`）、`progress`、`stage`、`message`、`error`、`started_at/updated_at/finished_at`、`from_version/from_build/to_version/to_build`、`backup_name`、`exit_code`、`log_tail`。
- 日志 `upgrade/logs/<job_id>.log`；终端可见状态中的 `message`/`error`/`log_tail` 均先脱敏（`Bearer`、URL userinfo、`password/token/secret/api_key/authorization/ws_ticket/confirm_token` 等键值）；`log_tail` 上限 50 行且不超过 8 KiB。

### 18.6 测试与已知限制

- 自测 `deploy/tests/verify_offline_upgrade.py --helper <path>`（标准库 Python，Windows 用 Git bash 夹具；覆盖成功状态机/校验拒绝/回滚/失败分类/脱敏/超长行/并发串行等，当前 109 条断言）；部署验证 `verify_deploy.sh` 第 18 节：安装产物/单元/权限/仅标准库/自测/卸载清理/旧包兼容（不依赖真实 systemd，使用 mock+sysroot）。
- 未验证边界：真实 systemd `.path` 触发与真实 root 助手在 Linux 主机的端到端离线升级（当前以 mock/sysroot 与夹具验证；实机升级仍走 SSH/本地 `install.sh upgrade` 路径）；Windows symlink ZIP 拒绝用例受平台权限限制。

### 18.7 后端 API（T74，`app/domains/system/offline_upgrade.py` + `system/router.py`）

完整字段、校验顺序与错误码见 `docs/API.md` §17.9、§1.4、§21.3；本节记录实现位置与部署侧对接要点。

- 端点：`GET /api/v1/system/upgrade/offline/status`（viewer+）、`POST /api/v1/system/upgrade/offline`（admin + `X-Confirm-Token`，action=`system.offline_upgrade`，target=`system`，multipart `file` + 可选 `sha256` 文本/`sha256_file` 文件，202）、`GET /api/v1/system/upgrade/offline/jobs`（admin，分页摘要，无 `log_tail`）、`GET /api/v1/system/upgrade/offline/jobs/{job_id}`（admin，合并作业与状态详情）。`GET /api/v1/system/info` 的 `features.offline_upgrade` 返回能力布尔值；确认令牌签发 `POST /api/v1/system/confirmations` 接受 `action=system.offline_upgrade`。
- 安装目录：`NDR_INSTALL_HOME`（`app/core/config.py`，默认 `/opt/sulan-ndr`）决定 `<install_home>`；本 API 不新增数据库表，只在 `<install_home>/upgrade/` 读写 `jobs/`、`queue/`、`files/`；状态/日志来自 T75 助手的 `status/<job_id>.json`、`logs/<job_id>.log`。
- 能力判定：`not_linux` → `not_installed`（缺少 `install.json`）→ `deployment=docker` 时 `helper_not_installed`（指引 `ndrctl upgrade --bundle <离线包>`）→ `layout_invalid`（`upgrade/` 或子目录为符号链接/非目录）→ 缺少 `deploy/offline_upgrade_helper.py` 为 `helper_not_installed` → systemd `sulan-ndr-offline-upgrade.path` 未激活为 `helper_inactive` → `supported:true`；不可用时不模拟升级、不伪造状态。
- 作业 JSON 兼容 T75 助手：`schema=1`、`job_id`（`^upg-[0-9]{8}-[0-9]{6}-[0-9a-f]{12}$`）、安全文件名（不合法回退 `upgrade-<job_id 后 12 位>.zip`）、`zip_path=<home>/upgrade/files/<job_id>/<filename>`、`zip_sha256`、`sha256_source=text|file`、`requested_by`、`requested_at`、`current_version/current_build`、`target_version/target_build/target_edition`，并增量写 `target_arch`（助手忽略未知键）。记录成功后原子写 `jobs/<job_id>.json` 与 `queue/<job_id>.trigger`；提交失败清理暂存目录、作业文件与 trigger。
- 校验：确认令牌 → 能力 → 活跃作业互斥（409 `UPGRADE_IN_PROGRESS`）→ SHA256 文本/文件（≥1 来源；支持 64 位十六进制或匹配当前文件名的 `SHA256SUMS` 条目；≤256 KiB）→ 流式上传（≤512 MiB、暂存独占、临时文件原子改名、边写边哈希）→ ZIP/发布包校验（与 §18.4 相同规则：单顶层、路径安全、无符号链接/加密/特殊条目、必需文件、`RELEASE.json` 产品/格式/许可/版本/架构/edition、本机架构 wheelhouse、条目/解压上限）→ 拒绝版本降级/同版本旧 build（422 `VERSION_TOO_OLD`）。
- 状态：无状态文件时为 `queued`（`progress=0`，`message=等待升级助手处理`，`active=true, terminal=false`）；助手写入 `validating|upgrading|restarting|succeeded|rolled_back|failed` 后合并返回 `job_id,status,stage,progress,message,error,active,terminal,created_at,updated_at,finished_at,filename,zip_sha256,target{version,build,arch,edition},current{version,build},backup_name,exit_code,log_tail`；`error` 脱敏并截断 2000 字符，`log_tail` 逐行脱敏后保留末 50 行且 ≤8192 字节；未知/非法 `job_id` 返回 404 `NOT_FOUND`。
- 审计：提交写 `system.offline_upgrade.submit`（成功 `success@202`、校验/业务失败 `failed@错误码`、令牌/能力/活跃拒绝 `denied`；`detail` 含 job_id/filename/sha256/target_version/target_build/reason，不含令牌/密码）；调度器周期任务 `system.offline_upgrade_observer`（3 秒）读取终态，用 `jobs/.audited-<job_id>`（`O_CREAT|O_EXCL`）保证每个作业恰好一次写 `system.offline_upgrade.completed`（success@200）或 `system.offline_upgrade.failed`（failure@500，覆盖 failed/rolled_back），`actor_type=system`、`resource_type=offline_upgrade_job`；审计失败/重启不丢不重。
- 测试：`backend/tests/domains/test_system_offline_upgrade.py`（16 项，临时目录 + 临时 `NDR_INSTALL_HOME`，覆盖能力原因、权限、确认令牌、SHA 来源/限制、ZIP 与发布包校验、版本策略、活跃互斥、分页/详情/脱敏/日志截断、observer 恰好一次与失败重试）；运行：`cd src/backend && PYTHONDONTWRITEBYTECODE=1 python -B -m pytest tests/domains/test_system_offline_upgrade.py -q`。

### 18.8 在线自动升级（t2，`app/domains/system/online_upgrade.py`）

在管理员确认下从 Gitee Releases 检查并拉取正式发布包，验证 Ed25519 分离签名、清单与 ZIP 完整性后，复用 18.3–18.5 的 `upgrade/files|jobs|queue` 目录、作业 JSON、触发文件与 root 助手执行链路；不新增数据库表，检查结果仅进程内缓存（按 `<install_home>` 隔离，更新源变化即失效）。

**端点**（契约见 `docs/API.md` §17.10）：
- `GET /api/v1/system/upgrade/online/status`（viewer+）：只读、不访问网络、不写审计；返回 `available/reason/guidance/current/source/signature/update_available/latest/last_check/active_job/limits/deployment`。`features.online_upgrade` 等于 `available`。
- `POST /api/v1/system/upgrade/online/check`（admin）：实时检查 Releases（不下载 ZIP），缓存并返回 `{ok,checked_at,reason,message,current,source,signature,update_available,latest}`；签名/清单/架构/抓取失败以 HTTP 200 + `ok=false` 返回；仅更新源非法/SSRF 配置 422 `VALIDATION_ERROR`。写审计 `system.online_upgrade.check`（`resource_type=online_upgrade`）。
- `POST /api/v1/system/upgrade/online/upgrade`（admin + `X-Confirm-Token`，action=`system.online_upgrade`、target=`system`）：实时复查后流式下载所选架构 ZIP 并完成全部校验后入队，返回 202 `{job_id,status:"queued",origin:"online",package:{filename,sha256,version,build,arch,edition},current}`；进度与终态复用 `GET /api/v1/system/upgrade/offline/jobs/{job_id}`。写审计 `system.online_upgrade.submit`（`resource_type=offline_upgrade_job`，`resource_id=job_id`，`detail` 不含令牌）。

**后台定时检查**：`on_startup` 在 `auto_check_enabled()` 为真时注册 scheduler 任务 `online_upgrade_auto_check`（`auto_check_tick`），仅刷新在线升级检查缓存，以便前端 `GET /system/upgrade/online/status` 及时显示可用新版本，绝不自动下载或安装。环境变量 `NDR_ONLINE_UPGRADE_AUTO_CHECK`（默认开启）、`NDR_ONLINE_UPGRADE_CHECK_INTERVAL_SECONDS`（默认 21600，夹取 300..604800）、`NDR_ONLINE_UPGRADE_CHECK_INITIAL_DELAY_SECONDS`（默认 20，夹取 1..604800）。检查失败/异常保留旧缓存且不抛出（返回 `{ok:false,reason:"auto_check_failed"}`）。测试见 `backend/tests/core/test_perf_improvements.py`。

**更新源与出站安全**：默认 `https://gitee.com/api/v5/repos/mq5ip/sulan-ndr/releases/latest`（仓库 `mq5ip/sulan-ndr`）；环境变量 `NDR_ONLINE_UPGRADE_URL` 仅用于测试/镜像覆盖。每次抓取（含每一跳重定向，最多 3 跳）都经 `core.outbound.check_outbound_url(..., require_https=True, allow_local=False, allow_private=False)` 校验：拒绝 HTTP、回环、私网、链路本地/元数据地址与非 HTTPS 重定向；`urllib` 显式禁用环境代理（`ProxyHandler({})`）与自动重定向，手动逐跳复验。上限：Release API 响应 512 KiB、清单 128 KiB、签名 4 KiB、ZIP 512 MiB、资产 ≤8、单请求超时 20s、总下载期限 900s。

**发布清单与签名**：Release 资产必须同时含 `update-manifest.json`、`update-manifest.json.sig` 与所选架构 ZIP。签名算法 Ed25519，覆盖清单**精确字节**；先验签、后解析清单（未通过验签的清单绝不参与决策）。`.sig` 接受原始 64 字节（可带末尾 LF/CRLF）、标准 base64 文本或 128 位十六进制。清单为严格 JSON（拒绝重复键/NaN），字段 `schema=1`、`product="Sulan NDR"`、`version`、`build`、`edition="release"`、`assets:[{name,arch∈{all,x86_64,aarch64},sha256(64 位小写 hex),size>0}]`（≤8 个，名称 `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.zip$`）。下载的 ZIP 必须匹配清单 SHA-256/大小/版本/build/架构/`edition=release`/产品名，并复用 `offline_upgrade.validate_zip_package` 与版本不降级策略；校验失败清理临时文件、作业目录与作业 JSON/trigger，不留半成品。活跃作业（`upgrade_in_progress`）或并发在线提交锁（`online_upgrade_in_progress`）返回 409 `UPGRADE_IN_PROGRESS`；已是最新 409 `CONFLICT`（`already_latest`）；降级 422 `VERSION_TOO_OLD`（`version_downgrade`/`build_downgrade`）。确认令牌在进入校验时即单次消费。

**受信公钥与用户步骤**：公钥文件位于 `src/backend/app/domains/system/trusted_release_key.pub`（运行时 `app/domains/system/trusted_release_key.pub`）。仓库与发布包不包含任何私钥；该文件须由用户/发布方在本地生成并写入（支持 PEM Ed25519 SubjectPublicKeyInfo、64 位 hex、原始 32 字节 base64；`#` 注释与空行忽略；≤8192 字节）。缺失或非法时 fail-closed：`available=false`、`reason=public_key_unavailable`、`features.online_upgrade=false`，不发起网络请求。
1. 在用户自己的可信机器生成密钥对（示例：`openssl genpkey -algorithm ED25519 -out ed25519_private.pem`，再 `openssl pkey -in ed25519_private.pem -pubout -out trusted_release_key.pub`；或使用 `cryptography` 生成并把公钥写为 PEM/base64/hex）。
2. 仅把**公钥**写入 `trusted_release_key.pub`，重启后端；`GET /api/v1/system/upgrade/online/status` 的 `available=true` 且 `signature.key_configured=true` 即生效。私钥离线保管，不入库、不入发布包、不通过对话传递。
3. 发布时对 `update-manifest.json` 精确字节用同一私钥签名（如 `openssl pkeyutl -sign -inkey ed25519_private.pem -rawin -in update-manifest.json -out update-manifest.json.sig`），把清单、`.sig` 与发布 ZIP 上传为 Gitee Release 资产。

**测试**：`backend/tests/domains/test_system_online_upgrade.py`（45 项，临时 Ed25519 密钥 + 注入假 HTTP，不联网；运行：`cd src/backend && PYTHONDONTWRITEBYTECODE=1 python -B -m pytest tests/domains/test_system_online_upgrade.py -q`）。

**未验证边界**：测试不访问真实 Gitee/公网，未覆盖真实 Release 资产探测；内置受信公钥需用户按上述步骤提供后方可启用；真实 systemd `.path` 触发与 root 助手执行在线升级的端到端链路未在本机实跑（复用 18.x 离线链路）。

### 18.9 升级前备份排除 PCAP 与备份保留策略（t2，部署侧）

升级/恢复前的自动备份不再重复打包体积最大的 `data/pcap`，并由 `backup.py prune` 统一按类别数量、最大年龄与总量清理旧备份；旧全量包仍可整目录恢复。

- **create**：`deploy/backup.py create` 默认跳过 `data/pcap`（保留其以外全部 `data/` 顶层项与 SQLite 在线快照、`certs/`）；`--include-pcap` 才打包 PCAP。manifest 保留原字段并新增 `excluded_pcap`（bool）、`pcap_included`（bool）、`pcap_present`（打包时磁盘上是否存在 PCAP 目录）、`excluded`（默认 `["data/pcap"]`，全量包为 `[]`）。归档先写 `<out>.tmp` 再 `os.replace`，gzip level 6。
- **inspect**：输出新增 `excluded_pcap`、`pcap_included`、`has_pcap`（归档成员中是否存在 `data/pcap` 或其下文件）、`restore_mode`（`excluded_pcap=true` → `merge`，否则 `replace`）；旧包无这些字段时按 `excluded_pcap=false`（全量包）解释。`ok` 仍只要求归档含 `data/` 条目。
- **install.sh**：新增 `--include-pcap`（仅 `backup` 子命令生效，默认 0）。`backup_create <out> [label] [version] [build] [include_pcap=0]` 仅在 `include_pcap=1` 时向 `backup.py create` 传 `--include-pcap`；`upgrade` 的 `pre_upgrade_*` 与 `restore` 的 `pre_restore_*` 不传该参，始终排除 PCAP。升级前备份失败仍中止升级并重启旧服务（退出码 1）；`upgrade_rollback` 只恢复 `data/ndr.db`，不整目录替换，PCAP 不受影响。
- **restore 合并语义**：`inspect` 通过后按归档内 `manifest.json` 的 `excluded_pcap` 选择模式。旧全量包（含 PCAP，或 manifest 无该字段）→ 与旧行为一致，整目录替换 `data/`、`certs/`。`excluded_pcap=true` 的新包 → 合并恢复：先把旧 `data/` 顶层中归档未包含的项（如 `data/pcap`）移入新数据目录，再覆盖归档内项；归档带 `data/ndr.db` 时旧 `ndr.db-wal/-shm/-journal` 不并入（随旧目录回滚）。恢复后健康/版本检查失败时，先把从旧目录移出的未入包项移回旧目录，再整体还原旧 `data/`、`certs/` 并重启，回滚不丢 PCAP；仍不健康退出码 5。`restore --latest` 语义不变。
- **prune**：`python3 deploy/backup.py prune --dir <backups> [--keep-upgrade 3] [--keep-manual 5] [--keep-restore 2] [--max-age-days 30] [--max-total-mb 5120] [--protect FILE ...] [--dry-run]`。只识别 `pre_upgrade_*.tar.gz`、`backup_*.tar.gz`、`pre_restore_*.tar.gz` 三类本工具备份，其它文件与符号链接不删（进 `skipped`）。按 mtime 新→旧排序：① 超过 `--max-age-days`；② 每类别非保护项超过保留数；③ 非保护项总量超过 `--max-total-mb`（从最旧开始删）→ 删除。**永久保护**：全局最新一份受管备份、最新一份 `pre_restore_*`、所有 `--protect` 指定路径；受保护项不占数量配额，若仅剩受保护项仍超总量则保留并令 `within_limit=false`。输出 JSON：`ok/dir/dry_run/deleted/kept/skipped/total_bytes/freed_bytes/within_limit/policy`；目录不存在或为空返回 `ok=true`。`--keep-* 0` 表示该类别只留保护项，负值不按数量限制；`--max-age-days 0` / `--max-total-mb 0` 关闭该维度。
- **调用点**：`deploy/lib/common.sh` 的 `prune_backups <dir> <backup.py> [protect...]` 委托 `backup.py prune`（传 `--protect`），失败只 `log_warn` 返回 0，不影响主流程。`install.sh` 在 `cmd_backup` 成功后（保护新建备份）、`upgrade_success`（保护 `pre_upgrade_*` 回滚点）、`cmd_restore` 成功后（保护 `pre_restore_*` 安全备份与所用归档）调用。
- **测试**：`src/deploy/tests/test_backup.py`（pytest，纯标准库 + 临时目录；覆盖默认排除/`--include-pcap`、manifest 与 `inspect` 标记、旧包无字段兼容、prune 空目录/不存在目录/非本工具文件不动/数量/年龄/总量/保护最新与最新 `pre_restore_*`/`--protect`/`--dry-run`）。运行：`python -B -m pytest -c src/backend/pytest.ini src/deploy/tests/test_backup.py -q -p no:warnings`。
- **未验证边界**：自动化测试为临时目录合成归档；真实 Linux 主机 systemd/root 下的升级/恢复未在本机实跑（沿用既有 mock/sysroot 验证口径）。

### 18.10 升级耗时优化：并行准备、快速压缩与依赖快速路径

- **升级前并行准备**：`install.sh do_upgrade` 先复制旧 env/state 并在后台启动 `backup_create "$backup_file" "pre-upgrade" "$OLD_VERSION" "$OLD_BUILD" &`，前台执行 `prepare_release`（docker 模式随后 `docker_build_or_load`），最后 `wait "$backup_pid"`。两阶段都成功后才 `stop_service_native`，使大多数耗时的备份/解包/建 venv 发生在旧服务在线期间；任一失败会清理新发布目录与临时副本并退出，旧服务保持运行。
- **失败语义**：备份失败日志为 `升级前备份失败，已中止升级；旧服务未停止、旧版本与数据未改动（备份: ...）`；准备工作失败而未停服同样直接退出；仅停服后的迁移、切换、启动、健康检查失败才走 `upgrade_rollback`。成功时仍输出 helper 解析所需的 `升级前备份已创建: <backup_file>`。
- **gzip 级别**：`backup.py create --compresslevel N` 支持 1–9（默认 6，越界返回 2 且不落盘），manifest 与 JSON 结果记录 `compresslevel`；`backup_create` 通过 `create --help` 探测兼容性，仅对未包含 PCAP 的 pre-upgrade 备份追加 `--compresslevel 1`，手动备份仍默认 6。
- **升级跳过依赖安装**：新增 `system_deps_ready`（检查 python3/gcc/openssl/tar/curl 命令、`python3 -m pip --version` 与 Python.h）；`do_upgrade` 调用 `install_dependencies upgrade`，当 `system_deps_ready` 为真时跳过 dnf/yum；全新安装保持原调用行为。
- **前端文案**：`UpgradePage.tsx` 的升级流程、影响说明已同步为“旧服务在线并行备份与准备 → 短停切换/迁移/重启 → 健康检查/回滚”。
- **测试**：`src/deploy/tests/test_backup.py` 38 项覆盖压缩级别记录/校验、安装脚本并行顺序（backup_start < prepare < wait_backup < stop_old）、`install_dependencies upgrade`、`system_deps_ready` 与 `--compresslevel 1` 探测；未验证边界：未在本机运行完整 `verify_deploy.sh` 升级场景或真实 systemd 主机升级，真实耗时收益需目标主机实测。
