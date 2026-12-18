# intel 威胁情报、IOC 与沙箱域

> 域代码：`backend/app/domains/intel/` ｜ 路由前缀：`/api/v1/intel` ｜ 模型：`Ioc`、`IntelProvider`、`IntelCache`、`IntelQuery`、`SandboxSubmission`、`IocSource`（`backend/app/models/intel.py`）｜ 测试：`backend/tests/intel/`、`backend/tests/domains/test_intel_*.py` ｜ 契约：`docs/API.md` §7、本文件、`docs/CONTRACT_CHANGES.md`

本域提供五类能力：①本地 IOC 库（手工 CRUD、CSV/JSON/TXT 批量导入导出、过滤/统计/批量操作）；②情报查询与 Provider 适配器（本地 IOC + 微步 ThreatBook / AlienVault OTX / abuse.ch / 通用 HTTP JSON，带缓存、限速、降级与查询审计）；③IOC 实时匹配（事件驱动的 flow/DNS/TLS/文件命中并产生统一 Alert）；④沙箱适配（本地静态分析 / 演示模拟 / 可选远程 API；本服务不执行样本，`remote_api` 仅元数据协议，能力与许可边界见 [SANDBOX_REMOTE_RESEARCH.md](../SANDBOX_REMOTE_RESEARCH.md)）；⑤IOC 批量订阅源（t79：周期性拉取公开封禁列表入库，与管理 API/调度/只读探测）。

## 1. 模块结构

| 文件 | 职责 |
|---|---|
| `intel/normalize.py` | IOC 类型与校验归一：`IOC_TYPES=("ip","domain","url","md5","sha1","sha256","ja3","email")`、`HASH_TYPES`、`THREAT_LEVELS`、`TLP_LEVELS`；`normalize_ioc`（IP 压缩、域名小写去尾点、URL 小写 scheme/host 去默认端口且仅 http/https、哈希小写、JA3 小写、email 小写）、`infer_ioc_type`（导入/查询自动推断）、`IocValidationError`。 |
| `intel/ioc_service.py` | IOC CRUD、过滤分页、批量启停/删除、导入（csv/json/txt，2MB/20000 条上限，逐行错误报告，`skip/upsert`，`dry_run` 回滚）、导出（csv/json，≤50000 行，附件头，审计）、统计；`source="feed"` 与系统来源同样受唯一 `(ioc_type, normalized_value)` 约束。 |
| `intel/providers.py` | Provider 配置 CRUD（api_key 掩码 `***`、`has_api_key`、留空不变/`""` 清除、config 敏感头掩码）、连通性探测 `/test`、`http_request` 统一外发 seam（`httpx.Client`）、每 Provider 进程内限速、`query_provider` 分发到 threatbook/otx/abuse_ch/generic 并归一 `{verdict,score,threat_type,description,tags,raw}`（`raw` ≤32KB）。 |
| `intel/lookup.py` | `lookup_indicator`：本地 IOC 必查（命中则 `hit_count+1`/`last_hit_at`，支持域名父后缀匹配），随后所有 enabled Provider（先缓存后实时，限速/超时/异常降级），汇总 verdict/score、写 `intel_queries` 与审计；`list_queries`；`cleanup_cache_job`（清理过期缓存与 180 天前查询记录）。 |
| `intel/matcher.py` | IOC 实时匹配：`match_flow/match_dns/match_tls/match_file` 与事件订阅（`flow.created`、`dns.created`/`dns_record.created`、`tls.created`/`tls_session.created`、`file.recovered`/`recovered_file.created`），命中产生 `source="intel"` 的 Alert；注册 `intel.cache_cleanup` 调度。 |
| `intel/sandbox.py` | 沙箱引擎：`local_static`（哈希/文件类型/熵/字符串/内嵌 IOC/PE/ELF/脚本启发式/AV 特征交叉，绝不执行）、`simulated`（标注 `is_simulated=true` 的确定性演示报告；正式版 `NDR_EDITION=release` 禁用）、`remote_api`（经环境变量配置，仅上传元数据）；提交缓存（同 sha256+engine+file 的 completed 结果，默认 TTL 3600s，可 `force`）、提交记录与列表、恶意/可疑告警。 |
| `intel/feed.py` | t79 IOC 批量订阅源：3 个内置公开源、生产/标准环境幂等播种与门控、出站拉取（`core.outbound` 校验、禁重定向、流式 16MiB、超时 20–30s、ETag/Last-Modified/304）、解析（lines/hosts/ips/domains/urls、归一/去重/限额/跳过标准测试病毒串）、单事务原子 upsert（仅本源拥有的 IOC、冲突保留、成功且非空才停用）、只读探测、并发锁、`sync_all_sources`、调度任务 `intel.ioc_feed_sync`。 |
| `intel/router.py` | 全部 `/intel` 路由（IOC、lookup、queries、providers、sandbox、ioc-sources）与 `on_startup(app)`（安装 matcher 钩子 + feed 播种/调度）。 |
| `intel/__init__.py` | 导出常量、归一函数、`router`、`on_startup`、子模块。 |

## 2. 权限与通用约定

- 角色：`viewer < analyst < admin`。所有读取（IOC 列表/详情/导出、stats、queries、providers 列表、沙箱列表/详情、ioc-sources 列表/详情）为 `viewer+`；IOC 写/导入/批量/删除、`lookup`、沙箱提交为 `analyst+`；Provider 与 IOC 订阅源的创建/修改/删除/测试/同步为 `admin`。未登录 401，越权 403。
- 错误体 `{error:{code,message,details,request_id}}`；时间一律 UTC ISO-8601 `Z`；分页 `{items,total,page,page_size,pages}`。
- 响应绝不回显凭据：Provider `api_key` 仅 `***` 或 `null` + `has_api_key`；`config` 中敏感头（authorization/api_key/apikey/token/secret/cookie/password）掩码为 `***`，更新时传回 `***` 表示保留旧值。
- 审计动作：`intel.ioc.{create,update,delete,import,export,batch}`、`intel.lookup`、`intel.provider.{create,update,delete,test}`、`intel.sandbox.submit`、`intel.ioc_source.{create,update,delete,test,sync}`；系统/调度触发的同步以 `actor_type=system` 记录。
- 沙箱安全红线：本服务自身不启动、不执行样本，也不向远端上传样本字节；`local_static` 仅做只读字节静态解析（不落盘原始样本）；`remote_api` 仅发送哈希/文件名的 JSON 元数据，不能表述为本地动态执行；演示报告必须带 `is_simulated=true` 与明显限制说明。`is_simulated=false` 仅表示非模拟，不是动态执行凭证。

## 3. 数据模型

- `iocs`：`(ioc_type, normalized_value)` 唯一；字段含 `value`（原始）、`threat_type`、`threat_level`、`confidence`、`source`（manual/threatbook/otx/urlhaus/abuse_ch/import/feed…）、`source_ref`、`description`、`tags`、`tlp`、`first_seen`、`last_seen`、`expires_at`、`is_active`、`hit_count`、`last_hit_at`、`created_by`、`created_at/updated_at`。
- `intel_providers` / `intel_cache` / `intel_queries`：Provider 配置；缓存唯一 `(provider, indicator_type, indicator)` 带 `expires_at`；查询历史记录 `provider/indicator/indicator_type/user_id/status/request_id/error/duration_ms`。
- `sandbox_submissions`：提交记录与报告/时间线/网络指标（`report`、`timeline`、`network_indicators` 为 JSON 大字段）。
- `ioc_sources`（t79，见 §8）：内置/自定义订阅源配置、同步状态与缓存协商头。

### 3.1 `ioc_sources` 字段（t79）

| 字段 | 类型/说明 |
|---|---|
| `id` | 主键 |
| `builtin_key` | String(64)，可空且唯一；内置源稳定标识，自定义源恒为 NULL |
| `name` / `kind` | 名称（≤128）；`builtin` 或 `custom` |
| `url` / `format` | 订阅地址（≤1024，http/https）；`lines|hosts|ips|domains|urls` |
| `enabled` / `auto_sync` / `interval_minutes` | 是否启用；是否参与自动调度；调度间隔 5–10080 分钟（默认 360） |
| `threat_type` / `threat_level` / `confidence` / `tlp` / `tags` | 写入 IOC 的威胁元数据（confidence 0–100，tlp ∈ clear/white/green/amber/amber+strict/red） |
| `description` / `homepage` / `license` / `attribution` | 来源说明、主页、许可证与归属文本 |
| `parser_config` | JSON（≤8KB）：`comment_prefixes`、`sinkhole_ips`（各 ≤50 项短字符串）、`max_entries`（1–50000） |
| `last_sync_at` / `last_sync_status` / `last_sync_counts` | 最近同步时间、状态（`never|success|failed`）与计数 JSON（含失败时的 `error_code`） |
| `last_http_status` / `last_error` / `last_duration_ms` | 最近 HTTP 状态、脱敏错误（≤500 字符，不含响应体）、耗时 |
| `next_due_at` | 下次自动同步到期时间（调度任务据此选择到期源） |
| `etag` / `last_modified` | 条件请求缓存头（仅成功响应更新） |
| `created_by` / `created_at` / `updated_at` | 创建者与时间戳 |

## 4. IOC 库、导入导出与查询

- 归一：IP 用 `ipaddress` 压缩小写；域名小写去尾点（≤253、须含点或为合法域名）；URL 仅 http/https、scheme/host 小写、去 `:80/:443`；哈希小写并校验长度（md5 32/sha1 40/sha256 64）；JA3 小写；email 小写。非法格式 422；重复 409 `details.existing_id`。
- 导入：`format ∈ csv|json|txt`，`mode ∈ skip|upsert`，`content` UTF-8 ≤2MB（超出 413 `details.limit="2MB"`），条目 ≤20000；csv 必须含 `ioc_type,value` 表头并容忍未知列（如导出产生的 `source`），逐行错误进入 `errors:[{line,message}]` 不中断；`txt` 每行一个指标或 `type value`，自动推断否则按域名，默认 `threat_type=unknown/threat_level=malicious`；`dry_run=true` 在 savepoint 中试运行后回滚。
- 导出：过滤条件与列表一致（含 `tag`），`csv` 表头固定 `ioc_type,value,threat_type,threat_level,confidence,description,tags,expires_at,source`，`json` 含额外字段；上限 50000 行；`Content-Disposition: attachment` + `X-Content-Type-Options: nosniff`；写审计。导出再导入往返一致（CSV 每行 `source` 列被导入器识别为来源）。
- 查询：`q` 匹配 value/normalized/threat_type/description；`expired=true|false`、`tag`、时间范围；`sort` 默认 `-created_at`；批量 `delete/enable/disable` 返回 `affected` 与 `missing_ids`。
- 统计 `/intel/stats`：总量/活跃/过期、按类型/等级/威胁类型分布、`hits_total`、Top10 命中 IOC。

## 5. 情报查询与 Provider 适配器

- `POST /intel/lookup`：缺省自动推断 `indicator_type` 并归一（空/非法 422）；本地 IOC 优先检查并计数（域名支持匹配任一父后缀）；随后对所有 enabled Provider 先查 `intel_cache`（`expires_at>now`），未命中再实时查询（各自 `rate_limit_per_minute` 与 `timeout_seconds`）。结果 `verdict` 按 `malicious > suspicious > benign > unknown` 汇总，`score` 取对应最高值；所有查询写 `intel_queries`（`status=success|cached|empty|failed|degraded`）与审计。
- 降级：无 Provider 启用 → 仅本地（`degraded=false`）；部分远程失败 → 聚合成功结果且 `degraded=true` 并写入 `sources[].error`；全部失败 → 200 返回本地结果、`degraded=true`、不抛 5xx；状态与缓存汇总规则保证失败/空结果如实标注。
- Provider 类型：`threatbook`（微步 v3 `/v3/scene/{ip|domain}_reputation`、`/v3/file/reputation`，`apikey`+`resource`，`response_code!=0` 视为失败）、`otx`（`/api/v1/indicators/{IPv4|IPv6|domain|file|url}/{indicator}/general`，`X-OTX-API-KEY`）、`abuse_ch`（`/v1/url/`、`/v1/payload/`、`/v1/host/`，`Auth-Key`）、`generic`（`config.url_template`/`base_url`，`{indicator}`/`{indicator_type}` 占位，`method`、`headers`、`api_key_header` 默认 `X-API-Key`、`json_paths` 映射；默认根字段 `verdict/score/threat_type/description/tags/last_seen`）。
- `POST /intel/providers/{id}/test`：用无害示例指标（`config.test_indicator` 或 `8.8.8.8`）探测，更新 `last_checked_at/last_status/last_error`；禁用源返回 `status=disabled`；失败 200 `ok=false` 不抛 5xx。删除 Provider 同时清理其 `intel_cache`。
- 未验证边界：真实微步/OTX/abuse.ch 凭据未在离线测试环境实测（测试以 monkeypatch `providers.http_request` 注入响应验证适配与降级）；生产凭据需另行配置。

## 6. IOC 实时匹配与告警

- 监听事件 `flow.created`、`dns.created`/`dns_record.created`、`tls.created`/`tls_session.created`、`file.recovered`/`recovered_file.created`（事件负载可直接给 id 或内联字段；`event_bus` 同步/异步分发均通过 `session_scope` 独立会话处理）。
- 匹配字段：Flow `src_ip/dst_ip`；DNS `query_name` 及所有父后缀域名、`answers`（IP/域名）；TLS `sni` 及父后缀、`ja3/ja3s`、`cert_sha256`、`src_ip/dst_ip`；文件 `sha256/md5/sha1`、`source_url` 及其 host、`source_ip/dest_ip`。仅匹配 `is_active=true` 且未过期的 IOC。
- 命中：IOC `hit_count+1`、`last_hit_at=now`；`upsert_alert` 写统一 Alert（`source="intel"`、`engine="intel"`、`alert_type="ioc_match"`、`severity`：malicious→high、suspicious→medium、其它→low，`confidence=IOC.confidence`，`dedup_key="ioc:{ioc_id}:{entity_type}:{entity_id}"`，证据含命中字段、匹配值、IOC 快照，关联 `ioc_id` 与实体 id）。同一 IOC 对同一实体在去重窗口内合并计数。

## 7. 沙箱（本地静态分析 / 外部 API / 演示模拟；本服务不执行样本）

- 提交：`POST /intel/sandbox/submissions {file_id, engine? (local_static), force?}`（analyst+）；样本不存在或磁盘文件缺失 → 409 `FILE_UNAVAILABLE`（`details.reason="file_unavailable"`）；`engine=simulated` 在正式版（`NDR_EDITION=release`）→ 403 `DEMO_DISABLED`；`engine=remote_api` 未配置 `NDR_SANDBOX_API_URL` → 422 `details.reason="remote_sandbox_not_configured"`。
- 缓存：同文件、同 `engine`、`status=completed` 且在 TTL（`NDR_SANDBOX_CACHE_TTL_SECONDS`，默认 3600）内且 `force=false` → 200 `cached=true`；新提交 201 `cached=false`。
- `local_static`：流式哈希（md5/sha1/sha256）、最大 8MB 读取样本字节做内存静态分析（64MB 文件只做哈希）、文件类型识别（PE/ELF/PDF/ZIP/OLE/脚本/文本等）、字节熵、字符串与可疑字符串、内嵌网络指标 `{ips,domains,urls,hashes}`、PE/ELF 结构信息、脚本/双扩展名/加壳/编码命令/嵌入可执行等启发式命中、与启用中的 `AvSignature` 交叉（hash/byte_pattern/string/heuristic，受 file_types/大小约束）；产出 `report={summary,engine,is_simulated:false,static_analysis,limitations:"静态分析，未执行样本",verdict,score,threat_family,generated_at}`、`timeline` 阶段、`network_indicators={ips,domains,urls}`；`verdict` ∈ malicious/suspicious/clean/unknown。
- `simulated`：按 sha256 确定性生成演示报告，`is_simulated=true`、`engine="simulated"`，明确标注“未执行任何样本，不可作为真实检测结论”；示例指标使用保留/无效域与占位说明。
- `remote_api`：经 `NDR_SANDBOX_API_URL`/`NDR_SANDBOX_API_KEY`/`NDR_SANDBOX_API_TIMEOUT` 配置，仅 POST 元数据（哈希/文件名/大小，不上传样本字节）；远端失败/超时 → 提交 `status="failed"`、`report.error`，仍返回 201 且不抛 5xx；远端结果归一为报告并保留 `report.remote`（≤16KB）；`is_simulated=false` 仅表示非演示模拟，不等于本服务执行过样本，远端返回声明未经本地独立核验。
- **t9 能力边界**：当前无隔离动态执行引擎，`/system/info.features.sandbox_dynamic` 固定 `false`，默认 `engine=local_static`，没有“默认开启动态沙箱”开关；仅显式选择 `engine=remote_api` 且运维设置 `NDR_SANDBOX_API_URL`（或兼容变量）才发元数据请求，配置 URL/凭据不会让默认静态/模拟路径自动外传。官方资料与合规调研见 [SANDBOX_REMOTE_RESEARCH.md](../SANDBOX_REMOTE_RESEARCH.md)。
- 告警：`malicious` → `alert_type="sandbox_malicious"`（score≥90 critical 否则 high）；`suspicious` → `sandbox_suspicious`（medium）；`source="sandbox"`、`engine="sandbox"`、`dedup_key="sandbox:{sha256}:{verdict}"`、`confidence=score`、关联 `file_id/flow_id/src_ip/dst_ip`，证据含提交号、判定、得分、家族、引擎、`is_simulated`、命中摘要；模拟报告告警描述带“模拟报告”前缀。
- 列表 `GET /intel/sandbox/submissions`：过滤 `file_id/status/verdict/engine/is_simulated/start/end`，列表默认省略 `report/timeline/network_indicators`（`include=report` 时返回）；详情总是包含大字段。

## 8. IOC 订阅源（t79）

### 8.1 职责与与 IntelProvider 的区别

| | IOC 订阅源（`ioc_sources` / feed） | 情报 Provider（`intel_providers` / lookup） |
|---|---|---|
| 用途 | 批量拉取公开封禁/情报列表，长期沉淀到 `iocs` 表并参与实时匹配 | 针对单个指标按需实时查询信誉并即时返回 |
| 数据流 | 定时/手动 HTTP GET → 解析 → upsert `iocs` → Alert（匹配时） | 缓存/远程 HTTP → 返回 verdict，写 `intel_cache`/`intel_queries` |
| 配置权限 | admin（列表/详情 viewer+） | admin（列表/详情 viewer+） |
| 默认凭据 | 无（公开源） | threatbook/otx/abuse_ch 需 api_key |
| 失败处理 | 记录失败状态，绝不停用既有 IOC、绝不覆盖非本源 IOC | 单次查询降级返回，不 5xx |

### 8.2 内置源与许可证

全部为 2026-12-15 实测可达、HTTP 200、内容可解析的公开源；条款允许运行时拉取订阅，**数据不随产品分发**；首次生产启动幂等写入：

| builtin_key | 名称 | 格式 | URL | 实测（字节/行/唯一指标） | 威胁类型 | 许可证/归属 |
|---|---|---|---|---|---|---|
| `shadowwhisperer-malware-domains` | ShadowWhisperer Malware Domains | lines | `https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Malware` | 488,314 / 27,245 / 27,236 域名 | malware | Unlicense；ShadowWhisperer/BlockLists (GitHub) |
| `phishing-database-active-ips` | Phishing.Database Active Phishing IPs | ips | `https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-IPs-ACTIVE.txt` | 100,594 / 7,129 / 7,129 IP | phishing | MIT；Phishing.Database |
| `et-compromised-ips` | Emerging Threats Compromised IPs | ips | `https://rules.emergingthreats.net/blockrules/compromised-ips.txt` | 25,331 / 1,777 / 1,777 IP | compromised | GPL-2.0（仅运行时拉取，不随产品分发数据）；Emerging Threats (Proofpoint) |

内置源默认值：`enabled=true`、`auto_sync=true`、`interval_minutes=360`、`threat_level=malicious`、`confidence=85`、`tlp=amber`，`tags` 含 `feed`/`builtin` 与对应类型。

**明确未采用并排除的候选源**：

- **OpenPhish**（`feed.txt` 实测 200，300 条 URL）：服务条款禁止商业用途，明确覆盖安全运营、威胁情报、检测与产品开发，需书面同意 → 不内置、不随产品使用。
- **abuse.ch URLhaus** 旧导出地址已 `410 Gone`；Feodo `ipblocklist.csv` 实测 200 但仅 5 条且最后更新 2026-03-04，已陈旧 → 不内置。
- **Tor exit list / check.torproject.org、digitalside**：探测超时/不可稳定达 → 不内置。
- **blocklist.de、Phishing Army、Botvrij**：许可证不清晰或未确认 → 不内置。
- **Phishing.Database `phishing-domains-ACTIVE.txt`**：约 11 MB / 约 49.8 万条，超过 50,000 条硬上限，不能作为内置源（自定义 lines 源同样受限）。

### 8.3 播种与门控

- `should_seed_builtin_sources()`：当 `NDR_ENV`（动态读取环境变量，回退 `settings.ndr_env`）为 `test/testing/development/dev/demo` 或演示模式（`NDR_EDITION=release` 强制非演示；否则 `NDR_DEMO_MODE`/`TJ_DEMO_MODE` → `settings.demo_mode`）为真时返回 false；生产/标准环境返回 true。
- 启动钩子 `intel/on_startup`：`matcher.install_hooks` + `feed.install_feed_hooks`；后者调用 `bootstrap_ioc_sources()`（满足门控时在独立会话中 `seed_builtin_sources`），异常仅记录日志不阻断启动。
- 播种幂等按 `builtin_key`：已存在则只刷新描述性元数据（`name/url/format/description/homepage/license/attribution`）并确保 `kind=builtin`；**不覆盖**运营字段 `enabled/auto_sync/interval_minutes/threat_*/confidence/tlp/tags/parser_config` 与 `created_by`、同步状态。
- `NDR_INTEL_FEED_AUTO`（默认开）：设为 `0/false/off/no` 时不注册调度任务（若已注册则注销），手动 `/sync` 与 `/sync-all` 仍可用；列表/响应中的 `auto_sync_enabled` 如实反映。

### 8.4 同步引擎语义

- **出站与传输**：`fetch_feed` 先经 `core.outbound.check_outbound_url`（http/https，禁环回/私网/链路本地/元数据/CGNAT/保留地址/混淆 IP/`*.localhost`/`*.local`/`*.internal`，逐解析地址校验）；`httpx.Client(follow_redirects=False)` 流式 GET，3xx → `redirect_blocked`；UA `Sulan-NDR-IntelFeed/1.0`；超时默认 25s（`NDR_INTEL_FEED_TIMEOUT`，clamp 20–30s）；响应体流式计数，超过 **16 MiB** → `response_too_large`；响应只驻留内存，**不落盘**、不保存原始 feed。
- **缓存协商**：成功响应记录 `etag`/`last_modified`，下次请求带 `If-None-Match`/`If-Modified-Since`；304 → `not_modified=true` 成功，计数 0，保留现有 IOC 与缓存头并刷新 `last_sync_at`/`next_due_at`。
- **解析**（`parse_feed(format, text, parser_config)`）：逐行去空白；空行与注释（`#`、`;`、`//` 及行内 ` #`，可由 `parser_config.comment_prefixes` 追加）跳过；单行 >2048 字符、token 超长或不合法计入 `invalid_lines`；在任何归一前先检查标准测试病毒串及其常见编码标记（**运行时拼接**，源码/字节码/日志中不出现完整样本串），命中行丢弃并计入 `banned_lines`；`lines` 逐个推断类型（IP/域名/URL/email/哈希）；`hosts` 跳过 sinkhole 地址（`0.0.0.0/127.0.0.1/::/::1/255.255.255.255` 与 `parser_config.sinkhole_ips`），其余主机名/IP 保留；`ips` 仅 IP（含 `/` 的 CIDR 与非法地址计 invalid）；`domains` 仅域名；`urls` 仅 http/https URL；按 `(ioc_type, normalized_value)` 去重（`duplicates`）；唯一指标上限 **50,000**（或更小的 `parser_config.max_entries`），超出抛 `too_many_entries` 并使本次同步原子失败。
- **原子写入**：仅在解析出 ≥1 条有效指标后进入单事务 Core 批量 upsert。新行：`source="feed"`、`source_ref="ioc_source:{id}"`、`value` 保留原始 token、`first_seen=last_seen=now`、`is_active=true`、威胁元数据取自源配置。本源拥有的既有行（`source="feed"` 且 `source_ref` 匹配）：更新 `threat_type/threat_level/confidence/description/tags/tlp/last_seen/is_active`，被停用者恢复并计 `reactivated`；**保留** `value/source/source_ref/first_seen/hit_count/last_hit_at/expires_at/created_by`。非本源拥有的同指标（手工、导入、其它订阅源、其它 provider）：计入 `conflicts` 且**不修改任何字段**。
- **停用**：仅当本次同步成功、HTTP 200 且 `parsed > 0` 时，将本源拥有的其余活跃 IOC 置 `is_active=false`（`deactivated`）；部分失败/超限/0 条结果均不停用（0 条结果返回 `ok=true, warning="empty_feed_no_deactivation"`）。后续再次出现自动恢复。
- **失败记录**：远程/解析/SSRF/超限/超时等失败不抛 5xx（`/sync` 返回 200 `ok=false`），记录 `last_sync_at/last_sync_status="failed"/last_sync_counts={error_code,...}/last_http_status/last_error`（脱敏截断 500，不含响应体）/`last_duration_ms/next_due_at=now+interval`，并写审计 outcome=failure；不修改任何 IOC。
- **并发**：每个 source_id 一把进程内非阻塞锁；同源并发同步返回 409 `SYNC_IN_PROGRESS`（`details.reason="sync_in_progress"`）；`/sync-all` 与调度对冲突源记为失败项并继续其余源。

### 8.5 API 摘要

| 方法 | 路径 | 权限 | 说明 |
|---|---|---|---|
| GET | `/intel/ioc-sources` | viewer+ | `kind/enabled/auto_sync/q/sort` + 分页；附加 `auto_sync_enabled`。 |
| POST | `/intel/ioc-sources` | admin | 创建自定义源，201；`url` 经出站校验。 |
| POST | `/intel/ioc-sources/sync-all` | admin | 同步全部 enabled 源（`?due_only=true` 仅到期且 auto_sync 源），返回汇总与逐源结果。 |
| GET | `/intel/ioc-sources/{id}` | viewer+ | 详情。 |
| PATCH | `/intel/ioc-sources/{id}` | admin | 更新；未知字段 422；内置源改 `url/format/kind/builtin_key` → 409 `BUILTIN_SOURCE`。 |
| DELETE | `/intel/ioc-sources/{id}` | admin | 204；内置源 409 `BUILTIN_SOURCE`；删除源不删除已入 `iocs` 的数据。 |
| POST | `/intel/ioc-sources/{id}/test` | admin | 只读探测：真实下载+解析，不写 IOC、不改源状态，仅写审计；返回 `{ok,status,http_status,bytes,parsed,invalid_lines,banned_lines,comments,duplicates,duration_ms,checked_at,message,error_code?,details?}`；`ok=true` 要求 HTTP 200 且解析 ≥1 条。 |
| POST | `/intel/ioc-sources/{id}/sync` | admin | 立即同步，返回 `{ok,status,source_id,name,http_status,not_modified,bytes,parsed,created,updated,reactivated,deactivated,conflicts,invalid_lines,banned_lines,comments,duplicates,duration_ms,error_code?,error?,warning?}`。 |

完整字段与示例见 `docs/API.md` §7.4。

### 8.6 调度与运维

- 任务名 `intel.ioc_feed_sync`：60s 周期、初始延迟 120s、jitter 5s；每次选出 `enabled=true & auto_sync=true & (next_due_at IS NULL OR next_due_at <= now)` 的源，逐源在独立 `session_scope` 中执行 `sync_source(audit=True)`；单源异常不中断其余源；`NDR_INTEL_FEED_AUTO` 关闭时返回 `{skipped:true, reason:"auto_sync_disabled"}`。
- 首次同步：`next_due_at` 为空，因此已播种源在任务首次执行时即到期；运营者可通过 PATCH `enabled=false` 禁用或 `auto_sync=false` 仅人工同步；修改 `url/enabled/auto_sync/interval_minutes` 会重置 `next_due_at=null` 让改动尽快生效。
- 排错：关注源的 `last_sync_status/last_http_status/last_error/last_sync_counts/next_due_at` 与审计日志 `intel.ioc_source.*`；`/test` 不改变同步状态，可安全用于验证上游可达性与解析结果。
- 回滚/停用：将自定义源禁用即可停止后续自动同步；内置源不可删除但可 `enabled=false`/`auto_sync=false`。停用或删除源不会自动删除既有 IOC（可在 IOC API 中按 `source=feed` 过滤清理）。

### 8.7 安全边界与未验证边界

- 出站：统一 `core.outbound` 守卫；不允许重定向；测试使用的本地 HTTP 服务器仅通过 monkeypatch 内部标志 `feed._ALLOW_LOCAL_FOR_TESTS=True` 放行，不暴露任何环境变量/设置开关。
- 资源：流式 16MiB 上限、单行 2048、唯一指标 50000、parser_config ≤8KB、`last_error` 截断 500 且不返回响应体；错误响应不包含原始 feed 行。
- 数据卫生：标准测试病毒串过滤模式在运行时由分段码点与动态导入的编码模块拼接，不落入源码、字节码、日志或数据库；仓库级 `tests/core/test_eicar_hygiene.py` 与字节码卫生测试保持通过。
- 合规：GPL-2.0 源数据不随产品分发，仅在运行时由部署方主动拉取；Unlicense/MIT 源保留归属与许可元数据。生产使用方应自行复核上游条款与数据准确性。
- **未验证边界**：①生产网络下三个上游源长期可用性、限流与内容漂移，仅以 2026-12-15 单次实测为依据（测试不使用公网，使用本地 HTTP 服务器与 monkeypatch）；②旧库升级路径由 `core.db._ensure_schema_compat` 建表与 `deploy/migrate.py`/部署验证脚本覆盖，但未在真实旧版生产数据目录上实机升级；③调度器在多进程/多副本部署下不跨进程互斥（进程内锁仅保证单实例内并发安全），副本间重复同步由幂等 upsert 吸收，但可能产生重复出站请求；④部署验证脚本 `verify_deploy.sh` 已通过 `bash -n` 语法检查，完整实机执行未在本任务内重跑。

## 9. 测试与验证

- `backend/tests/intel/`（t79 新增，24 用例）：
  - `test_ioc_feed_parse.py`（8）：lines/hosts/ips/domains/urls 解析、自定义注释前缀与 sinkhole、指标推断、超限与非法格式、运行时拼装标准测试串过滤、空内容/BOM。
  - `test_ioc_sources_api.py`（6）：播种门控矩阵、播种幂等与运营字段保留、bootstrap 与调度门控（`NDR_INTEL_FEED_AUTO`）、CRUD/RBAC/过滤/审计/删除保留 IOC、出站校验 422、内置源 409 `BUILTIN_SOURCE` 限制。
  - `test_ioc_sources_sync.py`（10）：生命周期（创建/304/更新/停用/恢复/保留命中字段/删源保留 IOC）、冲突保留、失败与空 feed 不停用、超限原子失败、重定向/SSRF/大小/超时守卫、`/test` 只读与审计、并发 409 与 sync-all、到期调度与门控、测试串过滤不出现在结果、feed IOC 端到端 matcher 告警（flow + DNS）。
- 既有 t6 用例 `backend/tests/domains/test_intel_*.py`、`backend/tests/domains/test_analytics_*.py` 保持全绿；表数相关断言当时已同步为 60 张（`tests/core/test_auth_captcha_2fa.py`、`tests/capture/test_tls_decrypt.py`、`deploy/tests/verify_deploy.sh`）。2026-12-17 应用特征库新增 `app_signatures` 后，该变更完成后表数为 61；随后 TTS 配置新增 `tts_config`，当前表数为 62（见 `CONTRACT_CHANGES.md` 与 `TTS.md`）。
- 运行方式（测试全程不访问公网，使用本地 127.0.0.1 随机端口 HTTP 服务器）：`cd backend && PYTHONDONTWRITEBYTECODE=1 python -B -m pytest tests/intel tests/domains/test_intel_*.py -q -p no:cacheprovider`。
