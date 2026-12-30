# 后端性能优化记录（t3）

> 适用范围：本文记录 `src/backend/app/` 与 `src/backend/tests/` 的性能、稳定性优化及对应证据（接口文档见 `src/docs/`）。
> 基线来源：`output/reports/t81-optimization-baseline.md`（只读诊断，未修改产品代码）。本文只描述已落地的后端改动；所有 API 响应键、分页参数与错误语义保持不变。

## 1. 基线与目标

| 慢点（T81 基线） | 根因 | 优化目标 |
|---|---|---|
| 24h overview 冷 5.33s / 热 5.72s（缓存未命中） | `_cache_key` 含 `now()` 生成的 `start_iso/end_iso`，相对窗口永不命中 | 相对窗口共享快照；TTL 内命中；数据变更仍失效 |
| `_db_stamp` 每请求 8 条聚合 | 8 张表分别 `MAX(pk)+MAX(time)` | 合并为 1 条 UNION ALL |
| `/dashboards/realtime-status` 每 3s 约 1.31s@200k | 6 条 COUNT + `max(first_seen)` 全表扫描，另有流量查询 | 告警/事件各 1 条条件聚合，流量 1 条 |
| `list_incidents` 345ms@20k | 全量 ORM 载入后 Python 排序切片 | 过滤/排序/计数/分页全部下推 SQL |
| `list_assets` 371ms/资产@50，5000 资产外推 ≈1856s | 逐资产 `_refresh_risk`，内部全表 incidents | 同页共用受限批量上下文 |
| `/alerts` 默认排序出现 `SCAN + TEMP B-TREE` | 缺少 `(first_seen,id)`、`(last_seen,id)` 等复合索引 | 索引支撑窗口过滤 + 稳定排序 |
| 搜索前导通配符全表扫描，单组 COUNT+SELECT 两次 | LIKE 子串 + 分离计数查询 | 保留 LIKE 语义，单次窗口聚合返回 total+items |

说明：T81 耗时来自合成库基线，用于定位与外推，不等同于生产实测；本次回归以 SQL 语句数、缓存命中次数与查询计划作为可重复证据。

## 2. 已落地改动

**2026-12-25 加载速度与交互体验优化（v2.0.7）**：

- 仪表盘非 realtime 缓存 TTL 10s → 30s（`NDR_DASHBOARD_CACHE_TTL` 默认 30）；告警/事件/资产等变更仍通过 1 条 UNION ALL 的 `_db_stamp` 立即失效。
- `GET /alerts/stats` 默认近 24h 视图新增 15s 短缓存（键含 `MAX(Alert.id)/MAX(updated_at)/COUNT`，告警变更立即失效；`NDR_ALERT_STATS_CACHE_TTL` 可调）。
- 大屏新增 `window=5m|15m|30m` 短时窗口（桶 15s/30s/60s；前端 15s 轮询，隐藏/暂停停止轮询，失败指数退避；非大屏总览同样 15s 轮询）。
- GeoPage 移除 25fps 的 `setInterval` React 重渲染（原每 40ms 整页重算弧线/落点），流光线与攻击脉冲环改由 CSS 动画驱动（`transform/opacity` 合成层），交互与实时刷新不再被高频 setState 抢占。
- 侧栏导航悬停/聚焦预取路由页面 chunk（`preloadRoutePage`，幂等、失败静默），切换页面等待更短。
- 新增告警明细导出 `GET /alerts/export`（CSV/JSON，完整列 + 中文等级/状态/触发规则，UTF-8 BOM）及告警列表新增列（告警类型/严重等级/置信度/触发规则/源地址/目的地址分列）。


### 2.1 索引与迁移（无新增表）

- 模型与迁移共用同一组索引定义：`src/backend/app/core/db.py` 的 `_PERF_INDEXES`；新库由 `create_all` 创建，旧库由 `_ensure_schema_compat()` 调用 `_ensure_perf_indexes(insp, table_names, bind=engine)` 以 `CREATE INDEX IF NOT EXISTS` 补齐。
- 新增复合索引：
  - `alerts(first_seen,id)`、`iocs(last_seen,id)`、`recovered_files(first_seen,id)`
  - `flows(start_time,id)`、`dns_records(query_time,id)`、`tls_sessions(handshake_time,id)`、`log_entries(event_time,id)`
- 保留既有单列/业务索引；T81 当时 `Base.metadata.tables` 为 60，未新增表，旧库无需重建表数据。**当前表数为 62**（2026-12-17 应用特征库新增 `app_signatures` 后为 61；2026-12-18 TTS 配置新增 `tts_config` 后为 62，见 `CONTRACT_CHANGES.md` 与 `TTS.md`；表数断言已同步 62）。
- 迁移测试注入独立 `bind`，避免测试环境全局 engine 副作用。

### 2.2 仪表盘缓存与实时统计

- `_db_stamp` 由 8 次数据库往返改为 1 条 `UNION ALL`（8 个 `MAX(pk)+MAX(time)` 分支），异常时回退为固定 stamp。
- `_cache_key` 对 `window ∈ {1h,6h,24h,7d,30d}` 剔除随 `now()` 变化的 `start/end`；自定义绝对时间窗仍以边界作为键的一部分，避免串窗。
- `cache_ttl()` 读取 `NDR_DASHBOARD_CACHE_TTL`（秒，默认 30；`0` 关闭缓存）；`_CACHE_MAX=256` 防止无界增长。
- `_cached(..., realtime=True)` 绕过 TTL 缓存，但仍以 `rt:` + endpoint + 归一化参数 + `realtime` 为键做 singleflight 并发合并；等待方取 `deepcopy`，leader 抛错时等待方回退自行重建。相对/实时窗口剔除滚动的 `start/end`，但保留 `limit`、`include_probes` 等全部端点参数，避免不同选项串结果；顺序实时请求仍每次重建，新鲜度语义不变。
- `realtime_status`：流量聚合 1 条语句；威胁聚合由 6 条降为 2 条（alerts 的 4 个计数 + `MAX(first_seen)`，incidents 的 2 个计数），总计流量/威胁 3 条。该接口是独立的实时状态接口，不经过上述快照缓存。

### 2.3 检索与分页

- 每个 scope 用**一条** SQL 取得分页数据与过滤总数：`SELECT model, (SELECT COUNT(*) FROM <model> WHERE <同一组过滤条件>) AS __scope_total FROM ... WHERE ... ORDER BY ... LIMIT ... OFFSET ...`（t6 起；过滤总数是不相关标量子查询，只计算一次，常见时间窗可仅索引扫描）。旧写法 `count(*) OVER()` 在 SQLite 上会先对窗口内全部匹配行（7M 级）建窗口再截断，已弃用，对比见 §9。首空页直接返回 0，仅越界 offset 回退到单独 COUNT。
- `scope=all` 仍按每组独立查询，`degraded` 语义不变；LIKE 子串匹配和 `total` 聚合方式不变，不引入 FTS。
- 时间过滤字段与索引对齐：flows `start_time`、dns `query_time`、tls `handshake_time`、files `first_seen`、logs `event_time`、alerts `first_seen`。

### 2.4 告警 / 事件 / 资产

- `list_alerts` / `list_incidents`：过滤、排序、计数与分页全部在 SQL 中完成，避免 Python 全量排序切片。
- `list_assets`：同页资产共用 `_RiskContext`，批量加载时按资产 IP/ID 约束 alerts/incidents/iocs；JSON 数组 `affected_asset_ids` 仅在大批资产时跳过 LIKE 预过滤，保证不漏匹配；响应键与风险评分规则不变。

### 2.5 并发合并、响应压缩与后台检查（2026-12-17）

- **快照 singleflight**：`dashboards/service.py:_singleflight` 在锁外合并同一缓存键的重叠重建请求：首个请求重建，其余等待并取得 `copy.deepcopy` 副本（互不污染）；leader 异常时等待方回退自行重建。等待上限由 `NDR_DASHBOARD_INFLIGHT_WAIT`（秒，默认 **120**，夹取 1–600，非法值回默认）配置——t6 起由固定 30s 放宽：真机 24h 长窗构建 >40s，旧上限会让等待方超时后各自重算，失去合并意义。顺序请求行为不变，realtime 仍绕过 TTL 缓存。
- **响应压缩范围**：`ApiGZipMiddleware` 仅对 `/api/` 下的 JSON 响应启用 gzip，跳过 PCAP 下载、报告/备份下载路径（`/pcap`、`/reports/.../download`、`/backups/.../download`）以及非 API 静态资源，避免重复压缩大二进制流。
- **地理弧线威胁优先**：`dashboards/service.py` 的 `/geo` 为弧线增加 `threat_level/alert_count/attack_types/alert_only`；威胁判定合并正向/反向告警对与两端点告警，仅告警无 Flow 的公网对也生成 `bytes=0/flows=0` 弧线，并按 威胁等级 → 严重级 → 流量 排序、截取 `MAX_GEO_ARCS`。
- **新版本后台检查**：scheduler 任务 `online_upgrade_auto_check` 默认每 6 小时（初始延迟 20s）只读检查 Releases 并刷新进程内检查缓存，失败保留旧快照，绝不自动下载安装；前端轮询 `GET /system/upgrade/online/status` 展示更新提示。
- **回归测试**：`src/backend/tests/core/test_perf_improvements.py`（singleflight 并发合并/异常回退、gzip 压缩范围、auto_check 开关/夹取/失败保留缓存/注册）与 `tests/soc/test_dashboards.py::test_geo_arcs_prioritize_threat_and_include_alert_only_pairs`。


### 2.6 第二轮实测：页面聚合下推、Geo 批量解析与采集恢复

以下为 2026-12-18 用同一生成器构造的同规模合成 SQLite 库的前后对比。数据：2,000 资产、80,000 Flow、40,000 Alert、1,000 Incident、300 攻击链（1,800 节点 / 1,500 边）、500 文件；固定绝对窗口 `2026-12-01T00:00:00Z`–`2026-12-02T00:00:00Z`，关闭 TTL（`cache_ttl=0`，不把缓存命中混入查询优化），每端点 3 次取中位数，`tracemalloc` 记录 Python 分配峰值。表中为最终定稿代码单独在已落盘的同库上复测的中位数，只代表此合成库、单进程冷建快照的测量，不是生产 SLA；查询数为该端点 `before_cursor_execute` 计数的语句数。重复测量波动明显（例如中间复测与最终定稿的 traffic 中位为 6830.53 / 7271.73ms，threats 为 5666.89 / 5730.02ms，基线 threats 为 5209.75ms），二者已回退为与基线相同的单次扫描算法，**不把这两行的差异当作优化收益或回归**。

| 冷构建端点 | 优化前中位 ms | 优化后中位 ms | 变化 | 查询数 前→后 | Python 峰值 前→后 KiB |
|---|---:|---:|---:|---:|---:|
| overview | 4091.48 | 2992.67 | -26.9% | 12→14 | 36650.5→797.4（-97.8%） |
| traffic | 7400.82 | 7271.73 | -1.7%（同算法单扫，测量波动） | 2→2 | 62955.7→62959.2 |
| threats | 5209.75 | 5730.02 | +10.0%（同算法单扫，测量波动） | 7→7 | 36650.2→36649.9 |
| topology (limit=500) | 7481.14 | 3855.95 | -48.5% | 4→4 | 66292.5→25736.0（-61.2%） |
| geo | 9737.87 | 3672.16 | -62.3% | 1003→4 | 24132.1→20481.4（-15.1%） |
| attack_chains (默认页) | 19.74 | 17.50 | -11.3%（毫秒级噪声，不宣称耗时收益） | 13→5 | 141→200.7 |

落地内容与取舍：

- **overview**：窗口内 Alert 的 KPI、严重级/来源/引擎/类型分布改 SQL `GROUP BY` 聚合；时间线按桶在 SQL 计数（SQLite/PostgreSQL 支持时），不支持方言或异常则回退为只取时间戳标量；Incident 状态聚合及趋势下推 SQL。返回键、取整、排序与 unix 时间戳解释保持不变。
- **保序与 API 输出等价**：分组查询的行序与原先无 ORDER BY 的原始扫描不同；为保证相同计数并列时仍选先出现者，overview 的 Alert 分组额外取 `MIN(first_seen), MIN(id)`，并按该首次事件键恢复来源/类型排行次序；topology 的 Flow 分组取 `MIN(start_time), MIN(id)`，按首次事件顺序重建每对的协议/应用/方向直方图后再 `most_common`；threats 保留原 `Counter.most_common()` 的并列语义。递归对比修改前后六个端点的完整 JSON（只忽略运行时生成的 `generated_at/updated_at/created_at`）：overview、traffic、threats、topology、attack_chains 零差异；geo 只有下面列出的预期修复字段变化。
- **topology**：Flow 先在 SQL 按 `(src_ip,dst_ip,protocol,app_protocol,direction)` 聚合 bytes/packets/flow数/告警数，再由 Python 还原 IP 对、端点计数及全局协议/端口等分布；Alert 按 `(src_ip,dst_ip,severity)` 聚合；Asset 仅取构节点所需小列。空源/目的地址仍跳过，自环仍只计一次 flow，最大边数截断和告警权重语义不变。
- **geo**：`_db_fingerprint` 用一条 `COUNT/MAX(id)/MAX(created_at)` 检查数据版本，修复空表把 DateTime 用字符串 COALESCE 导致 `Invalid isoformat string: ''` 的问题；Geo 页面新增批量解析，N 个公网 IP 仅做一次索引新鲜度检查、一次快照查找，非法 IP 或解析异常 fail-open，不影响其余弧线。单 IP 接口参数校验与返回结构不变。基准中的 geo 输出差异仅是预期修复：修改前空 GeoIP 表触发 `Invalid isoformat string: ''`，1000 个公网 IP 逐次失败，`degraded=true/geo_source=none/unmatched_public=1000/countries=[]`；修改后 `degraded=false/geo_source=db/unmatched_public=0/countries=13`。另外，geo 每轮的第一测量均包含未预热代价：修改前逐 IP 失败回退的首轮 23858.36ms；修改后首次加载内置索引的首轮 17974.12ms，同轮后两次为 3377.69/3672.16ms。表中位数只反映已预热后的查询，首次冷启动仍是秒级未解边界。
- **attack_chains**：当前页各链的 nodes/edges 各用一条 `IN (...)` 批量取回并按原顺序分组，查询数不随链数线性增长（13→5，300 条候选、取前 5 条时），保留每页默认 5/总数 total 的分页契约。该项毫秒级耗时和内存峰值受运行时噪声影响（批量 IN 的 Python 临时对象使 tracemalloc 峰值约 +60KiB），主要证据是查询数与规模无关。
- **主动回退（避免负优化）**：traffic/threats 曾试行逐维度 SQL `GROUP BY`；同库实测 traffic 9 条聚合 12713ms 对回退后的单扫 7400ms（约 1.72 倍慢），threats 17 条聚合 11409ms 对单扫 5209ms（约 2.19 倍慢）。因此二者保留单次流式扫描 + Python 累加（只把资产标签查询缩为小列），并在源码注释和查询回归测试中固定这一取舍。与直接保留原实现相比，本轮这两个端点没有实质查询收益；最终 traffic 的 -1.7% 不应作为优化成果。
- **采集与后台稳定性复核**：启动恢复 `recover_stale_tasks` 对全局 runner 表中已死句柄（线程不再存活）按陈旧 running 任务处理，不再因残留句柄误判仍在运行；补充回归 `test_stale_recovery_ignores_registered_dead_runner`。测试 `conftest` autouse 清理进程全局捕获遥测，消除复用任务 id 时上一测试实时速率泄漏导致健康端点状态误判；生产逻辑不靠清空状态掩盖问题。analytics `run_one/run_all` 已逐检测器短事务提交、锁冲突回滚有限重试，审计独立重试且失败不反噬已提交结果，本轮复核未发现需追加的锁重试路径。
- **新增/更新的回归**：`tests/core/test_dashboard_query_pushdown.py` 覆盖 overview SQL 聚合且不调用原始告警加载、threats 仅单扫一次、traffic 仅单次 Flow 读且无双扫/分组负优化、topology 分组后 weights/alerts/自环/边顺序及等计数标签按首次事件决胜、attack_chains nodes/edges 各一条 IN 查询、geo 空表版本探测一次且非法 IP 跳过；`test_alert_equal_count_rankings_keep_first_seen_order_after_sql_pushdown` 与 `test_topology_equal_count_label_ties_follow_first_event_not_group_key` 固定并列排序/主标签不打乱。其他命令与结果见下。
- **本轮最终定向回归（2026-12-18）**：设置 `PYTHONDONTWRITEBYTECODE=1` 后以 `python -B -m pytest -q` 一次运行 17 个性能/仪表盘/GeoIP/analytics 锁重试/capture 稳定性测试文件，退出码 0，5 行进度共 305 个通过点（72+72+72+72+17，100%），无失败/跳过标记；结束后递归清点 `src/backend` 的 `.pyc` 为 0，`git diff --check -- src/backend` 退出码 0。2 条 warning 分别是已有的 Starlette/httpx 弃用提示与 `logs/parser.py` 字符串转义提示，不归属本轮改动。

## 3. Kafka 决策（与实现一致）

**决策：当前不引入 Kafka，默认部署不新增必需外部依赖。**

- 当前为单机离线部署，主要瓶颈是 SQLite 查询计划、重复聚合与无效缓存失效，不是跨节点事件分发能力。
- 已用 SQLite 复合索引 + SQL 条件下推 + 单次聚合 + 进程内 TTL 缓存 + 现有异步任务机制解决 T81 定位的慢点。
- 进程内 TTL 缓存仅用于非 realtime 快照，数据版本戳保证写入后失效；realtime 始终不读 TTL 缓存，仅合并在途的同一 singleflight 请求并立即返回独立副本，顺序请求保持实时重建，不引入跨进程一致性依赖。
- 重新评估触发条件（满足任一再评估，不预先引入）：多节点写入/查询部署；入库吞吐持续超过单 SQLite 写锁可承受范围；需要跨进程共享缓存失效或事件重放；审计要求独立消息留存与回溯；对外多消费者订阅同一事件流。届时应先做负载压测与消息量估算，再评估最小可选接入方案。

## 4. 回归证据与验证

自动化覆盖（均在 `python -B -m pytest -c src/backend/pytest.ini src/backend/tests/soc src/backend/tests/search src/backend/tests/core -q -p no:warnings` 中运行）：

- `src/backend/tests/core/test_perf_indexes.py`：断言 60 张表不变的 T81 时点断言（当前新增 `app_signatures` 后已同步为 61 张），所有 perf 索引已声明，并模拟旧库删除索引后由迁移恢复。
- `src/backend/tests/core/test_dashboard_cache_perf.py`：断言 `_db_stamp` 仅 1 条 UNION ALL（无 COUNT）、相对窗口缓存键一致而绝对窗口不一致、TTL 内缓存命中；realtime 不读 TTL 缓存但合并同键在途请求，并以 all-options key 隔离不同选项；威胁统计 SQL ≤2 条。
- `src/backend/tests/search/test_search_performance.py`：断言单 scope 查询仅 1 条 SQL，包含相关标量子查询 `COUNT(*)` 与 `__scope_total`，且不再含 `COUNT(*) OVER`，`EXPLAIN QUERY PLAN` 显示使用时间索引而非全表扫描；`tests/search/test_search_facets_pushdown.py`（t6）断言 facets 单语句并与旧逐字段实现结果完全一致。

预期对比（测试口径）：

| 项目 | 优化前 | 优化后（测试断言） |
|---|---|---|
| `_db_stamp` SQL 条数 | 8 | 1 |
| 相对窗口缓存命中 | 0（键含 now 边界） | TTL 内 builder 仅执行 1 次 |
| `realtime_threat_stats` SQL 条数 | 6 | 2 |
| 单 scope 搜索 SQL 条数 | 2（COUNT+SELECT） | 1（t3 `count(*) OVER()` → t6 改为不相关标量子查询，见 §9） |
| 搜索时间过滤查询计划 | SCAN | `SEARCH flows USING INDEX ix_flows_start_time...` |
| 表数量 | 60 | 60（T81 当时；当前 61，含 `app_signatures`） |

API 兼容性：所有改动只触及查询构造、缓存键与索引；`src/docs/API.md` 增加 t3 性能说明，未删除/重命名任何响应键或参数。

## 8. v1.0.12 真机长窗口修复（2026-12-18）

- **数据戳排除 raw flows**：`_db_stamp` 不再纳入 `flows`，避免采集持续写入使 24h/7d TTL 快照永不命中；alert/incident/asset 变更即时失效，flow 类结果按 TTL（默认 30s）刷新。
- **覆盖索引**：`ix_flows_geo_cover(start_time,src_ip,dst_ip,bytes_total)` 与 `ix_flows_topology_cover(start_time,src_ip,dst_ip,protocol,app_protocol,direction,bytes_total,packets_total,alert_count)`，让 geo/topology 24h 聚合走覆盖索引、避免逐行回表；旧库启动自动 `CREATE INDEX IF NOT EXISTS`。
- **告警统计只读标量列**：`/alerts/stats` 不再 `select(Alert)` 载入 evidence/tags 等大 JSON，仅投影聚合列；响应字段与语义不变。
- **前端历史窗静默**：`ScreenLayout` 15s 软刷新跳过非 realtime 的 `screen` 查询，消除 24H overview 每 15s 重取；real-time 3s 轮询不变。
- **验证边界**：本地回归（dashboard/cache/索引/告警统计/前端 typecheck+vitest+build）通过；真实主机耗时待 v1.0.12 升级后复验，不将本地合成数据结果视为生产 SLA。

## 9. t17 大库长窗口快照与 7M 流量基准（2026-12-18）

### 9.1 数据集与方法

- 数据集：`src/scripts/bench_storage.py generate --fast-load` 生成的合成库 `output/bench/t6-storage/ndr.db`：**7,000,000 flows / 100,000 alerts / 2,000 assets**，seed 20261218，anchor `2026-12-17T18:00:00Z`，文件 4447.2 MB；flow `start_time` 实际跨度 `2026-12-16 12:01:09.983`–`2026-12-17 17:59:57.441`（UTC，约 30h）。
- 环境：单台 Windows 开发机、Python 3.14.3、SQLite 3.50.4。合成数据的 IP 分布随机，不同 IP 对数量与真机（约 56 万对、695 万 24H flows）并不相同；**以下数字是同机同库的测量与前后对比，不是生产 SLA**，真机耗时须在升级后另行取证（只读）。
- 工具：`src/scripts/bench_storage.py`（`run --cases … --case-timeout N`：超时用 SQLite interrupt 中断并记 `TIMEOUT>Ns`，不把超时/被吞掉的 degraded 结果当成功）；`output/bench/t6-storage/scan17.py`（sqlite3 直连扫描对照）；`output/bench/t6-storage/snap17_bench.py`（长窗口快照：冷请求占位 → 轮询构建完成 → 两次热请求；结果 `output/bench/t6-storage/snap17-results.json`）。

### 9.2 根因（实测）

- **traffic 24h**：旧同步路径走 `ix_flows_start_time` 取 12 列（id、src_ip、dst_ip、dst_port、protocol、app_protocol、direction、bytes_total、packets_total、start_time、src_asset_id、dst_asset_id）后在 Python 累加 → 约 680 万次随机回表。同一 24h 窗口（6,789,929 行）直接扫描对照：走索引逐行取 12 列 **474.41s**，`FROM flows NOT INDEXED` 全表顺序扫描 **27.78s（约 17×）**；`count(*)` 走索引 2.07s、全表 13.6s。原实现真机 45s 超时/60s 未完成，合成库 >7.5 分钟未完成被中止。
- **geo 24h**：SQLite 默认计划选 `ix_flows_src_dst` 做 2-key 分组（真机 t6 实测 >250s）；强制 `INDEXED BY ix_flows_geo_cover` 覆盖索引聚合真机 t6 实测 14.78s（覆盖索引全扫 1.87s 为下限参照）。
- **topology 24h**：5-key 分组约 66.6 万组；强制覆盖索引聚合真机 t6 实测 24.48s。合成库构建耗时 70.3s、峰值工作集约 1.34 GB，主要来自分组后的 Python 逐 IP 对累积（约 56 万对，每对 3 个 Counter + 首见字典）。快照把这段成本移出请求线程，但后台内存峰值在生产仍需观察。

### 9.3 实现（默认开启，本地快照，无新依赖）

- 新模块 `app/domains/dashboards/long_snapshots.py`：本地 JSON 快照 `<data_dir>/dashboard_snapshots/<sha1(key)>.json`（`key/payload/computed_at/duration_ms`）+ 进程内最多 64 条的热副本；`request_refresh` 每 key 同时只跑一个后台 daemon 线程，线程内使用独立 `SessionLocal()`，结束后必关闭。
- 仅当端点属于 `traffic/geo/topology`、命名窗口 ≥ `NDR_DASHBOARD_SNAPSHOT_MIN_WINDOW`（默认 86400s）、`max(flows.id) ≥ NDR_DASHBOARD_SNAPSHOT_MIN_FLOWS`（默认 100000，用最大 id 作规模的廉价近似而非 `count(*)`）、`NDR_DASHBOARD_CACHE_TTL>0` 且未被 `NDR_DASHBOARD_SNAPSHOT=0` 关闭时进入 `_cached_long`；小库、realtime、1h/6h、显式 `start/end`（custom）仍走原有同步路径，保持读己之写。
- 状态机：快照新鲜（年龄 ≤ `NDR_DASHBOARD_SNAPSHOT_TTL`，默认 300s）→ 直接返回深拷贝且 `snapshot_age_ms`；过期 → 仍先返回旧快照并附 `snapshot_stale: true`，同时触发一次后台重建；无快照 → 启动重建并最多等待 `NDR_DASHBOARD_SNAPSHOT_WAIT`（默认 8s，夹取 0–60），仍未完成则返回 `degraded: true` + `computing: true` 的既有形状空占位；后台失败记录 `last_error` 并进入 `NDR_DASHBOARD_SNAPSHOT_ERROR_COOLDOWN`（默认 30s）冷却，期间该 key 不再启动重建；`_cached_long` 自身抛异常时 `_cached` 回退同步 builder。
- 查询改造：geo/topology 分组聚合适配为参数化文本 SQL 并 `INDEXED BY ix_flows_geo_cover / ix_flows_topology_cover`（旧库缺索引时捕获 `OperationalError` 回退原 ORM 语句）；traffic 后台重建使用 `_TRAFFIC_FLOW_SQL`（`NOT INDEXED` 顺序扫描 12 列），同步/小库/custom 窗口仍用原 ORM 语句。agg 语义（top-N 并列、首见顺序、告警计数）与原实现一致。
- 启动预热：`main.py` lifespan 调 `warm_long_window_snapshots()`，对满足门槛的 24h 快照在后台触发一次构建（不阻塞启动），避免升级后首访才冷启动；预热按 traffic→geo→topology **串行**进行（等上一个构建离开 `_BUILDING` 再启动下一个），避免启动时三个数百万行聚合并发抬高内存峰值与 I/O 争用。响应结构只新增 `snapshot_age_ms` / `snapshot_stale` / `computing`（仅在相应状态出现），未改既有键。

### 9.4 合成库 7M 结果（2026-12-18 04:38–04:42，串行，独占本机）

| 端点（24h，相对窗口） | 改造前 | 冷请求（无快照，等待上限 8s） | 后台重建 | 命中快照 warm / warm2 |
|---|---|---|---|---|
| traffic | 同步 >7.5 分钟被中止（真机 >45s 超时）；索引回表 474.41s 仅取数 | 8151.99 ms，返回 computing 占位 | 140.72 s（wall 141.37 s） | 1.18 ms / 0.43 ms |
| geo | 真机默认计划 >250s；强制覆盖索引 14.78s（真机） | 8008.97 ms，返回 computing 占位 | 34.59 s（wall 34.63 s） | 4.98 ms / 4.94 ms |
| topology | 真机覆盖索引分组 24.48s，之后还有同步 Python 逐对累积 | 8005.11 ms，返回 computing 占位 | 70.34 s（wall 70.84 s） | 5.58 ms / 5.33 ms |

- 冷请求的 ~8s 是 `NDR_DASHBOARD_SNAPSHOT_WAIT` 默认上限，不是构建耗时；8s 后接口返回降级占位，后台继续构建，完成后下一次请求命中。
- 快照大小：traffic 6.4 KB、geo 100.9 KB、topology 81.4 KB。快照落盘条目与热响应在去除滚动字段（start/end/generated_at/snapshot_age_ms/snapshot_stale/computing/bucket）后，SHA-256 前 16 位一致（snapshot_digest == warm_digest，3/3）。
- 小库 smoke（30k flows）快照路径与同步 ORM 路径的结果 digest 一致（traffic 6c8e26d3d29ca5b0、geo b8a918f1e1e3e3e0、topology ef6ba77efbfbdb75），与改造前 smoke-after 基准的 digest 相同。
- 回归测试：`src/backend/tests/core/test_dashboard_long_snapshots.py`（9 项：key 归一化/隔离、eligibility、占位形状、落盘/损坏文件/错 key、single-flight 与失败冷却、新鲜→过期→重建、覆盖索引 SQL 与坏索引回退、traffic NOT INDEXED 快照与同步结果汇总一致、关闭开关）及原有 dashboard/cache/索引回归全部通过。`tests/core/test_dashboard_query_pushdown.py` 中 topology 的 SQL 形状断言已按 t17 的参数化覆盖索引 SQL 调整（仍断言 1 条 flow GROUP BY + 1 条 alert GROUP BY）。

### 9.5 未解边界

- 关键字 `q` 搜索对 flows 的文本列是 `CAST(... AS TEXT) LIKE %...%` 全表匹配，无索引可用，7M 行仍很慢；不在本轮范围，未验证其耗时不得视为已修复。
- 显式 `start/end`（custom 窗口）以及 1h/6h 仍同步构建：在大库上若落在大部分数据区间，仍可能慢；快照只覆盖命名 ≥24h 窗口。
- 后台重建峰值内存（topology 合成库约 1.34 GB）未做流式改造；低内存主机需观察 OOM 风险。快照实现是单进程本地文件 + 进程内 single-flight，不跨 worker/多机协调（每个进程各自重建、最后写入者覆盖文件）；多进程部署与真正的 TSDB/Kafka 演进见 [STORAGE_ARCHITECTURE.md](STORAGE_ARCHITECTURE.md)。
- 本轮所有耗时均为本地合成库测量；真机 v1.0.12 的 700 万+ flows 表现需在升级后只读复验，不能由本地合成结果外推为生产 SLA。

## 10. t18 并发读、后台写入与采集锁隔离（2026-12-18）

### 10.1 真机现象与代码层面根因

- **真机只读证据（v1.0.12；队长采集，本轮未重新登录真机）**：并发 24H 重查询期间出现 `database is locked`（`UPDATE flows SET metadata…` 应用识别失败）；同时采集健康为 `degraded`、`ready=false`、`reason=packets_stale`，`recent_packets=0`，`packets/bytes` 冻结在 702539/1002079868 超过 2 分钟，而任务仍 `running`、`runner_alive=true`；停止重查询后计数恢复（716734→727372，9.1s）。期间 DB 延迟 0.4→41ms，并伴随 ws-ticket 500（后者属 t19）。
- **采集写入阻塞收包**：旧 `_run_live` 在收包循环内同步调用 `_process_task`，锁重试仅 4 次线性等待；锁持续时重试耗尽 → 本块失败甚至任务被标失败，或循环卡在数据库写里，`_live_record` 不再推进，健康探测因 `recent_packets=0` 误判为 `packets_stale`（runner 线程其实仍活着）。
- **后台事件处理器跨阶段持有一个长事务**：`EventBus` 是单 daemon 线程顺序分发；旧 `orchestrator._handle_flow_event` 在同一个 `Session` 中先做 IDS 写入并 commit，再做应用识别写入。SQLite 单写者下，长读快照/其他写者竞争使 `busy_timeout` 到期时抛锁错；应用识别失败触发 `rollback` 并记录 `database is locked`。告警关联（`incidents.handle_alert_event` / `sweep_rules`）在单会话内逐条规则处理，一条规则失败或长事务会拖住后续规则（且原代码从标量查询取 `.id` 导致 AttributeError 被吞）。
- **归因边界**：以上是对源码与真机日志的机制归因，未在真机抓 SQLite 锁等待栈；SQLite WAL 允许读写并发，并非“任何读都会阻塞写”，但只有一个写者，长读快照、checkpoint 与并发写者会使写事务等待 `busy_timeout`。因此本轮把「收包路径与数据库解耦」「后台每个阶段短事务 + 独立重试」作为低风险默认修复，未更换数据库。

### 10.2 已落地改动（默认开启，无新表/新依赖/迁移）

- **实时采集写队列**（`app/domains/capture/service.py`）：新增 `_LiveChunkWriter`（`queue.Queue` 有界内存队列 + daemon 线程 `ndr-capture-writer-{task_id}`）。`_run_live` 收包循环只做 BPF 过滤、`_live_record` 遥测与入队；数据库写全部在后台线程。后台遇到 `is_locked_error` 在同一块上无限重试（新会话；退避 `min(2.0, 0.25*2**(attempt-1))`，attempt 封顶 4），块内全部写入仍在一次 `_process_task` 事务内，锁错经嵌套 savepoint 向上抛出并整块回滚重试，不丢半块、不重复提交。非锁异常只记日志并丢该块（`dropped_chunks`）。队列满时 `submit` 立即返回、丢弃最旧未写块（`shed_chunks`，warning 日志），不会阻塞收包。任务收尾/失败路径的 `finalize_status`/`_fail_task`/`_load_task_config` 也用独立会话的 `_retry_on_lock`（6/4/6 次尝试）。
- **配置**：`NDR_CAPTURE_WRITE_QUEUE_CHUNKS`（默认 512，夹取 1–8192）、`NDR_CAPTURE_WRITE_DRAIN_SECONDS`（默认 30，夹取 0–600）；`writer.finish()` 超时返回 False 时 daemon 线程继续在后台提交，`finally` 不会丢下尚未关闭的线程。表见 [DEPLOYMENT.md](DEPLOYMENT.md) §6，排障见 [OPERATIONS.md](OPERATIONS.md) §8.4。
- **事件处理拆分**（`app/domains/detection/orchestrator.py`）：`_retry_on_lock`（仅锁错，最多 4 次尝试，线性退避 `0.25*(attempt+1)`）包裹独立的新会话步骤：`_flow_ids_once`、`_flow_apps_once`、`_dns_ids_once`、`_tls_ids_once`、`_file_av_once`。flow 的 IDS 告警先独立提交；应用识别在另一个短事务与重试周期中进行，失败只记日志，不再回滚已提交告警。所有步骤用完重试或非锁异常时记录异常并放弃该事件（总线无重放）。
- **告警关联逐规则隔离**（`app/domains/incidents/service.py`）：`handle_alert_event`/`sweep_rules` 先取启用规则 ID 快照（修正 `int(rid)` 取值），随后每条规则用独立 `session_scope` 重读 Alert/规则、跳过已关联/误报/已禁用项、各自提交；单条规则失败只回滚自身，后续规则继续。`sweep` 的 `now` 在循环前统一取值。
- **行为保持**：以上只围绕默认 SQLite 路径的锁争用与事务边界；不改变流程/告警数据契约，不引入 Redis/TSDB/Kafka 依赖。`app/core/events.py` 仍为单分发线程、队列满丢最旧的进程内 EventBus。

### 10.3 测试与 7M 库写锁压测（本机 Windows / SQLite 3.50.4 / 合成库）

- **定向回归**（cwd `src/backend`，`python -B -m pytest -o addopts="" …`）：新增 `tests/domains/test_capture_write_decoupling.py`（8）、`tests/domains/test_background_write_isolation.py`（5），连同 `tests/domains/test_analytics_lock_retry.py`（3）共 **16 passed**（35.68s）。覆盖：写线程在首块被阻塞时遥测仍累计 460 个包；注入 7 次锁错后三块按序提交且无重复/无丢块；队列满丢最旧（shed 2）但 submit 不阻塞；非锁错误只丢当前块；真实 `BEGIN IMMEDIATE` 持有 1.2s 期间后台重试并最终提交；flow IDS/应用识别/文件 AV 分别用全新会话重试；应用识别失败不影响 IDS 回滚；告警规则每条独立提交且失败不拖累后续（3 规则中 1 条失败仍提交余下规则）。
- **更大定向集**：`tests/detection tests/incidents tests/soc/test_incidents.py tests/soc/test_correlation.py` → **107 passed**（205.32s）。修复测试竞态与重跑定稿后，`tests/capture tests/domains/test_capture.py tests/domains/test_capture_write_decoupling.py tests/domains/test_background_write_isolation.py tests/domains/test_analytics_lock_retry.py` → **331 passed, 2 warnings, EXIT=0**（230.33s，日志 `output/bench/t6-storage/t18-final-tests.log`）。此前该 capture 集曾为 312 passed / 3 failed，重跑为 315 passed（226.79s）。3 个失败中 2 个是表总数断言 61→62：队友 TTS 新表 `tts_config` 导致，属 backend-system/t11 范围（最终复跑已无该失败，本轮未改其模型/断言）；1 个“偶发”已定位为测试只等第 16 条 `flow.created` 就断言同批 dns/tls/file/status 已到，而 `_persist_flow` 先发布 `flow.created`、EventBus 异步顺序消费。已只改测试为等整批事件到齐（含对应 `capture.status completed`）再做精确计数断言，修复后单测连跑两次通过（27.25s / 26.30s），最终整集 331 通过；产品发布顺序未改（`flow.created` 需先携带 flow id）。
- **7M 写锁压测**（`output/bench/t6-storage/stress18.py`，在 `ndr.db` 的副本 `t18-stress.db`（4,447,211,520 字节，7,000,000 flows）上；第一次结果已另存为 `stress18-run1-results.json`，对应 `stress18.log`，`stress18-results.json` 被第二次独立复跑覆盖）：一个独立 sqlite3 连接 `BEGIN IMMEDIATE` 持续持有写锁 **33.0s**，同时只读连接反复做全表计数扫描，使用真实 `_LiveChunkWriter` 与真实 `session_scope` 提交（每块仅做一个真实 ORM UPDATE：`packets_captured += len(packets)`、`flows_parsed += 1`，未跑完整报文解析器）。800 块×5 包，每 10ms 提交一块。第一次运行：

| 指标 | 结果 |
|---|---|
| `submit` 延迟（800 块，锁持有期间） | p50 0.0536 ms / p99 0.1234 ms / max 0.6474 ms，总 8.378 s；提交结束时队列积压 799 块、已写入 0 |
| 锁释放后最终写入 | committed 800、dropped 0、shed 0、lock_retries 1；`packets_final=4000`、`flows_final=800`、`drained=true`（`drain_elapsed_s=26.037`），`parity_ok=true` |
| 并发只读（7 次全表 `COUNT(*)` 过滤扫描） | 4906.1–5787.4 ms，0 错误（`last_rows=751073`），不是 24H 聚合页查询 |
| 全程墙钟 | 37.1 s；原始 `ndr.db` 未改动 |

- **独立复跑（退出码 0）**：`python -B output/bench/t6-storage/stress18.py 1> output/bench/t6-storage/stress18-run2.out 2> output/bench/t6-storage/stress18-run2.err` → `EXIT=0`（stderr 仍含预期的重试 warning 文本），`task_id=2`。结果与第一次同量级：submit p50 0.0474 ms / p99 0.1238 ms / max 0.299 ms，总 8.387 s；committed 800 / dropped 0 / shed 0 / lock_retries 1；`packets_final=4000`、`flows_final=800`、`drained=true`、`drain_elapsed_s=26.705`、`parity_ok=true`；并发只读 8 次全表扫描 4385.9–5347.5 ms、0 错误；wall 39.3 s。两次均满足 4000 包 / 800 个 flow 计数的写入对账，原始 `ndr.db` 未改动。

### 10.4 未验证边界与剩余风险

- **未在真实主机升级复测**：上述是本机合成库 + 模拟持锁的验证，不是真机负载的 SLA。真机 v1.0.12 的 `packets_stale`/`database is locked` 是否消除，须在升级后以并发 24H 查询 + 实时采集 + `/health` `recent_packets`/`packets_captured` 只读复验；本轮不声称真机问题已验收。
- **有界缓冲的代价**：队列满会丢最旧未写块（仅日志 + 内存计数，尚无 API 字段）；`finish()` 超时后后台 daemon 线程可能晚于任务 `completed/stopped` 状态继续写入，进程退出会丢内存中剩余块。队列不跨进程、不持久化，断电容错仍依赖已提交事务；未做磁盘 spool/outbox。
- **重试不是无限保证**：采集写线程仅对锁错无限重试；非锁错误丢当前块。事件总线处理器最多 4 次尝试，耗尽后该事件丢失（只记日志；EventBus 本身无重放）；应用识别失败不再回滚 IDS 告警，但该 flow 的 metadata 可能暂缺。其他周期任务/审计/分析写者仍各自直接写 SQLite，本轮未统一为单写队列；多 worker/多实例对同一 SQLite 的竞争同样未验证。
- **测试边界**：本轮未重跑全量 backend pytest（t17 时全量 5 失败分别属 https 证书与 ws 4401 用例，分别由 backend-system 与 t19 跟踪）；本轮最终通过的是上述定向集（capture 331 + detection/incidents/correlation 107），不等于全量后端。此前表总数 61→62 的外部失败属 TTS 表（t11），未改其模型或断言，最终复跑已无该失败。

## 11. t19 WebSocket 一次性票据与首个握手（2026-12-18）

### 11.1 现象与两个独立根因

- **真机只读证据（v1.0.12；队长采集，本轮未直连真机）**：并发 24H 重查询造成 SQLite 写锁期间，实时地理页重取 ws-ticket 9 次失败、端点返回 HTTP 500，浏览器陷入重连循环。这与 t18 的锁争用叠加，但发生在另一条热路径：一次性票据签发。
- **根因 A（票据签发写库）**：旧实现 `POST /api/v1/auth/ws-ticket` 在请求内 INSERT 新 `ws_tickets` 行并与审计写同一请求事务；数据库被其他写者锁住时，INSERT/commit 会等待 SQLite `busy_timeout=30s`，然后以 OperationalError 变成 HTTP 500。票据只需存活 30 秒且单次使用，无需为它等待持久写锁。
- **根因 B（首个 WS 握手冷启动）**：全量回归中首个真实 uvicorn 原始 WS 升级在 5s 读超时内等不到 101。临时 ASGI 探针显示请求进入后约 5s 纯 CPU 才调用 receive/accept，进程 CPU 时间同期增加约 7s；对主线程采样得到 `_IncludedRouter.effective_candidates → _build_effective_context → from_api_route → _populate_api_route_state → get_dependant → create_model_field → pydantic __init__`。本机 FastAPI 0.162.0 在首次路径匹配时惰性构建各已包含路由的 effective context；旧 `app/main.py` 把 `/api/v1/ws` 注册在健康检查与全部业务路由**之后**，于是第一个 WS 请求替所有 REST 路由构建依赖/模型，阻塞事件循环 7–8s；后续请求走缓存所以变快。不是票据校验逻辑，也不是机器负载。
- **根因 B 修复后的真实 uvicorn 探针（新库、warning 日志级别、原始 socket 握手四次）**：无 ticket → 101 于 **0.01s**；`?ticket=invalid-probe` → **0.00s**；随后无 ticket → **0.14s**；非法 ticket → **0.26s**，均先 101 再由应用关闭；脚本退出 0。（trace 级探针自身打印大量日志仍会放大首连到约 2.28s，不作为生产日志级别的时延。）

### 11.2 已落地改动（无新依赖/新表/迁移，默认开启）

- **路由前置**（`src/backend/app/main.py`）：把 WS 路由器在 `register_exception_handlers(app)` 之后、健康检查与域路由加载之前注册，移除列表尾部旧注册。鉴权、close 4401、订阅 scopes 与路径均未改变；先匹配到的仍是唯一 `/api/v1/ws` 路由。该改动只证明缩短首个 WS 路径，不声称其它 REST 首请求或全服务冷启动已整体优化。
- **进程内票据存储**（`src/backend/app/core/ws_tickets.py`）：`OrderedDict[token_hash, _Entry]` 受 `threading.Lock` 保护，保存 payload 副本与单调时钟过期点；`issue_ticket` 仅生成随机票据并入内存，`consume_ticket` 在同一锁内原子 pop（重放/未知/非法/超长输入返回 None），TTL 30s；`NDR_WS_TICKET_MAX_ENTRIES` 默认 10000（夹取 1–200000，非法值回默认），满时先清除已过期项，再淘汰最久未消费的票据并累计 `evicted`，首次及每 1000 次淘汰写 warning。
- **签发与审计分离**（`src/backend/app/domains/auth/service.py`）：`create_ws_ticket` 先写内存票据，再尽力写一条 `auth.ws_ticket` 审计；SQLite 连接在该函数内临时设 `PRAGMA busy_timeout=50ms`，finally 恢复先前值再 commit/close。正常无锁保留审计；锁等待或非锁异常时回滚并 warning（`ws ticket issued but audit ... skipped: database is busy` 等），仍返回 201 和票据。`consume_ws_ticket` 不再从数据库消费；沿用数据库 `WsTicket` 表只为模式兼容，不写新票据。
- **握手校验不变**：消费内存票据后仍从数据库读取 User/API Token，核验 active、角色、`token_version`、API Token 状态与 access 到期，再建连和周期复核；只是票据写入离开数据库热路径，并非所有鉴权不再依赖数据库。
- **健康诊断**：`GET /api/v1/health` 的 `components.websocket.server.ticket_store` 返回 `{backend:"memory", ttl_seconds:30, max_entries, outstanding, issued, consumed, expired, evicted}`，全部为非敏感进程内计数，无票据明文/摘要，重启归零。

### 11.3 本机验证证据

| 验证 | 结果 |
|---|---|
| 真实 uvicorn 原始握手探针（warning 级） | 见 §11.1：首次 101 0.01s，脚本退出 0；输出在 `output/bench/t6-storage/diag_ws_reorder_warn.out` |
| 最终 WS 定向回归（`tests/core/test_ws.py`、`tests/core/test_ws_ticket_resilience.py`、`tests/security/test_ws_and_auth.py`、`tests/security/test_ws_server_upgrade.py`） | **27 passed, 2 warnings in 74.56s**，EXIT=0；此前首例超时的 `test_raw_upgrade_without_valid_ticket_closes_4401` 本轮该用例 call **1.44s**（未放宽断言/超时） |
| 写锁下签发+握手（`test_ticket_issue_and_ws_handshake_survive_sqlite_write_lock`） | 另用独立 sqlite3 连接 `BEGIN IMMEDIATE` 持写锁：ws-ticket 返回 201，断言签发段 **<8.0s**，同期审计被跳过；锁释放前仍可用该票据连接、ping 得 pong；释放后新签发恢复写审计。单独运行 1 passed（21.51s，用例 call 13.42s 包含签发、WS 握手/ping 与清理，不是单次 POST 时延） |
| 其他票据单测 | 8/8 通过：原子单次消费、返回 payload 拷贝、TTL/计数、容量淘汰与环境夹取、8 线程并发仅 1 胜者、非正 TTL 拒绝、正常审计落库且不存票据明文、异常后恢复池连接 busy_timeout |

### 11.4 未验证边界与剩余风险

- **未真机复验**：没有在生产主机升级后并发 24H 查询下实测 ws-ticket 201 时延与浏览器重连；上述为真实 uvicorn 的本机探针、SQLite 独立持锁用例与 TestClient 定向测试，不是生产 SLA。
- **单进程限制**：票据、计数与淘汰都是进程内状态，只支持默认单 uvicorn worker；多 worker 时票据不能跨进程消费，多实例/Redis 共享票据**未实现**。重启/崩溃使未消费票据提前失效（30s TTL 内客户端重取）；容量不足或调小上限会淘汰旧票据并导致 4401，健康计数可辅助定位。
- **审计可能缺失**：锁期间签发成功但审计被跳过，warning 与审计缺口是预期降级，不应据此重试签发刷接口；没有持久 ticket outbox，也不能用数据库里的旧 `ws_tickets` 行恢复。
- **握手仍读库**：极端数据库/连接池不可用时，握手用户/API Token 校验与后续建连仍可能失败；本轮只移除了签发时的票据 INSERT 及其锁等待，不保证所有鉴权路径独立于数据库。
- **冷启动边界**：仅基准化并修复首个 WS 路径；其它 REST 路由首次命中、整体应用启动、主机反代 TLS 延迟未测。探针 trace 日志级别不代表生产；升级后用 warning/info 级日志复测。
- **测试范围**：最终通过的是上述 WS 定向 27 例（以及各任务定向集），本轮不等同全量 backend pytest；全量收尾由 t6 在相关改动稳定后运行。两个 warning 为既有的 Starlette/httpx 弃用提示与 logs/parser.py 原始字符串 SyntaxWarning，不是本任务改动。

## 12. t6 合成库搜索基准与优化边界（2026-12-18）

### 12.1 数据、方法与口径

- 数据集与环境同 §9.1：`output/bench/t6-storage/ndr.db`，7,000,000 flows / 100,000 alerts / 2,000 assets，seed 20261218，anchor `2026-12-17T18:00:00Z`，文件 4447.2 MB；本机 Windows、Python 3.14.3、SQLite 3.50.4，单进程串行、`NDR_DASHBOARD_CACHE_TTL=0`、`NDR_CACHE_BACKEND=memory`、repeat=1。24h 窗口 `[2026-12-16T18:00:00Z, 2026-12-17T18:00:00Z)`（约 679 万行）。单样本、合成数据，不是生产 SLA，也不是真机复测。
- 工具：`src/scripts/bench_storage.py run --db output/bench/t6-storage/ndr.db …`。`--legacy` 只把搜索实现切回旧 SQL（facets 为逐字段 6 条 GROUP BY；单 scope 的 total 为 `count(*) OVER ()`），其余路径相同。`--case-timeout` 用 SQLite interrupt 中断并丢弃部分结果，报告 `TIMEOUT>Ns` 与 `result_digest:null`；超时不记成功，也不把 SQL 语句计数当成功样本。被中断语句可能在 stderr 打 traceback，这是超时取证的一部分。

### 12.2 已落地的低风险查询与缓存改动

- `/search/facets`：flows 的 6 个分面字段由 6 条独立 GROUP BY 合并为一条 CTE + `UNION ALL` + `row_number()` top-10；仍逐字段返回相同的 top-10 与并列排序（count 降序、值文本升序）。
- 单 scope 检索：`total` 由 `count(*) OVER()`（物化全部匹配行）改为同条件的不相关标量子查询，分页只取一页；排序、offset/limit 与 total 含义不变。多 scope（`scope=all`）仍每个 scope 各一条查询，共 7 条。
- 仪表盘缓存：可选 Redis L2 快照缓存（默认 `memory`，fail-open，不增加默认依赖）；同一快照的并发等待上限由固定 30s 改为 `NDR_DASHBOARD_INFLIGHT_WAIT` 默认 120s。配置、降级矩阵与 TSDB/Kafka 评估见 [STORAGE_ARCHITECTURE.md](STORAGE_ARCHITECTURE.md)；默认仍为 SQLite，无新表、无新默认依赖。
- t17/t18/t19 同轮后续落地与验证：大库长窗口快照（§9）、读写/采集锁隔离（§10）、ws-ticket 内存化与首个 WS 握手（§11）。本节只主张 t6 搜索基线与上述查询/缓存改动的结果，不把后续任务当成本任务前后对比。

### 12.3 smoke（30k flows / 300 alerts / 50 assets）前后对比

| 用例 | legacy (ms) | 当前 (ms) | SQL/次 legacy→当前 | 结果 digest（相同） |
|---|---:|---:|---|---|
| traffic_24h | 1538.80 | 1480.32 | 2→2 | 6c8e26d3d29ca5b0 |
| geo_24h | 5533.05 | 5287.54 | 5→5 | b8a918f1e1e3e3e0 |
| topology_24h | 299.12 | 302.39 | 4→4 | ef6ba77efbfbdb75 |
| alerts_stats_24h | 9.13 | 9.69 | 1→1 | d4e12302f035b8de |
| search_facets_flows_24h | 1007.81 | 1010.63 | 6→1 | 40188eeef460ff73 |
| search_facets_flows_q（TLS） | 4726.74 | 4653.41 | 6→1 | a9e08798f3a892e8 |
| search_default_all_24h | 1023.79 | 57.93（-94.3%） | 7→7 | c7df9f1fb14e3af7 |
| search_flows_page2 | 1120.22 | 9.09（-99.2%） | 1→1 | 83dff0c4c25e4394 |

- 证据：`output/bench/t6-storage/smoke-before.json`（legacy）与 `smoke-after.json`（当前）；8/8 用例 digest 相同（`compare` 全部 equal）。小库上 facets 的墙钟差异是噪声，不能据此宣称分面加速；可确认的是 SQL 次数 6→1 与分面输出逐项一致。

### 12.4 7M flows / 100k alerts 的 24h 前后结果（本轮 attempt 2 重测）

| 用例 | legacy (ms) | 当前 (ms) | 当前 SQL/次 | 结果 |
|---|---:|---:|---:|---|
| search_flows_page2 | `TIMEOUT>300.0s`（median 300121.26） | 2583.70 | 1 | digest c93f7755e49efb1a |
| search_default_all_24h | `TIMEOUT>180.0s`（median 182516.05） | 2533.53 | 7 | digest 29bf27809f56f4c0 |
| search_facets_flows_24h | `TIMEOUT>420.0s`（median 420026.12） | `TIMEOUT>420.0s`（median 420187.52） | 未完成（0 成功样本） | 两边均无 digest，部分结果已丢弃 |

- 证据文件（`output/bench/t6-storage/`）：`before-page2-a2.json`、`after-page2-a2.json`、`before-default-a2.json`、`after-default-a2.json`、`before-facets-a2.json`/`before-facets.json`、`after-facets-a2.json` 及同名 `.log`/`.err`。超时用例的 median 含中断返回延迟，应读作「至少超过超时阈值」，不能当作完整执行时间；以 180s/300s 阈值对比当前成功耗时，分别至少约 71×/116× 的吞吐差（单样本，仅此合成库）。
- **分面未解决的边界**：当前实现已从 6 条 SQL 降为 1 条，但该 7M 随机高基数合成库上完整 24h 的 6 字段 top-10 仍在 420s 内未完成，旧实现同样超时，因此**大库完整分面没有可证实的墙钟收益**。`after-facets-a2.err` 的 traceback 显示被中断的正是新 CTE 单语句（SQL 计数 0 是因为超时不记成功样本），不是降级成功结果。本轮不把 facets 标为已修复；根因是大表多高基数维度 GROUP BY 的计算量，不是单纯语句往返次数。后续可选方向（未实现）是按数据量/端点降级为异步任务 + 结果缓存，或在再评估条件触发后引入列式/时序聚合，须另行验收。
- **其他边界**：7M 的 `search_facets_flows_q`（含 `q` 的关键字 LIKE）未完整测；flows 文本列 LIKE 无可用索引，本轮未声称解决。`alerts_stats` 仅有小库 smoke；本轮未单独测 7M 告警统计。页面长窗口（traffic/geo/topology 24h）的同步旧路径在 7M 上 >7.5 分钟被中止，t17 快照改造后的结果见 §9（冷等待占位约 8s；后台构建 140.72/34.59/70.34s；warm traffic 1.18/0.43ms、geo 4.98/4.94ms、topology 5.58/5.33ms；快照/热响应 digest 3/3 一致）。
- **前后结果一致性口径**：smoke 的 8 个用例 legacy/当前 digest 全部一致；7M 的 legacy 超时、没有 digest，故 7M 只能证明当前结果成功返回且有 digest，不能声称与旧实现逐字节比对。测试侧的等价断言由 `tests/search/test_search_facets_pushdown.py`、`tests/search/test_search_performance.py` 等覆盖（见本轮最终报告）。
### 12.5 本轮回归验证

- t6 定向回归（2026-12-18 07:19，cwd `src/backend`，`PYTHONUTF8=1 PYTHONDONTWRITEBYTECODE=1 python -B -m pytest -o addopts="" -q -p no:cacheprovider --tb=short tests/search tests/soc/test_dashboards.py tests/core/test_dashboard_cache_perf.py tests/core/test_dashboard_query_pushdown.py tests/core/test_perf_improvements.py tests/core/test_perf_indexes.py tests/core/test_cache_store_redis.py tests/core/test_dashboard_long_snapshots.py`）：**73 passed, 2 warnings in 86.91s**，退出码 0；日志 `output/bench/t6-storage/t6-final-targeted.log`。2 个 warning 是既有的 Starlette/httpx 弃用提示与 `app/domains/logs/parser.py:905` 的 SyntaxWarning，不是失败。该集合包含 facets 逐项等价与单语句断言、搜索分页/性能、Redis 降级假模块、仪表盘缓存/索引与 t17 长窗口快照回归。
- 全量 backend pytest（2026-12-18 07:21–08:07，`python -B -m pytest -q -p no:cacheprovider --no-header`，cwd `src/backend`，日志 `output/bench/t6-storage/full-t6-rerun.log`）：**退出码 1，2732.9s，2 个失败 / 其余通过**。2 个失败均在 `tests/distributed/test_distributed_api.py`，不属于 t6 搜索/缓存断言：
  - `test_ingest_idempotency_checksum_gzip_limits_and_partial`：断言 `flow_row.meta == {"probe_flag": True}`，实际多了异步写入的 `app_identification`（HTTP 应用识别注解）。
  - `test_ingest_flow_and_alert_dedupe`：断言合并后 `meta.extra == 1`，实际为 `probe_flag` + `app_identification`，`extra` 不在结果中；时序上异步应用识别以旧 metadata 快照回写，覆盖了随后合并的 `extra`。
  - 归属证据与边界：两例在隔离单跑 `2 passed, 5 deselected`（28.31s，`distributed-triage.log`），整个 `test_distributed_api.py` 单跑 `7 passed`（37.33s，`distributed-api-triage.log`），仅在全量顺序/时序下暴露。应用识别实现与 `app_engine.py` 在本轮 t18 之前已存在于共享工作树，旧分布式测试仍作精确 metadata 断言；t18 的独立事务/重试改变时序，可能放大竞态，未做回退实验证明因果。本轮 t6 不修改其他域实现或测试，不把全量标为通过；该项需由检测/分布式归属方将应用识别改为不丢并发键的原子 metadata 更新，并同步异步注解的测试契约后复验。失败日志中的两个临时测试令牌已脱敏（未进入产品代码或文档）。
- **授权后的原子修复与复验（2026-12-18 08:33）**：上述 2 个失败是真实的 metadata 丢键竞态，不是 flaky。经 Captain 在 t6 内显式授权收口，`app/domains/detection/service.py` 的 `identify_apps` 对持久化 ORM Flow 改用 SQLite `json_set(coalesce(metadata, json('{}')), '$.app_identification', json(...))` 单键更新，分布式 `app/domains/distributed/service.py` 的 `_merge_flow` 逐 incoming key 用 SQLite `json_set` 原子合并；两者不回写基于旧快照的整份 metadata。非 SQLite 方言与非持久化 Flow 仍走原 Python 合并回退路径，原子性只在 SQLite 持久化路径验证。旧的两例分布式 ingest 测试改为 `_wait_flow_app_identification`（最多 10s）等待异步应用识别完成，再断言 `probe_flag`/`extra` 与 `app_identification` 同时存在；新增 stale Session 双向回归：`tests/distributed/test_distributed_api.py::test_flow_metadata_merge_preserves_concurrently_committed_app_identification`（旧 probe 会话提交重复合并不得覆盖并发提交的 app 注解）与 `tests/detection/test_app_signatures.py::test_identify_apps_atomic_merge_preserves_concurrently_added_metadata`（旧识别会话提交注解不得覆盖并发提交的 `extra=1`）。
- 修复后定向命令（cwd `src/backend`，`PYTHONUTF8=1 PYTHONDONTWRITEBYTECODE=1 python -B -m pytest -o addopts="" -q -p no:cacheprovider --tb=short …`）：`tests/distributed` → **45 passed, 2 warnings in 275.13s**，退出码 0（`distributed-final-t6.log`）；`tests/detection tests/domains/test_background_write_isolation.py tests/domains/test_capture_write_decoupling.py tests/domains/test_analytics_lock_retry.py` → **86 passed, 2 warnings in 100.33s**，退出码 0（`detection-final-t6.log`）。四个原子回归节点聚焦首跑 3 passed / 1 failed（新反向用例误用 `Query.scalar_one()`），改 `.scalar()` 后新增反向节点单跑 **1 passed in 25.23s**；`atomic-meta-focused.log`、`atomic-meta-reverse.log`。2 个 warning 仍是既有 Starlette/httpx 弃用与 logs/parser 转义提示。
- **全量口径边界**：修复后只做了上述 45+86 的定向复验，未再跑一遍 45 分钟全量 backend pytest；修复前全量的 2 个失败及其记录保留在上文，全量整体不宣称全绿。基准、锁隔离、ws-ticket 与本次 metadata 合并均未在真机复验；t6 对真机的原始证据仍来自 Captain 的只读采样。

## 13. t21 同步 traffic 覆盖聚合、刷新闸门与热路径写入治理（2026-12-18）

### 13.1 数据、环境与口径

- 仍使用 §9/§12 的合成库 `output/bench/t6-storage/ndr.db`：7,000,000 flows / 100,000 alerts / 2,000 assets（seed 20261218，anchor `2026-12-17T18:00:00Z`），24h 窗口 `[2026-12-16T18:00:00Z, 2026-12-17T18:00:00Z)` 约 679 万行。本机 Windows、Python 3.14.3、SQLite 3.50.4，单进程、串行、`NDR_DASHBOARD_CACHE_TTL=0`、`NDR_DASHBOARD_SNAPSHOT=0`（测同步 traffic 路径）、单样本。属于合成基准，不是生产 SLA，也未做真机复测。
- t21 在 scratch 库新增覆盖索引 `ix_flows_traffic_cover(start_time, protocol, app_protocol, direction, dst_port, bytes_total, packets_total, src_ip, dst_ip, src_asset_id, dst_asset_id)`：建索引 32.22s，文件从 4447.2 MB 增至 5072.2 MB（+约 625 MB），行数不变。索引定义已进入模型和启动时的幂等索引迁移；大库升级要预留维护时间与磁盘。

### 13.2 traffic 同步聚合适配与等价性

- 旧的 Python 累计路径先读约 679 万条原始 Flow 行（12 列）再在内存中构造分布、时间线、会话/资产/端口排行；扫描计划会走 `ix_flows_start_time` 并逐行回表。t21 改为覆盖索引上的 SQL 聚合（KPI、协议/应用/方向、时间桶、端口、会话、资产共 8 个聚合 + 资产查询；响应形状不变）。Geo/Topology 原有的覆盖 SQL 与 t17 快照保持不变。
- 等价性发现并修正了两处真实语义偏差：① 资产聚合内外层曾复用 `bytes_out/bytes_in` 名称，导致排行按流数而非总字节排；现在按出站+入站字节总数降序、并列资产 ID 升序，并补了「内层流数最多但总字节不是前十」的回归。② 端口原先同流数时按插入 `id` 破并列，而旧 Python `Counter.most_common` 沿 `start_time` 扫描首次出现的顺序；现在 `ORDER BY flows DESC, MIN(start_time) ASC, dst_port ASC`，并补了「低 id 端口但更晚开始时间」的回归。
- 合成库的最终语义字段全部等价：`t21-diff-new.json` 与 `t21-diff-old.json` 的逐字段 diff 只有 `generated_at`（运行时刻不同），见 `t21-diff3.log`；`top_conversations` 在该数据上一致，但极端并列次序未单独做回归，非 SQLite 方言/缺索引时回退旧 ORM 正确性由代码分支与定向查询回归覆盖，未做各后端真机测试。

### 13.3 traffic 7M 同步路径实测（单样本，ms）

| 运行 | 路径 | median_ms | SQL/次 | 结果摘要 | 依据 |
|---|---|---:|---:|---|---|
| t21 基线（索引已建，旧 ORM 累计） | Python 逐行扫描 | 123350.90 | 2 | `0eb83b1d729070d1` | `output/bench/t6-storage/t21-before-traffic.json` |
| t21 最终（同一库） | 覆盖索引 SQL | 54132.78 | 9 | `0eb83b1d729070d1`（相同） | `after-traffic-t21.json` |
| 相邻等价性运行（同进程先新后旧） | SQL → ORM | 56337.4 → 69173.7 | —（自有计时脚本） | 原始 JSON 仅 `generated_at` 不同 | `t21-diff3.log`、`t21-diff-new.json`、`t21-diff-old.json` |

- 对 t21 开头同一库的旧路径基线，最终优化墙钟下降约 56.1%（123.35s → 54.13s，约 2.28× 吞吐）；但在紧接着的同进程「先新后旧」对照里（很可能有缓存变暖），新 56.34s、旧 69.17s，优势约 18.6%。单样本受页缓存/运行顺序影响，两个口径都保留，不把 56% 当作稳定保证。基准摘要值 `result_digest` 是归一化结果；diff 脚本对原始 JSON（含 `generated_at`）取 hash，故原始 hash 不同而字段仅时间不同。
- 本轮没有重新测 geo/topology 的同步 24h 或在默认开启快照时的冷构建；§9 的 t17 快照数据是改造前口径，t21 只新增覆盖索引/刷新治理，未声明其墙钟已复测。完整 24h facets、关键字 `q` LIKE、7M alerts_stats 的未解边界仍同 §12，不因本节改变。

### 13.4 同时落地的其他低风险改动与边界

- **后台重聚合刷新闸门**：`long_snapshots._BUILD_GATE` 让同一进程所有快照键共享串行重建（排队键保留单飞 event，调用方仍先拿旧快照或 `computing` 占位）；成功构建后 `NDR_DASHBOARD_SNAPSHOT_MIN_REFRESH`（默认 30s）内不再重建同键，避免 TTL 短于构建耗时引发刷新风暴。单飞等待者仍按既有 `NDR_DASHBOARD_SNAPSHOT_WAIT`/inflight 上限，不把排队等待当作并行加速。定向单测覆盖跨键串行与最小刷新跳过；未在 7M 上重新压测多键并发，也未真机复验。
- **API 令牌用量离开鉴权热路径**：`authenticate_api_token` 只做校验并在内存登记；daemon `ndr-api-token-usage` 将同令牌的待写状态合并，按 `NDR_API_TOKEN_USAGE_INTERVAL`（默认 60s，1–3600）节流后由独立会话写 `last_used_at`/`last_used_ip`。请求不因该辅助 UPDATE 等 SQLite 写锁，令牌响应/鉴权语义不变；代价是用量是最终一致，进程退出可能丢失尚未写出的最后时间，写失败只在下次使用且过间隔后再尝试；不把该字段当审计证据。
- **采集进度不为写锁冻结（t21 首次实现，t24 修正分析时序）**：实时写线程在 SQLite 上用 `BEGIN IMMEDIATE` 等写者槽位，避免读后升级事务在其它写者提交后立即 `SQLITE_BUSY_SNAPSHOT` 反复空转；任务/健康响应的 `packets_captured`/`bytes_captured` 以内存中「已分析减已失败丢弃」的有效值与 DB 已提交值取最大（overlay）。t21 在等锁后才分析，外部长期持锁时 overlay 仍冻结；t24 把短读（任务存在性、TLS 密钥）与纯内存分析前移到等锁之前并立即计一次 overlay，写者槽位只用于持久化预计算结果，重试不重复分析/计数，见 §13.6。它展示真实分析进度，不是无丢失承诺：队列满仍会按 t18 策略丢弃最旧块，失败块会从 overlay 扣除，进程退出/重启以持久值为准；`flows_parsed` 不加 overlay，其他数据库方言不走该 SQLite 取舍。真机高并发写锁复验仍待发布后完成。
- **探针统计批处理化与部分索引**：`/distributed/stats` 的 `batches_24h`/`bytes_24h`/`last_batch_at` 改为按状态 SQL 分组（SQLite 优先 `ix_ingest_batches_received_at`，出错/旧库回退分组 ORM）；新增 `ix_flows_probe_created_at`、`ix_dns_records_probe_created_at`、`ix_tls_sessions_probe_created_at`、`ix_alerts_probe_created_at`、`ix_recovered_files_probe_created_at` 与 `ix_log_entries_probe_created_at`（仅探针行，条件见模型）服务 24h 记录计数。语义回归覆盖状态计数、字节和与最近批次时间；未做 7M 上 `/distributed/stats` 前后墙钟或索引体积测量，不声称具体加速倍数。

### 13.5 本轮验证与剩余边界

- t21 定向回归（cwd `src/backend`，`PYTHONUTF8=1 PYTHONDONTWRITEBYTECODE=1 python -B -m pytest -o addopts="" -q -p no:cacheprovider --tb=short`，14 个文件：`tests/core/test_dashboard_query_pushdown.py`、`test_dashboard_long_snapshots.py`、`test_dashboard_cache_perf.py`、`test_perf_indexes.py`、`test_perf_improvements.py`、`test_token_usage_async.py`、`test_api_tokens.py`、`test_cache_store_redis.py`、`tests/soc/test_dashboards.py`、`tests/domains/test_capture_progress_t21.py`、`test_capture_write_decoupling.py`、`test_analytics_lock_retry.py`、`test_background_write_isolation.py`、`tests/capture/test_capture_health_recovery.py`）：**108 passed, 2 warnings in 72.05s**，退出码 0；日志 `output/bench/t6-storage/t21-targeted.log`。
- 探针分布式定向：`tests/distributed/test_distributed_center.py` → **7 passed, 2 warnings in 15.56s**，退出码 0；日志 `output/bench/t6-storage/t21-distributed.log`。两个 warning 是既有的 Starlette/httpx 弃用与 `app/domains/logs/parser.py:905` SyntaxWarning，不是失败。
- **首轮 t21 全量发现并收口 2 类问题**（`full-t21.log/err`，退出码 1，1038.0s，5 failed）：① 4 个采集用例（`tests/capture/test_capture_api.py` 与 `tests/domains/test_capture.py` 各 2 个）报 `GET /api/v1/capture/tasks` 响应校验 `input: None`。根因是 t21 给列表响应套 overlay 时把 `return paginate(...)` 误缩进到 `else`，默认 `-created_at`（降序）分支无返回；已恢复缩进并新增 `test_task_list_default_descending_returns_items_with_overlay` 验证默认列表返回条目、按创建时间/ID 降序且带计数字段。② `tests/logs/test_sources.py::test_udp_and_tcp_can_share_same_port` 的 TCP 监听报 `WinError 10013`（Windows 保留端口，非 TCP 10048 冲突）。旧测试 `_free_port` 只探测 UDP，选到了 TCP 不能绑定的临时端口；只改测试辅助为该用例同时探测 UDP/TCP `127.0.0.1` 可绑定端口，并在断言失败时保留响应正文，不改日志监听产品代码。首轮日志里的临时 Bearer 已脱敏。
- **修复后复验**：4 个失败采集节点 + `tests/domains/test_capture_progress_t21.py`（3 个用例，含新增列表回归）→ **7 passed, 2 warnings in 17.66s**，退出码 0，`output/bench/t6-storage/t21-fail-focused.log`；日志端口共享测试连续 3 次 → 各 **1 passed**（9.53s / 9.37s / 9.51s）。最终再跑完整后端 `pytest -q -p no:cacheprovider --no-header`（日志 `full-t21-rerun.log`）：**1354 个进度点全部通过、无 F/E，退出码 0，1176.4s**；3 个 warning 为既有 Starlette/httpx、parser 转义字符串与离线升级夹具 zip 重名，不是失败。这是修复后的最终全量口径；仍需真机复验与独立验收，不把本机全量绿当发布通过。
- 未完成/未验证：上述是本机定向与合成基准；真机 v1.0.12 上需复测 API 令牌轮询/并发 24H 下的响应延迟、采集进度、24h traffic 与刷新闸门。未追加新的 TSDB/Redis/Kafka 部署或真实服务验证；默认仍 SQLite + 内存缓存，不新增默认依赖或表。

### 13.6 t24 写锁等待前完成纯内存分析（t22 QA 缺陷修正）

- **缺陷与根因**：t22 QA 在真实系统上发现，外部连接用 `BEGIN IMMEDIATE` 持续持锁约 36s 时，真实 `_LiveChunkWriter` 的 `analyzed_packets`/任务与健康响应 overlay 不前进，解锁后才跳变（未丢包）。原因是 t21 的 `_write_chunk` 先进入 `BEGIN IMMEDIATE` 等写者槽位，再调用 `_process_task` 读取 TLS 密钥并分析；写锁等待发生在分析及 overlay 回调之前，因此 t21 的进度承诺在长期写锁下并不成立。
- **t24 时序**：写线程先调用 `_pre_analyze_live_chunk`：独立的短 `SessionLocal` 只读会话确认任务仍存在并读取 TLS key map，关闭会话后由 `_analyze_packets_with_tls` 做纯内存分析（无数据库会话/事务）；随后分析总量立即回调 overlay **一次**，再进入带 `BEGIN IMMEDIATE` 的持久化循环，将同一份预计算 `analysis` 传给 `_process_task(..., analysis=analysis)`，不再调用分析器或 `on_analyzed`。锁错误重试复用同一对象，不重复计数；分析失败只增加 `dropped_chunks`，不增加已分析/有效值；预分析发现任务已删除返回 `None` 并只记丢弃块；预分析后、取得写锁前任务才被删除时在事务内扣除该块已加的分析计数并记丢弃，维持旧语义。演示/回放调用方不传 `analysis`，仍在原 `_process_task` 路径分析。
- **真实回归（无 fake writer/analyzer）**：`tests/domains/test_capture_progress_t21.py::test_real_writer_analysis_advances_under_external_sqlite_write_lock` 用真实 UDP 帧、真实分析器、真实 `_LiveChunkWriter`/WAL；先经同一写线程提交 10 包基线，再由独立 sqlite3 连接 `BEGIN IMMEDIATE`，提交 2/3/1 包三块。断言：外部锁仍持有、`lock_retries==0`、`committed_chunks==1`/已提交包数仍为基线 10 时，`analyzed_packets==12`（字节同理），`live_counter_overlay`、`_task_response` 与 `_health_task_row` 都显示 12；而数据库持久值仍为 10。释放锁后全部 4 块提交，已分析/已提交均为 16 包且字节相等、`dropped_chunks==0`/`shed_chunks==0`、持久 `packets_captured==16` 且字节等于真实帧总字节、`flows_parsed==16`；退出后内存写线程注销。该用例证明持锁期间可观察进度，不替代真机 36s 复测。
- **其余回归**：同文件的 fake 用例更新为断言写线程让 `_process_task` 跳过分析并接收预计算结果；一次锁失败后两次持久化调用收到**同一个** `analysis` 对象、分析器仅调用 1 次、`lock_retries==1` 且不重复计数；持久化非锁异常仍将已分析计入再记为丢弃，使有效 overlay 归零。该文件 **4 passed, 2 warnings in 13.03s**，退出码 0。
- **定向复验**：cwd `src/backend`，`PYTHONUTF8=1 PYTHONDONTWRITEBYTECODE=1 python -B -m pytest -o addopts="" -q -p no:cacheprovider --tb=short`，范围 `tests/capture`（全目录）+`tests/domains/test_capture_progress_t21.py`/`test_capture_write_decoupling.py`/`test_background_write_isolation.py`/`test_analytics_lock_retry.py`/`test_capture.py`+`tests/soc/test_incidents.py`/`test_correlation.py`+`tests/core/test_events_alerts.py`/`test_health.py`/`test_bytecode_hygiene.py`：**365 passed, 2 warnings in 167.67s**，退出码 0；日志 `output/bench/t6-storage/t24-targeted.log`（2 warnings 为既有 Starlette/httpx 弃用与 logs/parser.py 转义提示）。本节点未重跑完整后端全量；t24 未在真机/36s 外部锁场景复跑，也未复测其它数据库方言。
- **剩余边界**：overlay 仍是每块分析完成后一次性前进，不是逐包实时计数；分析本身在后台写线程同步执行，若单块 CPU 分析很长，该块完成前不会显示部分进度。写线程在等锁前已分析的数据仍占内存队列；长期持锁下队列满时沿用 t18 丢弃最旧块策略，overlay 扣除丢弃块，仍不是无丢失承诺。SQLite WAL 的只读短会话不等写者、保证的是单机单写者；其它方言未走该取舍。`flows_parsed` 仍不加 overlay，持久值才是重启后的唯一依据。

## 14. t27 采集写线程组提交、WAL 维护与快照调度（2026-12-18）

真机 v1.0.14 反馈：约 12k pps、80 块/s 的实时采集在 8s 内 0 条 flow 提交，WAL 增长到 7662MB，24H 快照长期 stale。本轮定位到三类放大：每块一次事务/提交、逐行 ORM 插入，以及长读窗口期间 WAL 无界增长；另加自适应快照调度。全部为后端内部实现与加性观测字段，无破坏性 API 变更。

### 14.1 合成基准方法

- 数据集：临时 SQLite WAL 库（真实 `_LiveChunkWriter`、真实 `_process_task`/`persist_analysis_bulk`、真实事件总线与订阅者）；每块 200 包 ≈ 20 条合成 flow（按真机约 10 包/流折算），含 http/meta 等真实字段与子行（DNS/TLS/文件为空）。用 `output/bench/t6-storage/bench27_writer.py` 以固定速率提交，patch 掉 `_pre_analyze_live_chunk`（返回合成 `AnalysisResult`）与 `_store_generated_pcap`，只测分析后到提交的写链路。
- 环境：本机（Windows、Python 3.14、SQLite 3.50）与团队其它任务共享 CPU/磁盘；所有数字是**合成负载**，不代表真机 SLA；真机数据面验收结果见第 17 节。

### 14.2 改动与逐语句成本

| 语句/阶段 | 优化前 | 优化后 | 说明 |
| --- | --- | --- | --- |
| `INSERT INTO flows`（20 行/块） | ORM `add_all` ≈ 102ms/块 | Core executemany ≈ 3.0ms/块 | `insert(Flow).returning(id, sort_by_parameter_order=True)`；`None` 且有服务端默认值的列跳过不写；子行仍 ORM flush |
| `COMMIT` | 每块一次 | 每 8 块一次（`NDR_CAPTURE_GROUP_CHUNKS`，默认 8，夹取 1–64） | 组提交：单 `BEGIN IMMEDIATE` 内每块一个 SAVEPOINT |
| 计数器 | 每块 `UPDATE capture_tasks` + 每块 status 事件 | 每组一次 Core `UPDATE ... +delta` + 一次事件 | `set_committed_value` 保持 identity map，不触发 ORM flush |
| SAVEPOINT/RELEASE | 每块两层（外层 + `persist_analysis_bulk`） | 每块一层 | 外层冗余 savepoint 移除；每条编译开销约 0.22ms，节省 ≈1.2ms/块 |
| 事件负载 | 每块 20 个事件逐条构建 | 不变 | `build_event`/`_flow_payload`/`topic_for_event` 合计约 0.6ms/块 |

缺陷修复：SQLAlchemy 对 SAVEPOINT 回滚也会触发 `after_rollback`，而 `core/events.py` 的 `_discard_pending_events` 会清空整个 PENDING_EVENTS_KEY 列表，导致组内某块失败时把**已成功块**待提交事件一并丢弃。现每块失败前快照并恢复该列表，只丢弃失败块自己的事件（回归见 `tests/core/test_events_batch_t27.py` 与写线程失败块用例）。

### 14.3 吞吐结果（同机、共享负载）

| 场景 | 提交速率 | 实测提交速率 | shed | dropped | 事件 | 备注 |
| --- | --- | --- | --- | --- | --- | --- |
| 组提交前（仅批量插入） | 170 块/s | 42.0 块/s | 7167 | 0 | 60660 received，dropped 0 | 队列积压来自提交慢 |
| 组提交后 20s 采样 | 200 块/s | 166 块/s | 679 | 0 | 66836 dispatched，dropped 0 | 短窗口峰值 |
| 组提交后 60s 持续 | 150 块/s | 115.3 块/s | 1562 | 0 | 149817 dispatched，dropped 0 | 60s 内库增长到约 14.9 万 flow，容量回落到约 115–124 块/s；未达 150 目标 |
| 组提交后 60s 真机上限 | 80 块/s | 79.9 块/s | **0** | 0 | 98668 dispatched，dropped 0 | 零丢弃；drain 0.3s，commit_ms_avg 21.6 |

日志：`output/bench/t6-storage/t27-bench-60s.log`、`t27-bench-60s-80.log`。`ok:false` 只是脚本内置“≥150 块/s”自检，不是写入失败。诚实结论：20 条 flow/块的合成负载下稳定容量约 **115–166 块/s**（随共享机负载波动），60s 持续未达 150；真机实际 50–80 块/s 区间**零丢弃**已验证。剩余成本是不可再压的 20 行 × 约 17 个索引插入（≈3ms）、组提交 fsync（≈3–4.5ms/组）与每块事件负载构建。

### 14.4 WAL 与快照调度

- `app/core/wal.py`：新连接持久设置 `PRAGMA journal_size_limit`，`NDR_SQLITE_JOURNAL_SIZE_LIMIT` 默认 268435456（256MiB），夹取 1KiB–1GiB；后台维护线程每 `NDR_SQLITE_CHECKPOINT_INTERVAL_SECONDS`（默认 30s，0.25–3600）执行 PASSIVE checkpoint，只有 `busy=0` 才尝试 TRUNCATE，专用连接 50ms busy timeout；`NDR_SQLITE_CHECKPOINT=0` 可关。失败仅记录，不阻塞业务会话、不抛错。
- `/health` 的 `components.database.wal` 为加性字段：`{supported, enabled, path?, wal_size, journal_size_limit, interval_seconds, checkpoint:{last_attempt_at,last_checkpoint_at,last_success_at,last_mode,last_busy,log_frames,checkpointed_frames,last_error,attempts,successes,failures,truncate_attempts}}`。
- `long_snapshots.py`：记录每个 key 最近成功/失败构建耗时；`min_refresh_for(key)=max(env, duration×factor)`、`cooldown_for(key)=max(env, failed_duration×factor)`，`NDR_DASHBOARD_SNAPSHOT_REFRESH_FACTOR` 默认 1.0（1.0–10.0），显式 0 禁用；构建仍全局串行（`concurrency=1`），失败冷却避免重建风暴。`snapshot_stale=true` 只在返回**旧**快照时出现，新快照不写该键。
- `/health` 的 `components.event_bus` 保留原订阅者并新增批量消费统计：`batch_subscribers, batches, high_water, failed, last_error, queue_capacity, max_batch`，连同 `queued/published/dispatched/dropped` 与 `queue_depth`。

### 14.5 回归与边界

- 定向回归：`tests/core/test_events_batch_t27.py`、`tests/core/test_snapshot_schedule_t27.py`、`tests/core/test_wal_t27.py`、`tests/domains/test_capture_batch_persist_t27.py`、`tests/domains/test_capture_progress_t21.py`、`tests/domains/test_capture_write_decoupling.py` → 合计 **15 passed, 2 warnings**（写线程相关三文件 15 passed / 35.56s，退出码 0）；全部 `python -B`，无 skip/xfail。
- 综合定向（含 `tests/capture`、`tests/core/test_events_alerts.py`/`test_health.py`、`tests/soc/test_dashboards.py`、`tests/core/test_dashboard_long_snapshots.py`）：**384 passed, 2 warnings in 290.18s**，退出码 0；日志 `output/bench/t6-storage/t27-final-targeted.log`（2 warnings 为既有 Starlette/httpx 弃用与 logs/parser.py 转义提示）。
- 边界：未在真机复跑 12k pps / WAL 7662MB 场景；未验证 TimescaleDB/PostgreSQL 路径（后续 t31/t32）；合成 flow 不含真实 DNS/TLS/文件还原与 PCAP 落盘成本；组提交意味着进程崩溃时最多丢一组提交前数据（内存队列语义不变，队列满仍按 t18 丢弃最旧块并计数）；`commit_ms_*` 是含等待写锁与组内所有块的墙钟时间，不是纯 fsync 时间。

## 15. t31 后端迁移到 PostgreSQL（psycopg 3，2026-12-18）

用户需求把存储从 SQLite 迁到 PostgreSQL + TimescaleDB；TimescaleDB 的 hypertable/压缩/保留策略由 t32 单独落地。t31 只做关系型后端与回归：移除 SQLite 运行路径，不新增业务表/列，不改版本、不发布，依赖清单/wheelhouse/安装部署与旧库数据迁移工具属 t33。

### 15.1 配置、驱动与边界

- 连接：`DATABASE_URL` 优先于 `NDR_DATABASE_URL`（同一 AliasChoices）；都未设置时由 `NDR_PG_HOST`（默认 127.0.0.1）/`NDR_PG_PORT`（5432）/`NDR_PG_USER`（postgres）/`NDR_PG_PASSWORD`（空）/`NDR_PG_DB`（sulan_ndr）经 `quote()` 拼出 `postgresql+psycopg://...`。显式 `sqlite://`、`sqlite+pysqlite://`、`sqlite+aiosqlite://` URL 在 `Settings.model_post_init` 直接抛 `ValueError`，没有静默回退。新增回归 `tests/core/test_pg_only_config.py`（4 passed, 0.49s）覆盖拒绝 SQLite、NDR_PG_* 默认值与凭据转义、显式 URL 优先。
- 引擎：`app/core/db.py` 只建 psycopg 3 连接池（pre-ping），`is_locked_error` 识别 PG serialization_failure 40001、deadlock_detected 40P01、lock_not_available 55P03；旧的 SQLite `PRAGMA`/WAL 后台线程随 `app/core/wal.py` 与 `tests/core/test_wal_t27.py` 删除；`/health components.database` 改为 `dialect/driver=postgresql/psycopg`，不再有 `wal` 对象（t27 的 SQLite WAL 字段为历史口径）。
- 扫描结果：`grep -R sqlite src/backend/app` 只剩配置拒绝分支与"上传文件头识别"（`SQLite format 3` 魔数，用于还原文件类型展示），无 SQLite 方言 SQL。
- 本地验证环境：Windows、Python 3.14.3、PostgreSQL 16.2（便携 pgserver 目录，监听 127.0.0.1:55432，trust）、psycopg 3.3.10。未安装 TimescaleDB 扩展，测试全程 `NDR_TSDB_ENABLED=0`。`tests/conftest.py` 默认连接共享的 `sulan_ndr_test` 库（可由 `NDR_TEST_DATABASE_URL` 指向另一个具体数据库），每个浏览器/API 用例通过 `TRUNCATE ... RESTART IDENTITY CASCADE` 清表；迁移类用例使用 `pg_database_url` fixture 创建并删除独立临时库。并行运行 pytest 时应各自指定不同的 `NDR_TEST_DATABASE_URL`，否则会因 `TRUNCATE` 等锁超时。本轮首轮全量在 TTS 段出现 13 个 setup LockNotAvailable：根因是 `tests/domains/test_tts.py` 写 `raw = SessionLocal().get(...)` 后误关了另一个 `SessionLocal()`，前一个连接及其事务一直未归还；t31 改为同一 session 在 `finally` 关闭（是测试代码缺陷，不是产品连接泄漏，也不是单纯并发干扰）。测试不读写部署/生产库。
- 不是"只换连接串"：迁移中暴露并修复了以下 PG 语义差异（15.2）。迁移前 SQLite 数据不会自动搬运；无 SQLite 兼容双跑模式。

### 15.2 方言差异修复与证据

| 位置 | SQLite 时代假设 | PostgreSQL 下观察到的问题 | 修复与回归 |
| --- | --- | --- | --- |
| `dashboards/service.py::_bucket_sql_expr` | `CAST(... AS INTEGER)` 截断 | PG 的 numeric→integer 是四舍五入：`24h` 中落在某小时后半段的告警被推到下一桶，最后一个桶被 `bucket < n` 过滤（seed 测试 `sum(alerts)=2!=3`） | 先减窗口起点再 `floor(epoch/step)`；dashboards 回归恢复 3/3 |
| `dashboards/service.py::_db_stamp` | `UNION ALL` 混用 `max(alerts.id)` int 与 `max(probe_nodes.node_id)` text，SQLite 可容忍 | `DatatypeMismatch: UNION types integer and text cannot be matched`，异常被兜底吞掉后数据版本戳恒定，缓存 TTL 内新增告警不失效（断言 `alerts_total 4` 得 3） | 各分支在 `max()` **之后** `cast(..., String)`（先转文本再取 max 会让 id 按字典序）；缓存失效恢复 |
| `capture/batch_persist.py` | 批量 Core `INSERT`/lastrowid | 多行插入需要显式主键规避 RETURNING 的排序限制 | `nextval(pg_get_serial_sequence('flows','id'))` 预分配 id 后再批量插入；组提交 + 每块 SAVEPOINT 保留 |
| `capture/service.py` 写锁 | `BEGIN IMMEDIATE` 是库级单写者 | 语义依赖 SQLite 文件锁 | 写线程对同一任务的 `capture_tasks` 行 `SELECT ... FOR UPDATE`，同任务仍串行，不同任务不再被库级锁绑死；t27 组提交/丢块计数不变 |
| `detection/service.py::identify_apps`、`distributed/service.py::_merge_flow` | `json_set` 整列读写可能覆盖并发键 | 仅换连接后仍是"读-改-整列写"，`app_identification` 与 `extra` 并发互相覆盖 | 改为 JSONB 的键级原子合并（`merge_jsonb_columns` / `||`），保留双方键；已有 stale-session 并发回归 |
| 覆盖索引下推 SQL（geo/topology/traffic） | SQL 文本内 `INDEXED BY ix_...` 强制走索引 | PG 无此 hint，留存会直接语法错误；planner 会在多个覆盖索引间自选 | 移除 hint 与文本断言；`test_dashboard_query_pushdown.py` 改为检查覆盖索引仍在模型/目录中、SQL 不含 `INDEXED BY`、8 条聚合 + 1 条 IN 查询的语句数不变；fallback 用 monkeypatch `_traffic_pushdown` 抛 `OperationalError` 验证回退 Python 流式路径结果一致。300 行 scratch 实测 `enable_seqscan/bitmapscan=off` 下 PG 对 8 条查询均选 Index Only Scan（kpi/protocol/direction/timeline 用 `ix_flows_topology_cover`，app 用 `ix_flows_start_app`，ports/conversations/assets 用 `ix_flows_traffic_cover`）——这是 planner 选择，不是固定单索引承诺。 |

补充 PG 严格类型暴露并已修的列/参数：`alerts.rule_id` Integer→String(64)（IDS `alert_kwargs` 把数字 id 转十进制字符串；`/alerts?q=` 的 ILIKE、`incident` 关联和分布式探针字符串 id 都用文本）；`broadcasts.duration_seconds` Integer→Float（7.5 秒不被舍为 8）；`notification_deliveries/broadcasts.ref_id` 保持 String(64)，通知路由与 service 的整型入参在比较/赋值前转 str，避免 PG `character varying = integer`。`capture/batch_persist.py::persist_analysis_bulk` 恢复 `attr_values` 名单并使其与预分配 id 的 `SimpleNamespace` 一一配对（此前异常被吞导致批量 id 为 None 的测试失败）。

### 15.3 测试结果与未验证边界

- 初始 PG smoke：18 failed → 修模型/SQL/测试的 PG 方言问题；第二轮 53 项中 51 passed / 2 failed（log `t31-smoke2.log`），两失败即上表的 bucket 取整与 `_db_stamp` UNION 类型。修复后 `tests/soc/test_dashboards.py` + `tests/core/test_dashboard_query_pushdown.py` → **18 passed, 2 warnings in 42.19s**（`python -B`，退出码 0）；`tests/core/test_pg_only_config.py` → **4 passed**。warning 为既有 Starlette/httpx 弃用与 `app/domains/logs/parser.py:905` SyntaxWarning。
- 全量后端：见 15.4（最终口径）。历史 SQLite 基准（§9、§12、§13、§14 带宽/吞吐数字）仍可追溯，但**不能**当作 PostgreSQL 的运行基线。
- 未验证/不做承诺：未在真实主机或 700 万行数据上测 PG 的 24h geo/topology/traffic 延迟与查询计划，未做 PG 的吞吐压测；未安装/验证 TimescaleDB 扩展（t32）；旧 SQLite→PG 的数据搬迁与类型转换由 t33 迁移工具负责（其独立实测与复验见 t33 证据，不在 t31 执行）；未验证远程/生产网络下的连接池与 TLS 参数。真机/独立验收仍待完成。

### 15.4 修复后全量回归（最终口径，2026-12-18 20:40）

- 第一次全量（`t31-full.log`）暴露 **24 failed / 1326 passed / 33 deselected / 3 warnings / 13 errors**，全部收敛后重跑。根因不是放宽断言：① `detection/service.py`、`distributed/service.py` 调用了 `merge_jsonb_columns` 但缺 import（NameError）；② 3 个后台锁隔离测试的假异常仍用 SQLite 的 `"database is locked"` 文本，PG 下改用 psycopg `DeadlockDetected`，保留重试路径；③ 旧表兼容测试把 `0/1` 整型绑定给 `capture_tasks.is_simulated boolean`，改绑 `bool`；④ `capture/batch_persist.py::persist_analysis_bulk` 缺 `attr_values` 导致被吞异常/批量 id 为 None；⑤ PG 严格类型：`alerts.rule_id` 改 String(64)、`broadcasts.duration_seconds` 改 Float，通知 `ref_id` 整型入参转 str，IDS `alert_kwargs` 的 `rule_id` 输出字符串；⑥ `tests/domains/test_tts.py` 的 13 个 setup `LockNotAvailable` 是测试误关另一个 `SessionLocal()` 泄漏连接/事务，改为同一 session `finally` 关闭（测试缺陷，不是产品连接泄漏）。
- 定向证据：`tests/domains/test_tts.py` → **83 passed, 2 warnings in 165.67s**，EXIT=0（`t31-tts-fixed.log`）；修复后测试集合的前 128 个连续通过覆盖 capture health、app_signatures、distributed、background_write_isolation、batch_persist、capture_progress/write_decoupling、notifications broadcasts/routing、alerts（`t31-targeted-fixed.log` 的 TTS 段是修 TTS 泄漏之前的旧跑，不作为最终全量）；`tests/soc/test_dashboards.py` + `tests/core/test_dashboard_query_pushdown.py` → **18 passed**；`tests/core/test_pg_only_config.py` → **4 passed**。
- 最终全量（本地 PostgreSQL 16.2，普通 PG、无 TimescaleDB，conftest 置 `NDR_TSDB_ENABLED=0`；显式 `NDR_TEST_DATABASE_URL=postgresql+psycopg://postgres@127.0.0.1:55432/sulan_ndr_t31_full`，`python -B -m pytest -o addopts="" -q -p no:cacheprovider --tb=short`，wrapper `output/bench/t6-storage/run_pytest_target.py`）：**1367 passed, 33 deselected, 3 warnings in 2725.56s (45:25)**，wrapper `EXIT=0 elapsed_s=2732.0`，stderr 0 字节；日志 `output/bench/t6-storage/t31-full-fixed.log`（无 Bearer 凭据匹配）。3 warnings 为既有 Starlette/httpx 弃用、`logs/parser.py:905` `\S` SyntaxWarning、离线升级测试 zip 重名 UserWarning，不是失败；33 deselected 是项目原有 pytest 标记选择，不是新增 skip/xfail。
- 收口边界：通过的是本机单进程 PostgreSQL 测试，不冒充实机/700 万行/多 worker/TimescaleDB 验收；t32 负责 hypertable/压缩/保留，t33 负责部署依赖与 SQLite→PG 迁移。类型对齐已由 backend-system 在 t33 迁移 converter 中落实（String 精确十进制/UFT-8、Float，t33 报 66 deploy tests passed；t41 复验 PASS），t31 未重复执行 t33 的测试。真机仍需独立复验。

## 16. t32 TimescaleDB 集成（配置 / DDL / 压缩保留 / 兼容，2026-12-18）

> 承接 `15（t31 已把后端迁到 PostgreSQL 16 + psycopg 3）。t32 在同一个库里接入 TimescaleDB：启动时幂等把 4 张遥测大表转为 hypertable，注册压缩与可选保留策略，并暴露只读状态。**本节只记录已实际取得的测试证据，不包含 TimescaleDB 基准数字**：本地只有普通 PostgreSQL 16.2（无 timescaledb 扩展），真实扩展路径未验证（见 16.5）。

### 16.1 配置默认值与启动顺序

| 环境变量 | 默认 | 合法范围 | 说明 |
|---|---|---|---|
| `NDR_TSDB_ENABLED` | `1`（true） | bool | 生产必须 1；开启时缺扩展/DDL 失败使启动 fail fast，不静默回退普通表；无扩展的普通 PG 测试/开发库显式设 `0`（`ensure_tsdb` 纯 noop） |
| `NDR_TSDB_CHUNK_DAYS` | `1` | 1–3650 | 四表共用 `chunk_time_interval => INTERVAL 'N days'` |
| `NDR_TSDB_COMPRESS_AFTER_DAYS` | `7` | 0–3650 | >0 设置压缩并注册 `add_compression_policy(compress_after => INTERVAL 'N days')`；0 移除压缩策略（不清已有压缩选项） |
| `NDR_TSDB_RETENTION_DAYS` | `0`（关闭） | 0–36500 | 0 `remove_retention_policy(if_exists => TRUE)`；>0 `add_retention_policy(drop_after => INTERVAL 'N days')` |

`init_db` 顺序变为：`Base.metadata.create_all` → `_ensure_schema_compat()`（t31 既有补列/性能索引）→ `ensure_tsdb(engine)` → 默认设置/管理员 seed。`ensure_tsdb` 在一个 `engine.begin()` 事务内：`CREATE EXTENSION IF NOT EXISTS timescaledb` → 逐表删会被 Timescale 拒绝的约束 → `create_hypertable(...)` → `CREATE INDEX IF NOT EXISTS` → 校验/设置压缩 → 应用压缩/保留策略。任何一步异常包装为 `RuntimeError("TimescaleDB initialization failed (t32)...")` 并向上抛出（原始异常仅以 `from exc` 保留在进程内，日志只记类名，不输出 DSN/口令），启动失败；开启成功的日志含 extversion 与四个配置值。关闭时在开事务前返回，不发任何 DDL。

### 16.2 Hypertable、索引与约束兼容

| 表 | 分区列（非空） | `segmentby` | `orderby` | t32 非唯一索引 |
|---|---|---|---|---|
| `flows` | `start_time` | `protocol, direction` | `start_time DESC, id DESC` | `ix_tsdb_flows_id_start_time(id, start_time)` |
| `dns_records` | `query_time` | `query_type, response_code` | `query_time DESC, id DESC` | `ix_tsdb_dns_records_id_query_time(id, query_time)` |
| `tls_sessions` | `created_at`（摄入时间；`handshake_time` 可空） | `tls_version` | `created_at DESC, id DESC` | `ix_tsdb_tls_sessions_id_created_at(id, created_at)`、`ix_tsdb_tls_sessions_created_at_id(created_at, id)` |
| `log_entries` | `event_time` | `severity, log_type` | `event_time DESC, id DESC` | `ix_tsdb_log_entries_id_event_time(id, event_time)` |

- **DDL**：`create_hypertable(CAST(:relation AS regclass), CAST(:time_column AS name), chunk_time_interval => INTERVAL '1 days', if_not_exists => TRUE, migrate_data => TRUE)`（实际天数为 `NDR_TSDB_CHUNK_DAYS`）；`migrate_data => TRUE` 要求把已有普通表数据迁入 chunk。再次启动 `if_not_exists` 使转换 no-op，仍会重跑删约束/建索引/策略（幂等）。
- **约束取舍（有意偏离“含分区列的复合唯一索引”）**：Timescale 的唯一约束/主键必须含分区列。`ensure_tsdb` 在转换前从 `pg_constraint`（`contype IN ('p','f')`，约束属于该表或外键引用该表，按 `contype` 先外键后主键）读出并 `DROP CONSTRAINT IF EXISTS`。在本地普通 PG16 上对 `Base.metadata.create_all` 建出的 schema 实测共 8 条：`flows_pkey`、`dns_records_pkey`、`tls_sessions_pkey`、`log_entries_pkey` 4 个单列主键；`dns_records_flow_id_fkey`、`tls_sessions_flow_id_fkey`、`recovered_files_flow_id_fkey`（普通表 `recovered_files` 也引用 `flows`）、`log_entries_source_id_fkey` 4 个外键。`flow_id`/`source_id` 保留为普通可空列，既有索引（`ix_dns_records_flow_id`、`ix_tls_sessions_flow_id`、`ix_recovered_files_flow_id`、`ix_log_entries_source_id`）保留；没有建 `UNIQUE(id, 分区列)`，数据库不再强制 `id` 唯一（由 sequence 与应用写入保证），也未见 `ON CONFLICT` 用法。
- **ORM/批量写入兼容**：模型仍声明 `id` 主键与 `ForeignKey`（映射/查询用）；DB 级约束删除后 `session.get(Flow, id)`、`db.get`、ORM `add`/`flush`/`update`、关系加载与 `order_by(start_time.desc(), id.desc())` 保持原 SQL。实测 `pg_get_serial_sequence('flows','id')` 仍非空。`capture/batch_persist.py` 的 `SELECT nextval(pg_get_serial_sequence('flows','id')) FROM generate_series(...)` 预分配 + `insert(Flow.__table__)` Core executemany 显式带 `id` 的路径未改代码；真实普通 PG 契约测试模拟了两行批量写入并按 id 查回。其余常用查询（时间窗、geo/topology/traffic 聚合、search 分页、dns/tls/log、聚合 `GROUP BY`、倒序 `LIMIT`）在 t32 未改 SQL；本地全量测试（`NDR_TSDB_ENABLED=0`、普通表）覆盖其功能等价，真实 hypertable 上执行/执行计划未验证。
- **应用层引用完整性**：去掉 FK 后，`capture/service.py::run_retention` 先 `UPDATE` 子表（`dns_records`/`tls_sessions`/`recovered_files`）`flow_id=NULL` 再批量 `DELETE flows`；`logs/service.py` 删日志源先 `DELETE log_entries WHERE source_id=...` 再删 `log_sources`，日志保留按 `event_time` 删除。绕过服务直接删 `flows`/`log_sources` 可能留下孤儿引用（已披露限制）。外键原本也不会自动删历史子表记录，行为语义保留。
- **hypertable 兼容性测试文字断言**：`tests/core/test_tsdb.py` 对上述 SQL/索引/策略做文本与参数断言（伪连接/记录 SQL），`tests/core/test_tsdb_pg.py` 在 `pg_database_url` 临时库上对真实 `pg_constraint`/`pg_indexes` 做约束替换、索引列序与非 UNIQUE 验证（详 16.4）。

### 16.3 压缩 / 保留策略与运维边界

- **压缩**：`compress_after_days>0` 时，若 `timescaledb_information.hypertables` 显示该表未启用压缩（或表不在目录中即失败），执行 `ALTER TABLE "schema"."table" SET (timescaledb.compress, timescaledb.compress_segmentby = '…', timescaledb.compress_orderby = '…')` 再 `SELECT add_compression_policy(CAST(:relation AS regclass), compress_after => INTERVAL 'N days', if_not_exists => TRUE)`；默认 7 天 → 预期 4 个压缩 job（由 Timescale 后台调度）。若已启用压缩则不重复 ALTER（保留既有表级设置）。`compress_after_days=0` 不发 ALTER，执行 `remove_compression_policy(..., if_exists => TRUE)`；不会解压已压缩 chunk。
- **保留**：默认 `retention_days=0` → `remove_retention_policy(CAST(:relation AS regclass), if_exists => TRUE)`，无数据库级保留 job；>0 → `add_retention_policy(..., drop_after => INTERVAL 'N days', if_not_exists => TRUE)`（Timescale job 按 chunk 删除超龄数据）。应用层保留清理仍独立运行，两者并存；数据库级 retention 会按整 chunk 删除，边界 chunk 内未超龄行也可能被删，启用前须确认业务保留目标。
- **配置变更边界**：策略调用用 `if_not_exists => TRUE`/`if_exists => TRUE` 保证幂等，但**不会** `alter_job` 或 `set_chunk_time_interval`。修改 chunk 天数、压缩阈值或 segmentby 后，既有 hypertable/压缩选项/job 不会随重启自动更新；需运维按部署文档确认并手工调整（未在真实扩展上实测）。重复启动不 `DROP TABLE`、不清数据。
- **`NDR_TSDB_ENABLED=0` 不是回滚**：只跳过应用启动 DDL；已转换的 hypertable 与后台压缩/保留 job 仍在数据库里运行；删除 retention 策略不恢复已删数据。上线/关闭前按 `POSTGRESQL_DEPLOYMENT.md` 备份。

### 16.4 本地证据与结果

环境：Windows、Python 3.14.3、PostgreSQL 16.2（127.0.0.1:55432，trust）、psycopg 3.3.10，**无 timescaledb 扩展**（`pg_available_extensions` 只有 plpgsql）。所有命令设 `NDR_TSDB_ENABLED=0`、`PYTHONDONTWRITEBYTECODE=1`、`python -B`；日志位于 `output/bench/t6-storage/`。

| 检查 | 命令 | 结果 | 日志 |
|---|---|---|---|
| TSDB 定向：配置/目录/SQL 文本/策略/`ensure_tsdb`/状态/`/health`/`/system/info` | `python -B -m pytest tests/core/test_tsdb.py -o addopts='' -q -p no:cacheprovider --tb=short` | **26 passed, 2 warnings, 14.37s**, exit 0 | `t32-tsdb-targeted.log` |
| 真实普通 PG16 契约测试（不 skip；`pg_database_url` 临时库） | `python -B -m pytest tests/core/test_tsdb_pg.py -o addopts='' -q -p no:cacheprovider --tb=short` | **1 passed, 2 warnings, 2.14s**, exit 0 | `t32-tsdb-pg-targeted.log` |
| 受影响批：test_tsdb、test_tsdb_pg、test_health、test_perf_indexes、test_perf_improvements、test_settings_env_gates、test_pg_only_config、test_system_info_geoip、test_system_capabilities | `python -B -m pytest <9 files> -o addopts='' -q -p no:cacheprovider --tb=short` | **70 passed, 2 warnings, 72.98s**, exit 0 | `t32-affected.log` |
| 后端全量（普通 PG16，`NDR_TSDB_ENABLED=0`、`PYTHONUTF8=1`；新建隔离空库 `sulan_ndr_t32_full`，`NDR_TEST_DATABASE_URL=postgresql+psycopg://postgres@127.0.0.1:55432/sulan_ndr_t32_full`） | `python -B ../../output/bench/t6-storage/run_pytest_target.py`（wrapper 内 `-o addopts='' -q -p no:cacheprovider --tb=short`） | **1 failed, 1393 passed, 33 deselected, 3 warnings, 2642.44s (0:44:02)**，exit 1（唯一失败为测试端口 helper，见下；不是 t32 回归） | `t32-full.log` |

- **测试库状态说明（失败归属）**：本轮首次全量误在长期共享的 `sulan_ndr_test`（`Tee-Object` 日志，默认 `NDR_TSDB_ENABLED=0`）上启动，约前 216 条中 21 条 F，于 15% 附近中止并保留日志 `t32-full-shared-db-attempt.log`。抽查复现 `tests/ai/test_ai_chat.py::test_remote_chat_success_payload_auth_and_context_privacy`（`t32-shared-db-failure-probe.log`）显示 `alerts.rule_id` 在该库仍是 `integer`，而 t31 修复后的 ORM 已为 `varchar(64)`，插入报 `DatatypeMismatch`——这是旧共享库未随 `create_all` 更新列类型的 schema 漂移，不是 t32 代码回归。随后按 t31 最终口径改为新建独立空库 `sulan_ndr_t32_full`（`NDR_TEST_DATABASE_URL` 指向它）重跑；上表“后端全量”只填这次隔离库的最终结果，其日志为被中止共享库日志的另存，未删除任何旧证据。
- **全量唯一失败（如实记录，不改写成通过）与 helper 修复**：隔离空库全量中唯一失败是 `tests/logs/test_sources.py::test_udp_and_tcp_can_share_same_port`（第 244 行调用 `_free_udp_tcp_port` 抛 `RuntimeError("no loopback port bindable for both UDP and TCP")`）；该用例同库孤立复测 **1 passed, 2 warnings, 18.31s, exit 0**（`t32-port-failure-retest.log`）。根因在测试私有端口选择 helper，不在 t32 代码或数据库：旧 helper 只做至多 128 次 `udp.bind(("127.0.0.1", 0))` 取系统临时端口再尝试 `tcp.bind(("127.0.0.1", port))`。`netsh int ipv4 show dynamicport tcp/udp` 显示本机 TCP/UDP 动态段均为 49152–65535（16384 个）；全量尾段该池被占用/排除时 UDP 临时分配会连续给出 TCP 不可绑的端口。受控探针 `t32_port_helper_probe.py`（`t32-port-helper-probe.log`，首轮崩溃日志保留 `t32-port-helper-probe-run1.log`）实测：空闲时旧 helper 5/5 一次成功；占住 4000 个临时 TCP 端口后旧 helper 6/6 在 128 次内耗尽并失败；占 8000 个时 1/6 失败、12000 个时 3/6 失败（耗时/失败样本见日志）。这支持“动态端口池压力下 UDP bind(0) 反复撞上 TCP 已占/排除端口”的根因判断；无法回看失败瞬间的端口快照，故归属结论基于复现实验而非当时监控。
- **修复范围仅 `src/backend/tests/logs/test_sources.py::_free_udp_tcp_port`（及模块顶部 `import random`）**：不再依赖 UDP bind(0) 临时端口，改为随机洗牌扫描 20000–60000 普通非特权端口；每个候选必须 UDP 与 TCP 在 `127.0.0.1` 同一数值端口都 bind 成功才返回（仍同时持有两 socket 验证，失败逐个关闭），全部失败以最后一个 `OSError` 为 `__cause__` 抛原 `RuntimeError`。原测试断言（UDP/TCP 可共享同数值端口、同传输重复端口 409 `port_in_use`）与 helper 双绑定判据未改，无 skip/xfail。压测 `t32_port_helper_stress.py`（`t32-port-helper-stress.log`）：直接加载实际 helper 连续调用——空闲 300/300 成功（2.63s，unique 299），占住 8000 个临时 TCP 端口时 50/50 成功（0.914s），占住 12000 个时 50/50 成功（1.017s），释放后 100/100（1.858s）；合计 500/500，且每次另行复核返回端口可同时 UDP+TCP 双绑定。该测试文件回归 **12 passed, 2 warnings, 43.13s, exit 0**（`t32-logs-sources-fixed.log`）。**修复后未重跑 44 分钟全量**：全量复核交 t2 分片 runner 在新库执行，作为最终门槛；此节保留 t1 实际全量 1 failed 的原始记录。
- 两个既有 warning：Starlette/httpx `DeprecationWarning` 与 `app/domains/logs/parser.py:905` 的 `SyntaxWarning`（无效转义），不是失败。t32 未新增 skip/xfail/删弱断言。t31 全量基线（1367 passed, 33 deselected, 3 warnings, 2725.56s，`t31-full-fixed.log`）仅作对照，本轮全量结果见上表与任务 t1 交付。
- `tests/core/test_tsdb.py` 26 条覆盖：settings 默认/环境别名/布尔文本与范围；hypertable 目录；`create_hypertable` 幂等/migrate 参数；压缩设置；替换索引非唯一且含分区列；策略阈值与 0 关闭/移除；`ensure_tsdb` disabled noop、全量转换两次幂等、0 压缩不发 ALTER、已压缩保持设置、缺扩展/未注册版本 fail fast、中途异常包装；`tsdb_status` disabled/ok/degraded/error/extension_installable/探针不泄密；`/health` 与 `/system/info` 同形 tsdb 字段（client fixture）。
- `tests/core/test_tsdb_pg.py` 覆盖：真实 `pg_constraint` 枚举 8 条 → `_drop_replaced_constraints` 首次 8、再次 0；`create_index_statements` 5 条并在 `pg_indexes` 验证非 UNIQUE 与列顺序；`pg_get_serial_sequence`；ORM get/add/update、`GROUP BY protocol` 聚合、时间窗 sum、倒序 limit、子表置 NULL 后删父表、日志先子后父、`nextval` 预分配 + Core executemany 批量插入且按 id 查回。该测试证明普通 PostgreSQL 表上的兼容行为，不等于 hypertable 已验证。
- 受影响批与全量：除单元/契约测试外，其余业务测试在普通 PG 上回归（`NDR_TSDB_ENABLED=0`），证明 t32 配置/启动分支在关闭路径不回归；enabled=1 成功/失败路径仅由伪连接单测断言。

### 16.5 未验证边界与性能口径

- **未执行真实 TimescaleDB**：`CREATE EXTENSION`、`create_hypertable`（含 `migrate_data=>TRUE` 的数据迁移/锁/耗时/磁盘）、`timescaledb_information.hypertables`/`jobs` 真实行为、`ALTER TABLE ... SET (timescaledb.compress, ...)`、`add/remove_compression_policy`、`add/remove_retention_policy` 的真实签名/幂等/调度、chunk 创建与 `NDR_TSDB_CHUNK_DAYS`、重复启动幂等、压缩对 `JSON/JSONB` 列（flows `metadata`、`extra` 等）兼容性、压缩/保留 job 触发与 `scheduled`、压缩后查询/DML、不同 TimescaleDB 版本的差异，全部未验证。SQL 文本断言只证明发出字符串符合设计，不能证明目标版本接受。
- **无真实 hypertable 查询/计划证据**：未在 hypertable 上执行时间窗/geo/topology/traffic 聚合/search 分页/dns/tls/log 查询，未做 EXPLAIN、索引可用/命中或与普通表逐项结果对比；t31 在普通 PG 上的 `enable_seqscan` 结论不能外推 chunk。未做任何吞吐、延迟、压缩率、磁盘节省或迁移时长量测，不给出收益百分比；历史 `9/`12/`13/`14 的 SQLite 基准与 `15 的普通 PG 全量通过时间只是回归耗时，不能当作 TSDB 性能基线。
- **其他**：`reset_db` 的 `TRUNCATE ... RESTART IDENTITY CASCADE` 与 `drop_all` 在已转换 hypertable 上未验证；多 worker 并发启动 `ensure_tsdb` 的 DDL 竞态/并发写入压缩未验证；真实主机/容器安装与 `--require-timescale` 由 t33 负责，t32 未改 deploy/依赖；真实 Redis、多 worker、Kafka 的边界见 `5/`6 与 STORAGE `7。t34 独立终验应在具备 TimescaleDB 的环境实际启用扩展后重跑上述路径并补性能/计划证据，不得以本轮普通 PG 绿灯替代。


## 17. r15 真机数据面性能修复（2026-12-21，真机热补丁验证）

真机 r14 验收 T5-01 FAIL 的根因：单进程 Python/GIL 事件总线在真实流量（约 100k pps 镜像接口，AF_PACKET 采集产出随 GIL 争用波动）下被检测/OIC/告警处理器占满，event_bus 队列顶满并丢弃；写端 8-chunk 组提交在 75–79GB / 71M flows / 每 chunk 约 20 索引的库上仅 3–16 chunks/s，队列 512 长期顶满并 shed >85%；pcap 配额任务逐行 `DELETE+flush+SELECT count(*) WHERE storage_path`（无索引）导致每轮数千次全表扫描，放大 DB/IO/GIL；启动 24h 快照预热在 71M 行库上大扫描抢占资源。

修复要点与验证摘要：
- **事件处理子进程**（`app/core/event_worker.py`，production+release 默认）：父进程采集/写端/API 与子进程事件消费隔离 GIL；子进程 per-event 告警/事件处理器经 post-commit observer 移入独立 FIFO 线程，IOC 批处理移入独立线程；`NDR_EVENT_MAX_BATCH` production+release 默认 1024；真机 522.024s 配对探针 event_bus `dropped=0`、`failed=0`、queued max 1715/20000（8.58%）。
- **写端**：组默认 64（1..512 可调）、新增 `NDR_CAPTURE_CHUNK_PACKETS` 与队列高/低水位背压（`NDR_CAPTURE_BACKPRESSURE_RATIO=0.5`）；真机同窗 writer `shed_chunks=0`、dropped chunks/packets/bytes=0、queue max 256/512（50%，0 次满）、持续 commit progress；522s 内 submitted 8214 / committed 8192。
- **检测 CPU**：IDS contains 合并正则桶（2000 规则/277 模式）flow_ids 1108→139ms/1024 flows（本机）；应用指纹倒排索引 app_identify 252→26ms/1024 flows；本机同构负载单进程 590→2252 ev/s，worker 子进程 2870–2975 ev/s（5 轮/256 批，dropped=0）。
- **配额/快照/GeoIP**：pcap 配额批量删除 + 单次路径查询；启动预热默认跳过 >5M flows 库；慢快照不主动刷新；GeoIP 目录与 upgrade meta 缓存。
- 边界：真机验证是对 r14 release 目录的热补丁而非 2.0.0 离线包覆盖升级；主机磁盘 91%+、历史 pcap 被 alerts 引用导致配额无法释放足够空间；接口镜像流量超出 Python 采集能力时由背压/内核 socket 丢弃吸收，应用层已接受 chunk 零丢失（详见 output/reports/sulan-ndr-v115-r15-perf-fix.md 与真机验收报告）。

## 18. 统一检索（/search）有界化与真机 7700 万行 flows 优化（2026-12-30）

**现象**：真机（v2.0.12）上 `GET /api/v1/search?scope=all&q=192.168.1` 耗时 **267 s**、`q=192.168.1.0/24` **245 s**。根因：每个 scope 的 `COUNT(*)` 与 `ILIKE` 都作用于整个 24h 时间窗（flows 约 7660 万行、alerts 约 210 万行），且 `CAST(col AS VARCHAR) ILIKE '%x%'` 无法使用任何索引，`start_time` 索引只能在过滤了 7700 万行后才知道哪些匹配；7 个分组串行叠加后单次请求数分钟。

**修复（`src/backend/app/domains/search/service.py`）**：
- **IP / CIDR 快速路径（flows）**：`q` 中的完整 IPv4（如 `10.1.1.9`）、`ip:` 修饰（`ip:10.1.1` 展开 256 个地址）与 IPv4 CIDR（如 `192.168.1.0/24`）解析为 `_IpSpec`，按 `src_ip` / `dst_ip` 拆为两条互斥的索引分支（`ix_flows_src_dst`、`ix_flows_dst_ip`）；先做 `LIMIT 1000+1` 的有界计数：稀少（≤1000 命中）时两分支各取 `limit+offset` 并在外层排序归并；密集时以 1.5 s 尝试按 `(start_time, id)` 索引直取最新一页（失败退回分支并集），`total` 记为 `1001` 并标注 `total_is_lower_bound=true`。非 IP 文本（如 `10.1.1`）不误走前缀路径，仍按原 LIKE 子串匹配全部关键字列。
- **最近窗口物化扫描（flows 10 万行 / alerts 5 万行）**：含关键字 token 的 flows/alerts 查询先按 `(start_time DESC, id DESC)` 物化最近 `N+1` 行（`WITH recent_scope AS MATERIALIZED (SELECT ..., row_number() ... LIMIT N+1)`，走 `ix_flows_start_time_id` 倒序索引扫描 + Limit，无全表排序），`total`、`window_total` 统计与明细页都只查该物化结果（`__rn <= N`），一条语句返回 `rows + total(cap+1 有界) + scanned_rows`；超窗时 `window_truncated=true`、`total_is_lower_bound=true`。既有小库（含全部回归测试）行数 < 窗口，结果与旧实现逐项一致。
- **有界总数**：所有 scope 的 `COUNT(*)` 改为 `SELECT count(*) FROM (SELECT id ... LIMIT cap+1) t`（flows/alerts 1 万、dns/tls/files/logs 2 万、iocs 5 万），超上限返回 `cap+1` + `total_is_lower_bound=true`；直接/窗口/IP 三种模式都把 page 与 stats 合并在一条 SQL（`scope_stats LEFT JOIN page ON true`），空页也能拿到 total，不额外发 COUNT。
- **超时保护**：每个 scope 在 raw psycopg 连接上开 `SAVEPOINT ndr_search_sp` + `SET LOCAL statement_timeout='6000ms'`（不经 SQLAlchemy 会话，不会计入应用 SQL 语句数，也不破坏测试的单语句断言）；超时回滚到保存点后会话可继续使用（`scope=all` 的后续组不受影响）。`scope=all` / facets 总预算 12 s，剩余不足的组直接标记降级。单 scope 超时返回 HTTP 503 `SERVICE_UNAVAILABLE`（`details.reason="search_timeout"`）；`all` 与 facets 中该组为 `{error, total:0, items:[]}` 且 `degraded=true`，整体仍 200。
- **facets 有界化**：flows/alerts 先物化最近 10 万/5 万行，再在其上做原有的单语句 CTE + 6 路 UNION ALL + row_number top-10，并在同一语句返回 `scanned_rows`；响应新增 `truncated_scopes`、`scanned_rows`。其他 scope 仍为单语句全窗。
- **导出有界化**：`/search/export` 的计数用 `LIMIT MAX_EXPORT_ROWS+1` 截断，超过即 422 `export_too_large`（`details.total=50001, total_is_lower_bound=true`）；flows/alerts 关键字导出只导出最近窗口内的匹配；整个导出受 15 s 语句超时保护。
- **前端**：`SearchPage` 在 `total_is_lower_bound` 时显示「至少 N 条结果（已按新到旧限制检索范围）」，各分组标签显示 `≥ N 条` 与「近期窗口」Tag，窗口截断时显示提示横幅；`src/types/ops.ts` 为 `SearchGroupResult` / `SearchAllResponse` / `SearchSingleResponse` 增加同名字段。

**新增测试（`tests/search/test_search_bounded_perf.py`，10 项）**：IP/CIDR 解析与 token 拆分；CIDR 文本走快速路径、单 IP 双向匹配、非 IP 文本保持全列 LIKE 且返回 `scanned_rows`；IP 并集超上限时 `total=cap+1` + `total_is_lower_bound` 且分页不重复；关键字窗口截断与计数上限；flows/alerts 窗口模式与上限常量；`SET LOCAL statement_timeout` 超时回滚后会话仍可用；单 scope 超时返回 503 `search_timeout` 后续请求正常；`scope=all` 单组超时降级为 200 + `degraded`；窗口 facets 截断标记；导出超限 422 含下界标记。全套 `tests/search` 31 passed；前端 `tsc --noEmit` 与相关 vitest 通过。

**真机实测（只读观察者 key 非 sudo，psql `SET statement_timeout='20s'` 直测 v2.0.12 的 sulan_ndr 库；24h 窗口 flows≈7660 万 / alerts≈210 万）**：

| 查询 | 优化前（接口） | 候选 SQL 实测 |
|---|---|---|
| flows 关键字 `ILIKE '%192.168.1%'` 全列 | 267 s（scope=all 总耗时） | 直接全窗 >25 s 超时；物化最近 10 万行 + 计数 + 分页 1.21 s；20 万行 2.52 s |
| flows `192.168.1.0/24`（IN 256 分支） | 245 s | 分页 59–91 ms（IN 3 值）/ 1.14 s（分支并集分页）；有界计数 2.4 s（1 万上限）；密集时按时间索引直取 |
| flows 单 IP 精确计数 | — | >24.3 s 超时；`LIMIT 10001` 有界计数 125 ms |
| alerts 关键字 24h | — | 物化最近 5 万行 + 计数 + 分页 1.26 s（10 万行 117 ms 当命中少） |
| alerts 24h 有界计数（LIMIT 20001） | — | 67 ms |
| dns / tls / files 24h 有界计数 | — | 135 / 464 / 338 ms；logs 39 ms；iocs 296 ms |
| 稀有 IP 两分支并集（无分支内排序） | — | 47 ms（通用 IP 596 ms） |

**边界与残余风险**：关键字子串匹配仍无全文/trigram 索引，只能靠最近时间窗口保证延迟——更早时间段内的关键字匹配不会出现在结果中（已通过 `window_truncated`/`total_is_lower_bound` 明示，前端有提示）；若需要全时间窗精确关键字检索，应缩小时间范围（窗口按时间从新到旧覆盖）或引入 pg_trgm 索引（本轮未改表/索引，避免大表 DDL 风险）。`scope=all` 在 7 组都慢的极端情况下最坏约 12 s 总预算后剩余组降级。上述候选 SQL 为 psql 直测（`SET statement_timeout='20s'`），接口层（ORM 拼装 + 序列化）的升级后真机耗时须在 v2.0.13 升级后用只读令牌复验。

## 19. v2.0.14：v2.0.13 真机升级后观察与二次收紧（2026-12-30）

v2.0.13 发布并升级真机后（18:20 CST 完成，RC=0，`/version` 2.0.13，`/health` ok），18:23–18:24 的真实用户 `/api/v1/search` 请求仍出现单组 6s 超时降级（flows/dns/alerts/tls/files，接口 12–13.7s）；18:24:40 起降至 4.1s。当时主机刚重启、负载 8–9、事件队列积压（event_bus queued=20000、dropped≈90 万）。分析原因：
1. v2.0.13 的 `recent_scope` CTE 物化了整行宽表（含 `http`/`metadata` JSON），且匹配条件在 CTE 上先被 `total` 子查询扫描一次、再被分页扫描一次（两次 `ILIKE`）。
2. 只有 flows/alerts 走窗口路径，dns/tls/files 等仍对 24h 全窗做无界 `ILIKE`；主机负载高时这些分组也会超过 6s。
3. 另发现 `HostMetricsSampler.__init__` 未初始化 `_bg_refresh_running`，负载高触发后台刷新时 `/api/v1/system/host/metrics` 报 `AttributeError` 500；且 v2.0.13 的 snapshot 在过期时只起后台线程立即返回旧缓存，破坏了「过期同步重采样」语义（单测 `test_second_sample_computes_rates_from_deltas` 失败）。

**v2.0.14 变更（`search/service.py`、`system/hostmetrics.py`）**：
- **窄列窗口 CTE**：`_window_cte` 只物化 `id`、时间列和过滤/排序/分面实际引用的列（`_collect_model_keys` 从 ORM 表达式收集），不再带 `http`/`metadata` 大 JSON；窗口上限收紧为 flows 5 万、alerts 3 万、dns/tls/files/logs 3 万、iocs 5 万，并扩展到所有 scope 的关键字查询。
- **单次匹配扫描**：`_matched_ids_cte` 在窄 CTE 上只过滤一次，同一 pass 算出 `row_number()` 页内序号与 `count(*) OVER ()` 总数（`total` 由 `LEAST(count, cap+1)` 有界化）；再按 id 回表取当前页完整 ORM 实体（`page_ids JOIN`），整个请求仍为 1 条 SQL。分页沿用 `__page_rn > offset AND <= offset+limit`，越界页返回 0 行但 total/scanned 仍正确（`anchor LEFT JOIN`）。
- **超时收紧**：单 scope 5s，`scope=all`/facets 总预算 10s；`export` 仍 15s。
- **facets/导出**：全部 scope 走窄列窗口单语句 facets（`truncated_scopes`/`scanned_rows`），导出匹配复用 `_matched_ids_cte`。
- **host metrics 修复**：`HostMetricsSampler.__init__` 初始化 `_bg_refresh_running=False`；`snapshot()` 过期时触发 single-flight 后台刷新，最多等待 `BG_REFRESH_WAIT_SECONDS=0.25s`：快采集器直接返回新样本（保持原同步语义，单测通过），慢采集器立即返回旧缓存并在后台完成刷新（不阻塞 HTTP）。新增回归 `test_stale_snapshot_background_refresh_initialized_and_bounded`。

**本地验证**：`tests/search` 31 项 + `tests/domains/test_system_host_metrics.py` 14 项 + `tests/core/test_audit.py` + `tests/logs/test_ingest_search.py` 共 62 passed；200k 本地 flows 上窄列窗口关键字查询 115ms（原宽表形状在 100k 行上 1.2s 量级），CIDR 快路径 51ms；`EXPLAIN` 显示窗口走 `ix_flows_start_time_id` Index Scan + Limit，无全表排序。

## 20. v2.0.15：真机 v2.0.14 验证与 CIDR 分支阈值收紧（2026-12-30）

v2.0.14 已发布并升级真机（20:07 CST 完成，`RC=0`，`/version` 2.0.14，`/health` ok，`/system/host/metrics` 不再 500）。用临时只读令牌（token id 23，测后立即吊销、临时用户停用）实测 `/api/v1/search`：
- 单 scope 关键字（窄列窗口）：flows `q=192.168.1` 741 ms（`total=47, scanned=50000, window_truncated=true`）、`q=evil` 901 ms；alerts 968 ms；dns 1086 ms；facets flows 554 ms——均不再超时。
- `scope=all&q=192.168.1`：12.05s，7 组全部成功（无降级），flows/dns/tls/files/alerts 返回截断窗口结果（`total_is_lower_bound=true`）。
- **发现的问题**：`q=192.168.1.0/24` 与 `ip:192.168.1.0/24` 仍走 256 地址的索引分支并集（512 个 IN 分支，有界计数 `LIMIT 1001` 在 24h 全窗上 >5s 超时）：单 scope 返回 503 `search_timeout`，`scope=all` 中 flows 降级。原因是 CIDR 展开的地址数仍大于索引分支的合理规模。

**v2.0.15 修复（`search/service.py`）**：新增 `MAX_IP_UNION_VALUES = 8`；仅当 IP 列表 ≤8 个地址且无其它关键字时才走 `ip_union` 索引分支路径；更大 CIDR（如 /24 的 256 地址）与宽网段走有界最近窗口扫描（窄列 CTE + 单次匹配 pass），与关键字路径一致并带 `window_truncated`/`total_is_lower_bound` 标注。同步更新 `tests/search/test_search_bounded_perf.py`（CIDR 断言 `window` 模式、`ip:10.9.9.9` 密集场景验证 cap+1 与分页）。

## 21. v2.0.16：CIDR 在窗口模式下的预过滤修复（2026-12-30）

v2.0.15 真机验证发现：`q=192.168.1.0/24` 虽改走有界窗口，但 IP 条件（256 值 IN）仍在 `recent_scope` CTE 的 `WHERE` 中，PostgreSQL 必须先按 24h 全窗做 `(start_time,id)` 索引扫描/过滤后再排序取 50k，真机 157M 行 flows 上仍 >5s（单 scope 503；scope=all 中 flows/files 降级）。主机 psql 实测：裸 `[时间窗] ORDER BY time DESC LIMIT 50001` 仅 106ms、TLS 3 万行窗口 90ms，而带时间窗 `COUNT(*)` 的 12s 超时。

**v2.0.16 修复**：`_build_plan` 将 `ip_conds` 单独保存，窗口模式（`mode="window"`）的 `base_conds` 只用时间+结构化条件（不含 IP 条件），IP 条件并入 `outer_conds`，在窄列窗口物化后的 `_matched_ids_cte` 一次扫描中过滤。主机用编译后的完整 SQL 实测（10s timeout）：flows CIDR 202ms、flows 关键字 494ms、TLS 231ms、DNS 241ms。`tests/search` 31 passed。

## 22. v2.0.18：真机告警风暴 / 事件队列 / 关联规则 / 搜索并行 / 未知展示修复（2026-12-31）

**真机观察（v2.0.17，2026-12-30 23:40–12-31 01:40 CST）**：
- `/health event_bus`：`queued=20000/20000`、`published≈183 万`、`dispatched≈17.5 万`、`dropped≈164 万`；10 分钟内 `ndr.event_worker.child: deferred event queue full; running handlers synchronously` **4,050 次**（每 15 分钟 1,111 次），单批 detection 787 条流事件耗时 **5.57s**；CPU：uvicorn 87.5% + event worker 84.6%（6 核，load 4.6–6.6）。
- 告警：1 小时 28,026 条，其中 **27,297 条（97%）** 来自单个 ET 规则 `et2001891`（`ET USER_AGENTS Suspicious User Agent (agent)`）。该规则在转换时丢失 Suricata sticky buffer，变成对 `http.headers` 整块（含 `user-agent:` 头名）做不区分大小写子串 `agent` 匹配 → 每个 HTTP 请求 `user-agent: Mozilla/...` 必中。
- 自动播报：`broadcasts` 累计 **1,882,097 条**（`auto:alert.created` 1,820,438 + `auto:incident.created` 61,658），1 小时新增 10,069 条；大屏 `useScreenTts` 每次轮询 `queue`（最多 200 条）逐条 `speechSynthesis.speak`，形成持续播报。
- 关联规则：每个 `alert.created` 都在 `deferred_queue` 满时于事件总线线程（事件提交事务内）同步执行 `incidents.handle_alert_event` → 每条告警对每条匹配规则全量扫描 5,000 条告警窗口；异常被 `deferred_queue` 溢出路径触发后出现 `InFailedSqlTransaction`（`correlation rule 3 failed for alert ...`，`_next_incident_uid` 中 `pg_advisory_xact_lock` 的异常被 `except: pass` 吞掉，事务已中止）。
- 方向/未知：30 分钟内 1,016,979 条 flows 中 `direction='unknown'` 占 84%（旁路镜像下源/目的均为公网），`app_protocol='Unknown'` 约 50%；前端直接显示英文枚举/`Unknown`/「未知」。
- `/search` 近 2 小时最慢 11.8s 200 / 10.3s 503、`/capture/flows` 5.8s（7 天窗，有界计数未带过滤条件）；`/dashboards/realtime-status` 7–12.5s（与事件/告警风暴叠加）。

**v2.0.18 修复（后端/前端）**：
1. **IDS sticky buffer 精度**（`signatures/adapters.py`、`detection/ids_engine.py`、`signatures/validation.py`）：ET 转换保留 `match.buffers`（如 `["http.user_agent"]`），扫描时只匹配 whitelist 内的上下文部件，不再匹配含头名的 `http.headers` 合并块；`_NormalizedScope` 的 `user_agents` 比较改为小写化。内置/历史规则无 `buffers` 时行为不变。新增 `signature.et_converter_version` 启动迁移：检测已激活 IPS 包中 ET 规则缺少 `buffers`（旧转换器）时，把启用中的 ET 升级源 `last_checked_at/last_status` 置空，使其在启动后 20s 的 `signatures.auto_upgrade_tick` 立即重新下载转换并激活新包。
2. **广播风暴控制**（`notifications/service.py`、`settings_registry.py`、`pages/screen/hooks.ts`）：新增设置 `broadcast.auto_max_per_minute`（默认 20，0=不限制），同一分钟内超出即不再创建自动播报；60s 内同标题（`发现<级别>告警：<标题>，`前缀）折叠为一条；大屏 TTS 每轮只朗读最新 3 条、按文本去重、跳过 10 分钟前旧播报。
3. **延迟事件队列不再同步回退**（`core/event_worker.py`）：`deferred_queue` 改为 `(type,id)` 合并去重（`alert.updated` 风暴下秒级合并），队列满时**挤掉最旧条目**而非在事件总线线程（提交事务内）同步运行业务处理器；警告每 60s 汇总一次。修复 `correlation rule ... failed` 的 `InFailedSqlTransaction`：`_next_incident_uid` 不再吞 `pg_advisory_xact_lock` 异常。
4. **关联规则前置门控**（`incidents/service.py`）：`_correlation_gate` 在完整 5000 告警窗口扫描前，先做一次有界计数/存在性检查——该告警所属 `group` 在规则窗口内未达 `min_alerts` 且不存在 open/investigating 事件时跳过；存在事件或达到阈值的 group 仍走原 `_correlate_rule`（语义不变）。新增部分表达式索引 `ix_incidents_open_group_key`（`(extra->>'group_key') WHERE status IN ('open','investigating')`），`_ensure_perf_indexes` 改为逐索引容错创建（带 8s lock_timeout，避免单个索引失败导致其余索引不建）。
5. **采集/检测性能**（`detection/orchestrator.py`、`core/db.py`）：生产 release 默认跳过 `no_match` 的 `app_identification` 写回（`NDR_APP_PERSIST_SKIP_NO_MATCH` 默认改为 production+release 为 true；此前每个无匹配流都要 UPDATE 整行 JSON），保留 `matched` 结果写回；`_ensure_perf_indexes` 的容错/锁超时同样使旧库可以补齐缺失索引。
6. **搜索更快**（`search/service.py`）：窗口上限收紧为 flows 3 万 / alerts 2 万（原 5 万 / 3 万）；`scope=all` 与 facets 多组查询默认并行（独立 Session，最多 4 并发，`NDR_SEARCH_PARALLEL=0` 回退串行），墙钟由各组之和变为最慢组；单组仍受 5s `statement_timeout` 与 10s 总预算保护。
7. **`/capture/flows` 计数修正**：有界计数子查询此前只带时间条件，过滤条件下 `total` 会错误地以总表行数为下界；改为基于带全部过滤的 `stmt` 子查询（`_FLOW_LIST_COUNT_CAP=20000` 仍保留）。
8. **“未知/一直问”**：`classify_direction` 对公网↔公网返回 `external`（不再 `unknown`，前端下拉原有「外部」选项）；前端 `FLOW_DIRECTION_LABEL`/`flowAppProtocolLabel` 在 `FlowsTab`、`FlowDetailDrawer`、`SearchPage` 显示中文方向与「未识别」而非 `unknown`/`Unknown`；大屏 Overview 的 `Unknown` 显示「未识别应用」。AI：`DEFAULT_SYSTEM_PROMPT` 明确禁止向用户反问/要求补充信息，要求直接给结论并列出已确认事实/不确定项/建议下一步；本地引擎降级回复去掉「你的问题：…」回显，改为直接给分析要点与缺失项。
9. **前端反复确认弹窗**（`hooks/useConfirmedAction.ts`、`ServicesTab.tsx`、`InterfacesTab.tsx`、`UpgradePage.tsx`、`DnsTab.tsx`）：新增 `resolveTarget(args)` 在 `run()` 时锁定 target 快照（`pendingTarget`/`pendingAction` 暴露），修复「`setTarget(svc.name)` 后同 tick `run()` 仍申请到旧 target 令牌 → 确认时 422 mismatch → 弹窗不关闭反复出现」；`ServicesTab` 弹窗显示 `restart.pendingTarget`。

**测试**：新增 `tests/domains/test_r18_stability_perf.py`（11 项）覆盖方向分类、ET sticky buffer 正反例、关联门控（阈值/已有事件）、广播限流与同标题折叠、`/capture/flows` 过滤计数、并行 vs 串行搜索一致性、AI 回复不含问号、ET 转换器迁移。本地验证：`tests/search`+`tests/capture`+capture 域 363 passed；`tests/ai`+`tests/domains/test_notifications_broadcasts.py`+`tests/capture/test_capture_api.py` 49 passed；`tests/core`（events/detection batch/settings/perf_indexes）31 passed；关联规则 12 passed；`tests/domains/test_r18_stability_perf.py`+签名源/升级 30 passed；前端 `tsc --noEmit`、vitest 18+53 passed。

**真机 v2.0.18 验证（2026-12-31 04:18–05:07 CST，受测主机，build `2.0.18.20261230185755.384f077`）**：
- 升级：detached `install.sh upgrade --bundle <离线包> --yes`，04:17:26 完成备份（8.6G），04:17:45 重启服务，04:18:28 `RC=0`；`/version` 2.0.18，`/health` ok，`capture.status=ready`（live 任务运行，recent_packets 30s 窗口 61k），`event_bus.worker_alive=true`、`failed=0`。备份保留 `pre_upgrade_2.0.17_20261230-190123.tar.gz`。
- ET sticky buffer 修复生效：启动日志 `et converter upgrade: source 1 marked due for immediate re-convert`；第一次自动 tick 因历史遗留的 `upgrade_history#149`（12-30 22:51 app 自动升级卡在 `running`、无恢复机制）被 `upgrade_in_progress` 阻塞，复位该陈旧任务后 04:33 自动升级成功（history#150，包 `etopen-cf17a062046478b2` 激活）。`ids_rules` 中 2000 条 ET 规则 1997 条带 `match.buffers`；`et2001891` 的 `match={"buffers":["http.user_agent"],"case_sensitive":true}`，证据 `matched_field=http.user_agent`。
- 告警风暴停止：`et2001891` 告警在 04:33 重转完成后新增 **0 条**（04:33 该分钟 1,456 条为旧规则窗口）；报警速率从 ~1,500 条/分钟降至 04:37 后 0–45 条/2 分钟（仅 ET 6 条 Minerva SQLi 规则每次 6 条 + 威胁情报命中）。`broadcasts` 自动播报从 100–190 条/分钟降至 ≤约 12+18 条/2 分钟（`auto:alert.created` 限流 20/分钟生效 + 60s 同标题折叠）。
- 事件队列：升级后进程日志 `deferred event queue full` / `correlation rule .* failed` / `InFailedSqlTransaction` / `queue_full` 计数 **0**；`event_bus` 30s 增量 published=50、dispatched=5,851、dropped 不变、failed=0。
- 搜索耗时（临时只读令牌，实测）：`scope=all&q=192.168.1` 0.9–4.6s（`degraded=false`，7 组全部返回）；`flows q=192.168.1` 0.61–1.01s（took_ms 530）；`flows q=192.168.1.0/24` 0.18s；`alerts q=192.168.1` 0.35s；`tls` 0.24s；`dns` 0.28s；`facets flows q=evil` 0.59s。升级后诊断 DLL 中 `search group .* timed out` 仅 2 次（旧窗口一次 all 查询 tls/dns 各 5s 超时，随后恢复正常）。
- 采集写入现状（如实记录，未完全消除）：主机为单块卷 HDD（`ROTA=1`），磁盘 `util≈95–99%`、`iowait≈37%`；`flows` 4 个 chunk 均未压缩（`is_compressed=false`，单 chunk 21G 堆 + 索引合计约 190G），磁盘使用率 86%，`retention.disk_emergency_percent=80` 使 disk guard 每 30s 触发但无可回收数据（flow_days=30 内 4 天 chunk 不删）。流量写入在 30s 事件循环里 `COPY flows` 单事务持续 40–57s，`flows` 写入滞后约 4–5 分钟（`flows_created_at` 与 `start_time` 差约 4m）；`capture_flows` writer 队列 261/512、`dropped_chunks=0`、`shed_chunks=0`、`lock_retries=0`，吞吐约 154 flows/s 提交（60s 实测 seq +8,540 / committed +9,219）。`/capture/flows` 默认 24h 列表 3.0–4.1s（有界计数全表列投影），`direction=external` 过滤计数在 24h 窗超过 60s 超时（聚合计划为并行 index-only scan + filter，但命中大量数据）；`protocol=TCP` 136–197ms，`app_protocol=TLS` 1.4–1.9s。该项属于真实磁盘 I/O 瓶颈与既有 `flows` 归档/压缩策略问题，非本次代码回归；后续建议评估启用 flows 压缩（`compress_after`）、降低 `retention.flow_days` 或升级为 SSD。
- AI：本地规则引擎回复实测无「?」/「？」且无「你的问题」回显，输出「已确认事实 / 不确定项/缺失字段 / 建议下一步核查」结构。
- 清理：临时只读令牌 3 个（id 27/29/30/31? 实际 27,28,29,30,31 已全部撤销）与临时用户 `qa_ro_v218*` 全部停用；暂存离线包与 `/tmp/sulan-upgrade-2.0.18.*` 已删除；`qa_users_active=0`、`qa_tokens_active=0`。

## 23. v2.0.19：flows 列表过滤计数超时回归修复 / 陈旧升级任务自动恢复 / 磁盘守护减负（2026-12-31）

**真机 v2.0.18 后续发现的问题**（详见 §22 真机验证）：
- `/capture/flows?direction=external` 在 24h 窗超过 60s 超时。v2.0.18 把有界计数改成 `stmt.order_by(None).limit(cap+1)`：去掉 `ORDER BY` 后 PostgreSQL 无法利用 `(start_time, id)` 索引提前终止 `LIMIT`，对未建索引的过滤列（direction/internal、协议 TLS 等）退化为整窗扫描；且超过上限时再执行一次无 `LIMIT` 的精确 `COUNT(*)`，在千万级窗口上必超时。实测保留排序的窄列 `SELECT id ... ORDER BY start_time DESC, id DESC LIMIT 20001`：`direction=external` 45ms、`protocol=TCP` 38ms、`has_alert` 198ms、`app_protocol=TLS` 515ms（对照去掉排序：external/TCP 均 >8s 超时）。
- 宿主 12-30 22:51 自动调度创建的 `upgrade_history#149`（app 升级）因服务重启中断但状态仍为 `running`，导致 `upgrade_in_progress` 永久阻塞自动升级 tick（v2.0.18 的 ET 转换器迁移因此无法自动执行，需人工复位后才在 04:33 重转成功）。
- `storage_guard` 每 30s 执行 `_pcap_refs`，无条件读取全部 `alerts.pcap_file_id`（主机 87 万条非空，无索引，整表扫描），即使 `pcap_files` 为空也照扫，持续占用 I/O。

**v2.0.19 修复**：
1. **flows 列表计数**（`capture/router.py`）：单次有界子查询，投影仅 `id`、保留 `ORDER BY` 与 `LIMIT cap+1`（`stmt.with_only_columns(Flow.id).limit(cap+1)`）；不再做第二次精确 `COUNT(*)`；在 PostgreSQL 上用保存点 + `SET LOCAL statement_timeout='3000ms'` 限定计数，计数超时仅记录警告并让 `total=cap+1, total_is_lower_bound=true`，列表请求仍 200（行查询本身在超时后继续正常执行；`set_config` 在 finally 恢复原 statement_timeout）。
2. **陈旧升级任务自动恢复**（`signatures/upgrade_service.py`、`signatures/router.py`）：新增 `recover_stale_upgrade_jobs(db, max_age_seconds, now=None)`；`on_startup` 以 `max_age_seconds=0` 复位所有 `pending/running` 历史（启动时不可能有存活线程），`auto_upgrade_tick` 每 30s 以 1800s 阈值兜底线程异常退出场景；恢复行写 `status=failed, finished_at, message, detail.recovered_stale=true`。
3. **磁盘守护减负**（`storage_guard/service.py`）：`_pcap_refs` 在 `pcap_files` 为空时直接返回空集合，跳过 `alerts.pcap_file_id` 全表扫描；有 PCAP 行时行为不变（仍保护被引用的证据）。
4. **测试**：`tests/domains/test_r18_stability_perf.py` 追加 4 项（单次有序有界计数 SQL、计数超时降级 200+下界、陈旧升级任务恢复、无 PCAP 行时 `_pcap_refs` 短路），共 15 项；`tests/domains/test_storage_guard.py` 全部通过；`tests/capture` + 签名源 + 关联规则 180 项通过。

