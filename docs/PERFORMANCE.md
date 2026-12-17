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

### 2.1 索引与迁移（无新增表）

- 模型与迁移共用同一组索引定义：`src/backend/app/core/db.py` 的 `_PERF_INDEXES`；新库由 `create_all` 创建，旧库由 `_ensure_schema_compat()` 调用 `_ensure_perf_indexes(insp, table_names, bind=engine)` 以 `CREATE INDEX IF NOT EXISTS` 补齐。
- 新增复合索引：
  - `alerts(first_seen,id)`、`iocs(last_seen,id)`、`recovered_files(first_seen,id)`
  - `flows(start_time,id)`、`dns_records(query_time,id)`、`tls_sessions(handshake_time,id)`、`log_entries(event_time,id)`
- 保留既有单列/业务索引；T81 当时 `Base.metadata.tables` 为 60，未新增表，旧库无需重建表数据。**当前表数为 61**（2026-12-17 应用特征库新增 `app_signatures`，见 `CONTRACT_CHANGES.md` 与 `modules/signatures.md` §10；表数断言已同步 61）。
- 迁移测试注入独立 `bind`，避免测试环境全局 engine 副作用。

### 2.2 仪表盘缓存与实时统计

- `_db_stamp` 由 8 次数据库往返改为 1 条 `UNION ALL`（8 个 `MAX(pk)+MAX(time)` 分支），异常时回退为固定 stamp。
- `_cache_key` 对 `window ∈ {1h,6h,24h,7d,30d}` 剔除随 `now()` 变化的 `start/end`；自定义绝对时间窗仍以边界作为键的一部分，避免串窗。
- `cache_ttl()` 读取 `NDR_DASHBOARD_CACHE_TTL`（秒，默认 10；`0` 关闭缓存）；`_CACHE_MAX=256` 防止无界增长。
- `_cached(..., realtime=True)` 绕过 TTL 缓存，但仍以 `rt:` + endpoint + 归一化参数 + `realtime` 为键做 singleflight 并发合并；等待方取 `deepcopy`，leader 抛错时等待方回退自行重建。相对/实时窗口剔除滚动的 `start/end`，但保留 `limit`、`include_probes` 等全部端点参数，避免不同选项串结果；顺序实时请求仍每次重建，新鲜度语义不变。
- `realtime_status`：流量聚合 1 条语句；威胁聚合由 6 条降为 2 条（alerts 的 4 个计数 + `MAX(first_seen)`，incidents 的 2 个计数），总计流量/威胁 3 条。该接口是独立的实时状态接口，不经过上述快照缓存。

### 2.3 检索与分页

- 每个 scope 用 `SELECT model, count(*) OVER() FROM ... WHERE ... ORDER BY ... LIMIT ... OFFSET ...` 一次取得分页数据与过滤总数；首空页直接返回 0，仅越界 offset 回退到单独 COUNT。
- `scope=all` 仍按每组独立查询，`degraded` 语义不变；LIKE 子串匹配和 `total` 聚合方式不变，不引入 FTS。
- 时间过滤字段与索引对齐：flows `start_time`、dns `query_time`、tls `handshake_time`、files `first_seen`、logs `event_time`、alerts `first_seen`。

### 2.4 告警 / 事件 / 资产

- `list_alerts` / `list_incidents`：过滤、排序、计数与分页全部在 SQL 中完成，避免 Python 全量排序切片。
- `list_assets`：同页资产共用 `_RiskContext`，批量加载时按资产 IP/ID 约束 alerts/incidents/iocs；JSON 数组 `affected_asset_ids` 仅在大批资产时跳过 LIKE 预过滤，保证不漏匹配；响应键与风险评分规则不变。

### 2.5 并发合并、响应压缩与后台检查（2026-12-17）

- **快照 singleflight**：`dashboards/service.py:_singleflight` 在锁外合并同一缓存键的重叠重建请求：首个请求重建，其余等待并取得 `copy.deepcopy` 副本（互不污染）；leader 异常时等待方回退自行重建；单个等待上限 30s。顺序请求行为不变，realtime 仍绕过 TTL 缓存。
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
- `src/backend/tests/search/test_search_performance.py`：断言单 scope 查询仅 1 条 SQL 且含 `count(*) OVER()`，`EXPLAIN QUERY PLAN` 显示使用时间索引而非全表扫描。

预期对比（测试口径）：

| 项目 | 优化前 | 优化后（测试断言） |
|---|---|---|
| `_db_stamp` SQL 条数 | 8 | 1 |
| 相对窗口缓存命中 | 0（键含 now 边界） | TTL 内 builder 仅执行 1 次 |
| `realtime_threat_stats` SQL 条数 | 6 | 2 |
| 单 scope 搜索 SQL 条数 | 2（COUNT+SELECT） | 1（`count(*) OVER()`） |
| 搜索时间过滤查询计划 | SCAN | `SEARCH flows USING INDEX ix_flows_start_time...` |
| 表数量 | 60 | 60（T81 当时；当前 61，含 `app_signatures`） |

API 兼容性：所有改动只触及查询构造、缓存键与索引；`src/docs/API.md` 增加 t3 性能说明，未删除/重命名任何响应键或参数。

## 8. v1.0.12 真机长窗口修复（2026-12-18）

- **数据戳排除 raw flows**：`_db_stamp` 不再纳入 `flows`，避免采集持续写入使 24h/7d TTL 快照永不命中；alert/incident/asset 变更即时失效，flow 类结果按 TTL（默认 10s）刷新。
- **覆盖索引**：`ix_flows_geo_cover(start_time,src_ip,dst_ip,bytes_total)` 与 `ix_flows_topology_cover(start_time,src_ip,dst_ip,protocol,app_protocol,direction,bytes_total,packets_total,alert_count)`，让 geo/topology 24h 聚合走覆盖索引、避免逐行回表；旧库启动自动 `CREATE INDEX IF NOT EXISTS`。
- **告警统计只读标量列**：`/alerts/stats` 不再 `select(Alert)` 载入 evidence/tags 等大 JSON，仅投影聚合列；响应字段与语义不变。
- **前端历史窗静默**：`ScreenLayout` 15s 软刷新跳过非 realtime 的 `screen` 查询，消除 24H overview 每 15s 重取；real-time 3s 轮询不变。
- **验证边界**：本地回归（dashboard/cache/索引/告警统计/前端 typecheck+vitest+build）通过；真实主机耗时待 v1.0.12 升级后复验，不将本地合成数据结果视为生产 SLA。
