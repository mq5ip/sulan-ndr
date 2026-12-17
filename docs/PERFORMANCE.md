# 后端性能优化记录（t3）

> 适用范围：`src/backend/app/`、`src/backend/deploy/`、`src/backend/tests/`、`src/docs/API.md`、本文档。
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
- `_cached(..., realtime=True)` 直接调用 builder，绕过缓存；realtime 数据新鲜度语义不变。
- `realtime_status`：流量聚合 1 条语句；威胁聚合由 6 条降为 2 条（alerts 的 4 个计数 + `MAX(first_seen)`，incidents 的 2 个计数），总计流量/威胁 3 条。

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

## 3. Kafka 决策（与实现一致）

**决策：当前不引入 Kafka，默认部署不新增必需外部依赖。**

- 当前为单机离线部署，主要瓶颈是 SQLite 查询计划、重复聚合与无效缓存失效，不是跨节点事件分发能力。
- 已用 SQLite 复合索引 + SQL 条件下推 + 单次聚合 + 进程内 TTL 缓存 + 现有异步任务机制解决 T81 定位的慢点。
- 进程内缓存仅用于非 realtime 快照；数据版本戳保证写入后失效，realtime 始终绕过缓存，避免跨进程一致性依赖。
- 重新评估触发条件（满足任一再评估，不预先引入）：多节点写入/查询部署；入库吞吐持续超过单 SQLite 写锁可承受范围；需要跨进程共享缓存失效或事件重放；审计要求独立消息留存与回溯；对外多消费者订阅同一事件流。届时应先做负载压测与消息量估算，再评估最小可选接入方案。

## 4. 回归证据与验证

自动化覆盖（均在 `python -B -m pytest -c src/backend/pytest.ini src/backend/tests/soc src/backend/tests/search src/backend/tests/core -q -p no:warnings` 中运行）：

- `src/backend/tests/core/test_perf_indexes.py`：断言 60 张表不变的 T81 时点断言（当前新增 `app_signatures` 后已同步为 61 张），所有 perf 索引已声明，并模拟旧库删除索引后由迁移恢复。
- `src/backend/tests/core/test_dashboard_cache_perf.py`：断言 `_db_stamp` 仅 1 条 UNION ALL（无 COUNT）、相对窗口缓存键一致而绝对窗口不一致、TTL 内缓存命中且 realtime 绕过、威胁统计 SQL ≤2 条。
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
