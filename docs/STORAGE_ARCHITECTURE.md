# 存储与缓存架构（PostgreSQL 16 + TimescaleDB，t32 口径）

> 适用范围：`src/backend/app/` 的持久化、仪表盘快照缓存与事件总线。本文描述 **t31 移除 SQLite 之后** 的实际形态：PostgreSQL 16（psycopg 3）是唯一关系数据库，TimescaleDB 由 t32 接入并在启动时把 4 张遥测大表转换为 hypertable。
> 历史口径：t6 的“SQLite 为默认、TSDB 暂不引入”结论已被本文取代；PERFORMANCE.md `9/`12/`13 的 SQLite 数字只作历史留存，不能当作当前 PostgreSQL/TimescaleDB 的性能基线。部署、安装、备份与 SQLite→PG 数据搬迁的权威说明见 [POSTGRESQL_DEPLOYMENT.md](POSTGRESQL_DEPLOYMENT.md)；接口字段见 [API.md](API.md) `17.1/`17.2；本轮测试证据见 [PERFORMANCE.md](PERFORMANCE.md) `16。

## 1. 当前形态

| 层次 | 技术 | 默认 | 状态与说明 |
|---|---|---|---|
| 关系存储 | PostgreSQL 16 + psycopg 3 | 唯一后端 | t31 已移除 SQLite 方言与 SQLite URL；显式 sqlite URL 在配置校验阶段抛 `ValueError` |
| 时序扩展 | TimescaleDB（`app/core/tsdb.py`） | `NDR_TSDB_ENABLED=1` | 启动时安装扩展并把 `flows`/`dns_records`/`tls_sessions`/`log_entries` 转为 hypertable；缺扩展且开启时启动失败（fail fast）；本地无扩展的测试显式 `NDR_TSDB_ENABLED=0` |
| 仪表盘快照缓存 | 进程内 L1 + singleflight；可选 Redis L2 | `NDR_CACHE_BACKEND=memory` | Redis 只缓存仪表盘快照 JSON，fail-open；见 `5 |
| 实时事件 | 进程内 `EventBus` | 进程内 | 未引入 Kafka/MQ；见 `6 |
| 压缩 | TimescaleDB 压缩策略 | 7 天后压缩（`NDR_TSDB_COMPRESS_AFTER_DAYS=7`，0 关闭） | 每表按低基数列 `segmentby`、按时间+id `orderby`；见 `3.2 |
| 数据库级保留 | TimescaleDB retention 策略（可选） | 关闭（`NDR_TSDB_RETENTION_DAYS=0`） | 应用层保留清理仍然存在；两层关系见 `4.3 |

**验证口径（重要）**：本机只有普通 PostgreSQL 16.2（仅 `plpgsql`，无 timescaledb 扩展）。代码已落地，普通 PG 上的约束替换/索引/ORM 与批量写入行为有真实数据库测试；但 `CREATE EXTENSION timescaledb`、`create_hypertable`、压缩设置、策略函数、chunk/压缩任务与真实 hypertable 上的查询尚未实际执行过。详见 `7 的未验证边界，t34 复验前不得把“已集成”表述为“已在 TimescaleDB 上运行验收”。

## 2. 连接、参数与启动

### 2.1 连接参数

- 连接只有一个权威配置：`database_url`，部署应设置 `NDR_DATABASE_URL`，格式 `postgresql+psycopg://<user>:<password>@<host>:<port>/<db>`（口令按 URL 规则转义）。代码同时接受 `DATABASE_URL` 作为同一字段的别名（t31 的 `AliasChoices("DATABASE_URL", "NDR_DATABASE_URL")`；两者同时设置时 `DATABASE_URL` 优先）。部署脚本只写其中一个，推荐只设置 `NDR_DATABASE_URL`，避免两个值不一致。
- 未设置显式 URL 时，由下列分量拼接 `postgresql+psycopg://` URL（t31 行为，未改变）：

| 环境变量 | 默认 | 说明 |
|---|---|---|
| `NDR_DATABASE_URL` | 未设 | 显式 PostgreSQL URL，部署首选；唯一权威连接串 |
| `DATABASE_URL` | 未设 | 同一 `database_url` 字段的兼容别名；与 `NDR_DATABASE_URL` 同设时优先。不要同时设置两个 |
| `NDR_PG_HOST` | `127.0.0.1` | 未设显式 URL 时使用 |
| `NDR_PG_PORT` | `5432` | 同上 |
| `NDR_PG_USER` | `postgres` | 同上 |
| `NDR_PG_PASSWORD` | 空 | 同上；只从部署环境读取，不写日志/文档 |
| `NDR_PG_DB` | `sulan_ndr` | 同上 |

- 显式 `sqlite://`、`sqlite+pysqlite://`、`sqlite+aiosqlite://` URL 直接在 `Settings.model_post_init` 抛 `ValueError`，不会静默回退。本文、日志与状态接口都不输出 DSN、口令或原始异常文本。

### 2.2 TimescaleDB 配置（`app/core/config.py`）

| 环境变量 | 默认 | 合法范围 | 作用 |
|---|---|---|---|
| `NDR_TSDB_ENABLED` | `1`（true） | 布尔 | 默认开启：启动时安装扩展并转换 4 张表。生产必须为 `1`（t33 的安装脚本写入）。普通 PostgreSQL 测试/开发库必须显式设 `0`；此时 `ensure_tsdb` 是纯 noop，返回 `False` |
| `NDR_TSDB_CHUNK_DAYS` | `1` | 1–3650 | `create_hypertable(..., chunk_time_interval => INTERVAL 'N days', ...)`，四表共用 |
| `NDR_TSDB_COMPRESS_AFTER_DAYS` | `7` | 0–3650 | >0：设置压缩参数并 `add_compression_policy(compress_after => INTERVAL 'N days')`；0：不启用压缩设置，并 `remove_compression_policy(if_exists => TRUE)` |
| `NDR_TSDB_RETENTION_DAYS` | `0`（关闭） | 0–36500 | 0：`remove_retention_policy(if_exists => TRUE)`（默认无保留 job）；>0：`add_retention_policy(drop_after => INTERVAL 'N days')` |

值由 pydantic 校验（整数/范围），非法配置在加载设置时失败；DDL 中的 interval 由已校验整数拼接（`INTERVAL 'N days'`），不接受原始用户文本。策略阈值只影响时间阈值，不是业务过滤条件。

### 2.3 启动初始化顺序（`app/core/db.py::init_db`）

```text
Base.metadata.create_all(bind=engine)   # 普通建表（已有则 no-op）
  → _ensure_schema_compat()               # 增量补列/补表与性能索引（t31 既有）
  → ensure_tsdb(engine)                   # t32：扩展、hypertable、索引、压缩、策略
  → ensure_defaults(db) / ensure_default_admin(db)
```

`ensure_tsdb` 在一个事务（`engine.begin()`）内按目录 `TSDB_TABLES` 顺序处理。开启时：

1. `CREATE EXTENSION IF NOT EXISTS timescaledb`；查询 `pg_extension.extversion`，未注册则失败。
2. 对每张表：从 `pg_constraint` 查找该表自身的 PK/FK 以及 **引用该表的外键**，逐条 `ALTER TABLE ... DROP CONSTRAINT IF EXISTS ...`；随后执行 `SELECT create_hypertable(CAST(:relation AS regclass), CAST(:time_column AS name), chunk_time_interval => INTERVAL 'N days', if_not_exists => TRUE, migrate_data => TRUE)`。`migrate_data => TRUE` 使已有普通表中的历史数据在转换时迁入 chunk。
3. 执行 `CREATE INDEX IF NOT EXISTS` 建 t32 的 5 条非唯一索引（`3.1`）。
4. 查询 `timescaledb_information.hypertables` 的 `compression_enabled/primary_dimension`：若 hypertable 不存在或分区列与目录不一致则失败；若 `compress_after_days>0` 且尚未启用压缩，则 `ALTER TABLE ... SET (timescaledb.compress, timescaledb.compress_segmentby='…', timescaledb.compress_orderby='…')`。
5. 执行策略：压缩 `add_compression_policy(CAST(:relation AS regclass), compress_after => INTERVAL 'N days', if_not_exists => TRUE)` 或 `remove_compression_policy(..., if_exists => TRUE)`；保留 `add_retention_policy(..., drop_after => INTERVAL 'N days', if_not_exists => TRUE)` 或 `remove_retention_policy(..., if_exists => TRUE)`。均带幂等参数。

**失败语义**：开启状态下任何一步（扩展缺失、权限不足、DDL 失败、目录校验不符）都会抛出 `RuntimeError`，消息提示“TimescaleDB initialization failed (t32). PostgreSQL must provide the timescaledb extension (shared_preload_libraries=timescaledb); for a plain PostgreSQL test/development database set NDR_TSDB_ENABLED=0.”，由 `init_db` 向上传播使启动失败——不会静默退回普通表而让状态接口谎称已启用。日志只记录异常类名，HTTP 状态也不返回原始异常；原始异常通过 `raise ... from exc` 保留给进程内诊断。关闭时在打开事务前返回，不执行任何以上语句。

部署侧对齐：t33 的 `src/deploy/postgres_setup.py` 写 `NDR_TSDB_ENABLED=1` 并 `CREATE EXTENSION IF NOT EXISTS timescaledb`；`src/deploy/migrate_sqlite_to_pg.py --require-timescale` 只检查 `pg_extension` 是否登记 timescaledb，SQLite→PG 搬迁本身不生成 Timescale DDL——扩展安装后的 hypertable/压缩/保留转换全部由本模块在应用启动时拥有。

## 3. 表清单与 hypertable 设计

### 3.1 表清单（62 张 ORM 表，按职责分组）

| 分组 | 表 | 备注 |
|---|---|---|
| **时序遥测（hypertable）** | `flows`、`dns_records`、`tls_sessions`、`log_entries` | 仅这 4 张由 `ensure_tsdb` 转换；见下方目录 |
| 采集与还原 | `capture_tasks`、`pcap_files`、`recovered_files`、`tls_session_keys`、`log_sources` | `recovered_files.flow_id→flows.id` 与 `log_sources` 被 `log_entries.source_id` 引用的外键在转换时移除 |
| 资产 | `assets`、`asset_discovery_candidates` | 普通表 |
| 告警与事件 | `alerts`、`incidents`、`incident_comments`、`incident_timeline`、`correlation_rules`、`attack_chains`、`attack_chain_nodes`、`attack_chain_edges` | 普通表（`alerts.flow_id` 原本就无外键） |
| 分布式探针 | `probe_nodes`、`probe_enrollment_tokens`、`probe_commands`、`ingest_batches`、`probe_sync_states` | 普通表 |
| 检测/特征库/升级 | `ids_rules`、`av_signatures`、`app_signatures`、`signature_packages`、`upgrade_sources`、`upgrade_history` | 普通表 |
| 情报/响应编排/通知 | `iocs`、`ioc_sources`、`intel_providers`、`intel_cache`、`intel_queries`、`sandbox_submissions`、`firewall_devices`、`response_policies`、`response_actions`、`response_action_logs`、`notification_channels`、`notification_routes`、`notification_deliveries`、`broadcasts` | 普通表 |
| 认证/审计/确认 | `users`、`refresh_tokens`、`api_tokens`、`ws_tickets`、`audit_logs`、`confirmation_tokens` | 普通表 |
| AI / TTS | `ai_providers`、`ai_conversations`、`ai_messages`、`ai_insights`、`ai_reports`、`ai_usage`、`tts_config` | 普通表 |
| 系统与其他 | `system_settings`、`geoip_records`、`saved_searches`、`network_interfaces`、`static_routes` | 普通表 |

表模型全部在 `src/backend/app/models/**`。除 4 张 hypertable 外，其余表保持原有主键、唯一与外部键；Timescale 转换只触碰 hypertable 自身及其关联外键。t32 不新增/删除业务表或列。

**Hypertable 目录（`app/core/tsdb.py::TSDB_TABLES`）**：

| 表 | 分区列（非空） | `compress_segmentby` | `compress_orderby` | t32 新索引（非唯一） |
|---|---|---|---|---|
| `flows` | `start_time` | `protocol, direction` | `start_time DESC, id DESC` | `ix_tsdb_flows_id_start_time (id, start_time)` |
| `dns_records` | `query_time` | `query_type, response_code` | `query_time DESC, id DESC` | `ix_tsdb_dns_records_id_query_time (id, query_time)` |
| `tls_sessions` | `created_at` | `tls_version` | `created_at DESC, id DESC` | `ix_tsdb_tls_sessions_id_created_at (id, created_at)`、`ix_tsdb_tls_sessions_created_at_id (created_at, id)` |
| `log_entries` | `event_time` | `severity, log_type` | `event_time DESC, id DESC` | `ix_tsdb_log_entries_id_event_time (id, event_time)` |

- **时间列选择**：`flows.start_time`（流开始时间）、`dns_records.query_time`、`log_entries.event_time`（事件时间而非接收时间）；`tls_sessions` 用摄入时间 `created_at`，因为 `handshake_time` 可为空，TimescaleDB 分区列必须 NOT NULL。
- **segmentby/orderby 取舍**：segment 列是低基数的协议/类型/严重级别，压缩按这些列分段以减少解压扫描量；orderby 以分区时间倒序为首并附 `id DESC` 作为并列时的稳定排序。具体压缩率/扫描收益未在真实扩展上量测。
- **索引**：`create_hypertable` 会处理分区列时间索引；ORM 既有索引（`ix_flows_start_time`、`ix_log_entries_event_time` 等）与 t31 覆盖索引（`ix_flows_geo_cover`/`ix_flows_topology_cover`/`ix_flows_traffic_cover` 等）保持原定义，`Base.metadata.create_all`/`_ensure_perf_indexes` 在普通表阶段已创建，Timescale 转换后由扩展映射到各 chunk。t32 追加的 5 条索引均为 `IF NOT EXISTS` 的非唯一 B-tree：`(id, <分区列>)` 服务 `db.get(Model, id)` 与主键查回，TLS 额外 `(created_at, id)` 服务按时间分页（该表没有额外的同形 ORM 覆盖索引）。**没有在真实 hypertable/chunk 上做过 EXPLAIN 或索引命中验证。**

### 3.2 压缩与保留策略

- **压缩**：默认 `NDR_TSDB_COMPRESS_AFTER_DAYS=7`。仅当 `timescaledb_information.hypertables.compression_enabled=false` 时执行一次 `ALTER TABLE ... SET (timescaledb.compress, timescaledb.compress_segmentby='…', timescaledb.compress_orderby='…')`，并注册 `add_compression_policy(compress_after => INTERVAL '7 days', if_not_exists => TRUE)`，由 Timescale 后台 job 压缩超过阈值的 chunk。`NDR_TSDB_COMPRESS_AFTER_DAYS=0` 时不执行该 ALTER，并 `remove_compression_policy(if_exists => TRUE)`；它不会解压已压缩 chunk，也不会清除已经存在的表级压缩选项。
- **保留**：默认 `NDR_TSDB_RETENTION_DAYS=0` → `remove_retention_policy(if_exists => TRUE)`，不注册自动删除。>0 时 `add_retention_policy(drop_after => INTERVAL 'N days', if_not_exists => TRUE)`，由 Timescale 后台 job 删除整块超龄 chunk。应用层的 `/capture` 与日志保留清理（`4.3`）不依赖此开关。
- **幂等**：`CREATE EXTENSION IF NOT EXISTS`、`create_hypertable(if_not_exists => TRUE, migrate_data => TRUE)`、`CREATE INDEX IF NOT EXISTS`、`DROP CONSTRAINT IF EXISTS`、`add_*_policy(if_not_exists => TRUE)`、`remove_*_policy(if_exists => TRUE)` 使重复启动可重入；每表先删除再检查/创建，策略每轮都按当前配置重申。`ensure_tsdb` 不执行 `DROP TABLE`、不清数据。
- **配置变更边界**：代码只在策略不存在时添加（`if_not_exists => TRUE`），不调用 `alter_job`；已有 hypertable 的 chunk 间隔也不会被 `create_hypertable(if_not_exists=>TRUE)` 修改；压缩选项只在 `compression_enabled=false` 时设置。因此修改 `NDR_TSDB_CHUNK_DAYS`/压缩阈值/segmentby 后不要假设重启会自动更新既有对象，需在真实 TimescaleDB 上核对 `timescaledb_information.jobs`/`hypertables`，必要时人工 `alter_job`/`set_chunk_time_interval`（本节属运维提示，未在真实扩展上实测）。
- **关闭开关不是回滚**：已有 hypertable 后把 `NDR_TSDB_ENABLED` 设为 0，只会让应用跳过 `ensure_tsdb`；数据库里已转换的 hypertable、已注册的压缩/保留 job 仍然存在并继续由 Timescale 后台执行。同理，删除 retention 策略不会恢复已删数据。上线/关闭前按部署文档备份。

## 4. 约束取舍、ORM 兼容与保留清理

### 4.1 被移除的约束（实测 8 条）

TimescaleDB 要求 hypertable 上的唯一索引/主约束必须包含分区列；模型中的单列主键 `id` 与外键因此不能保留为数据库约束。`ensure_tsdb` 先按 `pg_constraint`（`contype IN ('p','f')` 且约束属于该表，或外键引用该表）枚举并删除，再转换。在本地普通 PG16 由 `Base.metadata.create_all` 新建的库上实测被移除的 8 条（约束名由 PG 自动命名）：

| 约束 | 类型 | 说明 |
|---|---|---|
| `flows_pkey` / `dns_records_pkey` / `tls_sessions_pkey` / `log_entries_pkey` | 主键 | 4 张 hypertable 的单列 `id` 主约束被移除；ORM 元数据仍声明 `primary_key=True` |
| `dns_records_flow_id_fkey`、`tls_sessions_flow_id_fkey` | 外键（子表→flows） | 列 `flow_id` 保留为可空普通列；索引 `ix_dns_records_flow_id`、`ix_tls_sessions_flow_id` 保留 |
| `recovered_files_flow_id_fkey` | 外键（`recovered_files`→flows） | `recovered_files` 本身不是 hypertable，但它引用 flows，因此该外键同样被移除；`flow_id` 列与 `ix_recovered_files_flow_id` 保留 |
| `log_entries_source_id_fkey` | 外键（log_entries→log_sources） | `source_id` 保留普通列；索引 `ix_log_entries_source_id` 保留；`log_sources` 表不变 |

实测在删约束前四表共 4 个 PK + 4 个 FK，删除后 `pg_constraint` 中相关约束为 0，全部索引非 UNIQUE。其他普通表上的主键/外键/唯一约束不动。

**这是有意取舍，不是“含分区列的唯一索引”**：t32 选择完全移除单列 PK，而不是建立 `UNIQUE(id, <分区列>)`；`id` 的唯一性由序列分配与应用写入保证，数据库不再强制。新增的 `(id, <分区列>)` 索引是非唯一查询索引。影响：直接手写 SQL 插入重复 `id`（或不同分区时间下重复 id）不会被 DB 拒绝；`ON CONFLICT (id)` 在这四表上不可用（全库当前没有 `ON CONFLICT` 用法）。t34 如需改为复合唯一约束，须在真实 TimescaleDB 上重新验证压缩/写入兼容性。

### 4.2 ORM 与批量写入保持可用

- SQLAlchemy 模型仍以 `id` 为主键并保留 `ForeignKey` 声明用于映射/查询；数据库约束被移除后 ORM identity、`db.get(Flow, id)`、关系加载和 `order_by(start_time.desc(), id.desc())` 仍按原 SQL 工作。`drop constraint` 不会删除列的序列默认值：本地 PG 实测 `pg_get_serial_sequence('flows','id')` 仍非空。
- 批量写入路径 `app/domains/capture/batch_persist.py` 保持原实现：`SELECT nextval(pg_get_serial_sequence('flows','id')) FROM generate_series(...)` 预分配 `id`，再用 `insert(Flow.__table__)` 的 Core executemany 显式带 `id` 批量插入（配合组提交/SAVEPOINT）。t32 未改写入代码；真实普通 PG 的契约测试模拟了“nextval 预分配两个 id → Core 批量插入两行 → 按 id 查回、Flow 总数增加”并通过。全部业务 SQL 中无 `ON CONFLICT`。
- 常用查询（时间窗过滤、geo/topology/traffic 聚合、search 分页、dns/tls/log 列表与统计）在 t32 未改 SQL 文本；TimescaleDB 是 PostgreSQL 扩展，普通 SQL 设计上可继续在 hypertable 上执行，但本地无扩展，**没有**在真实 hypertable 上编译执行这些查询或与普通表结果做逐项对比；本轮真实 PG 的等价性回归是在普通表（`NDR_TSDB_ENABLED=0`）上跑的全量测试，以及 `test_tsdb_pg.py` 中的时间窗求和、`GROUP BY protocol`、倒序分页、更新、删除等代表用例。
- 约束移除后其他依赖 DB 级联/约束的路径：原 `ondelete="SET NULL"` 等数据库行为不再触发（外键已不存在）；保留清理已显式先置空/先删子表（`4.3`）。其他通过 `flush` 依赖 FK 的 ORM 关系需按现有全量回归结果理解；不存在依赖 `ON DELETE CASCADE` 删除这四表的路径。

### 4.3 数据删除与应用层保留（hypertable 兼容）

- **流量保留**（`app/domains/capture/service.py::run_retention`）：先 `UPDATE dns_records SET flow_id=NULL`、`tls_sessions`、`recovered_files` 中命中旧 flow id 的行，再按 id 批量 `DELETE FROM flows`。因为外键已移除，这一步不再依赖 `ON DELETE SET NULL`，而是应用显式维护引用；`flow_id` 列与索引保留，历史 DNS/TLS 记录不会被连带删除。
- **统一存储保护（`app/domains/storage_guard/service.py`）**：`storage.retention` 每 6 小时按 `retention.flow_days/dns_days/tls_days/log_days/alert_days/audit_days/file_days/pcap_days` 全量清理（TimescaleDB 优先 `drop_chunks` 整块删除，再做有界主键批量删除）；`storage.disk_guard` 每 30 秒检查数据盘使用率，达到 `retention.disk_emergency_percent`（默认 90%）后按严重度分档缩短有效保留天数，依次清理孤立 PCAP 文件、过期数据与最旧未引用 PCAP，直到低于 `retention.disk_target_percent`（默认 80%）；被引用的 PCAP/还原文件保留。若使用率仍达到临界水位（95%）且无可清理项，进入紧急释放：按最旧优先删除 `source=live` 的原始采集 PCAP 文件并清空 `Alert.pcap_file_id` / `Flow.pcap_file_id` / `related_*` 悬挂引用（告警/事件记录与证据摘要、上传/提取的 slice 证据保留），避免根分区被写满导致 PostgreSQL 无法启动（`removed.emergency_pcaps`）。采集写入侧在磁盘使用率 ≥ 94%（或可用空间 < 1024MB）时暂停生成新的实时 PCAP 文件（流/DNS/TLS/告警仍正常入库），由 `NDR_CAPTURE_MAX_DISK_PERCENT`/`NDR_CAPTURE_MIN_FREE_MB` 调整。手动入口 `GET /system/storage/overview`、`POST /system/storage/disk-guard`、`POST /system/storage/purge/preview`、`POST /system/storage/purge`（确认令牌 action=`storage.purge`）。
- **日志源删除/日志保留**（`app/domains/logs/service.py`）：删除日志源时先 `DELETE log_entries WHERE source_id=...` 再删 `log_sources`；日志保留按 `event_time` 条件删除 `log_entries`。没有外键后引用完整性由这些服务代码保证；绕过服务直接 SQL 删除 `flows`/`log_sources` 可能留下孤儿 `flow_id`/`source_id`，属已披露限制。
- **Timescale 保留策略与应用保留并存**：`NDR_TSDB_RETENTION_DAYS>0` 时 Timescale 后台 job 按 chunk 粒度删除超龄 chunk（可能连同边界 chunk 内未超龄的行一起删），应用层仍按自己的天数删除明细。两者谁先命中谁删；默认数据库级保留关闭，保留周期由部署方显式设置并确认与业务保留目标一致。
- 测试重置 `reset_db` 的 `TRUNCATE ... RESTART IDENTITY CASCADE` 未在真实 hypertable 上验证（普通 PG 全量通过）。

---


## 5. Redis 可选 L2 快照缓存（已落地）

### 5.1 定位与数据流

- **只缓存非 realtime、TTL>0 的仪表盘快照 JSON**（与现有进程内 L1 缓存的键、值完全相同，`_cache_key` 对相对窗口做归一化）。realtime 请求既不读也不写 Redis。
- 读路径：L1 命中 → 返回 deepcopy；否则 `cache_store.get(key)` 命中 → 回填 L1 → 返回；否则 `_singleflight` 重建 → 写 L1 → `cache_store.set(key, value, ttl)`。
- 键：`NDR_REDIS_KEY_PREFIX`（默认 `ndr:dash:`）+ 仪表盘缓存键。TTL 以毫秒 `px` 传给 Redis，与 L1 的 TTL 一致（默认 10 s）。
- 失效：告警/事件/资产等业务表的 `_db_stamp` 变化会改变缓存键并使旧键自然过期；`_db_stamp` 不包含 raw flows（v1.0.12 起），所以 flow 类快照的新鲜度由上界 TTL 决定。多 worker 时各进程的 L1 不会被他方立即清除，最旧数据不超过 TTL。`clear_cache(prefix)` 同时清理本地 L1 和 Redis 中该前缀下的键（`SCAN` + 分批 `DEL`，不触碰其它前缀）。

### 5.2 配置（全部有默认值，默认即旧行为）

| 环境变量 | 默认 | 说明 |
|---|---|---|
| `NDR_CACHE_BACKEND` | `memory` | 仅当严格等于 `redis`（忽略大小写与首尾空白）时启用 L2 |
| `NDR_REDIS_URL` | `redis://127.0.0.1:6379/0` | 可由部署方提供口令；`cache_store.stats()` 对 URL userinfo 和错误文本做 `***@` 脱敏 |
| `NDR_REDIS_KEY_PREFIX` | `ndr:dash:` | 共享 Redis 的命名空间隔离 |
| `NDR_REDIS_TIMEOUT` | `0.2` | 连接/读写超时（秒），夹取 0.01–5.0 |
| `NDR_REDIS_RETRY_SECONDS` | `30` | 任一错误后熔断秒数（0–3600），到期自动重试 |
| `NDR_REDIS_MAX_VALUE_BYTES` | `2000000` | 值 JSON 的 UTF-8 字节上限（最小 1024），超限跳过写 L2 |

### 5.3 降级语义（fail-open）

| 情况 | 行为 | 对接口的影响 |
|---|---|---|
| `redis` 包未安装 | 不导入；`stats()['import_failed']=True`、`errors=1`，进入熔断，期间不再尝试 | 无：等同默认 `memory` 路径 |
| 连接拒绝/超时/命令报错 | 计数 `errors`，记录脱敏后的 `last_error`（≤160 字符），熔断 `NDR_REDIS_RETRY_SECONDS` | 无：本次视为 miss，L1/重建照常 |
| 值损坏（非 JSON，如被外部写入或截断） | `json.loads` 失败视为 miss，`misses` 计数 +1（没有单独的 corrupt 计数） | 无：重建 |
| 值不可序列化（NaN/object 等）或 UTF-8 字节超过上限 | 不调用 Redis，`skipped` 计数 +1 | 无：只写 L1 |
| 熔断期间 | 不访问 Redis，L1 与 singleflight 继续工作 | 无 |

### 5.4 离线部署与安全

- 默认部署**无需**任何新包或服务；Redis 相关依赖未改动（PostgreSQL 驱动与 tzdata 的依赖变更见部署文档）。启用 L2 需要两件事：部署机上有 Redis 服务；离线 wheelhouse 补入与目标 Python 匹配的 `redis` 包并在目标机 `pip install --no-index --find-links <wheelhouse> redis`。本轮没有把该包打进发布物，也没有在实体机验证该安装路径。
- 建议 Redis 仅监听 `127.0.0.1`/内网并启用认证；含口令的 `NDR_REDIS_URL` 只写入部署机的 `ndr.env`（受现有权限模型保护），不写入工单/日志/截图。`cache_store.stats()` 只做事后脱敏，不保证第三方库在任何异常文本里都不回显 URL——因此异常只截 160 字符且已做 userinfo 替换。
- 未做：分布式锁、跨进程缓存失效通知、缓存预热、把告警/事件写入 Redis。

## 6. Kafka / MQ 评估

现状：`app/core/events.py` 的 `EventBus` 是进程内队列（`maxsize=20000`，满时丢最旧）+ daemon 分发线程，进行 WebSocket 推送；`publish_after_commit` 保证事务提交后才投递。它不跨进程、不持久化、不支持重放。

**本轮不引入外部 MQ**，理由：

- 单机部署只有一个后端进程和一条写入链路；没有跨节点订阅者，进程内总线已满足实时推送。
- Kafka 需要 broker 及（KRaft 或 ZooKeeper）协调组件、topic 规划、分区与 consumer group 运维、schema 演进、offset 管理；对离线单机包是数个数量级的体积与运维增量。引入它不会让 PostgreSQL 上的聚合变快。
- 现有业务事件（告警/事件/采集/探针状态）是「通知前端刷新」语义，丢失后由轮询/页面重取兜底；没有需要重放或跨系统审计留存的已证实需求。

再评估触发条件：中心接入多节点探针/多写入节点；同一事件需多个独立消费者（如外部 SOAR、审计归档、流式检测）；要求事件重放或独立留存；事件吞吐持续接近进程内队列上限（当前 20000 条，满则丢最旧）。

若触发，最小路径是先在 PostgreSQL 中落一张 **outbox 表**（与业务写同事务插入、带事件 ID 与投递状态），由后台 poller 幂等投递（消费者按事件 ID 去重，失败重试 + 死信）；需要更强分发能力时再评估 Kafka（或先用 Redis Streams 作为轻量过渡，但本轮均未实现）。MQ 引入必须保留 PostgreSQL + 进程内总线的默认回退路径。

## 7. 验证状态、限制与运维

### 7.1 本轮（t32）验证证据

环境：Windows、Python 3.14.3、本地 PostgreSQL 16.2（127.0.0.1:55432，trust）、psycopg 3.3.10，**仅 plpgsql，无 timescaledb 扩展**。全部命令设 `NDR_TSDB_ENABLED=0`、`PYTHONDONTWRITEBYTECODE=1`，`python -B`；定向/受影响命令退出码 0，全量见下表；日志在 `output/bench/t6-storage/`。

| 检查 | 命令要点 | 结果 | 日志 |
|---|---|---|---|
| TSDB 定向（SQL 文本/配置/策略/状态/health/API） | `python -B -m pytest tests/core/test_tsdb.py -o addopts='' -q -p no:cacheprovider --tb=short` | **26 passed, 2 warnings, 14.37s**, exit 0 | `output/bench/t6-storage/t32-tsdb-targeted.log` |
| 真实普通 PG16 契约测试 | `python -B -m pytest tests/core/test_tsdb_pg.py -o addopts='' -q -p no:cacheprovider --tb=short`（`pg_database_url` 创建/销毁隔离临时库） | **1 passed, 2 warnings, 2.14s**, exit 0 | `output/bench/t6-storage/t32-tsdb-pg-targeted.log` |
| 受影响批（tsdb×2、health、perf_indexes、perf_improvements、settings_env_gates、pg_only_config、system_info_geoip、system_capabilities） | `python -B -m pytest <9 files> -o addopts='' -q -p no:cacheprovider --tb=short` | **70 passed, 2 warnings, 72.98s**, exit 0 | `output/bench/t6-storage/t32-affected.log` |
| 后端全量（TSDB 关闭、普通 PG16，新建隔离空库 `sulan_ndr_t32_full`） | `NDR_TEST_DATABASE_URL=postgresql+psycopg://postgres@127.0.0.1:55432/sulan_ndr_t32_full`；`python -B ../../output/bench/t6-storage/run_pytest_target.py`（wrapper 调 pytest `-o addopts='' -q -p no:cacheprovider --tb=short`） | **1 failed, 1393 passed, 33 deselected, 3 warnings, 2642.44s (0:44:02)**，exit 1（唯一失败为下方测试端口 helper，不是 t32 回归） | `output/bench/t6-storage/t32-full.log` |

- **全量唯一失败、根因与 helper 修复**：唯一失败为 `tests/logs/test_sources.py::test_udp_and_tcp_can_share_same_port`，异常发生在第 244 行调用的测试私有 helper `_free_udp_tcp_port`：旧实现只做至多 128 次“`udp.bind(('127.0.0.1', 0))` 取系统临时端口 → `tcp.bind(('127.0.0.1', port))`”，全部失败后抛 `RuntimeError("no loopback port bindable for both UDP and TCP")`。Windows 的 TCP/UDP 动态端口段均为 49152–65535（`netsh` 实测），全量尾段该池被占用/排除时 UDP 临时分配反复给出 TCP 不可绑的端口。隔离复测该用例 1 passed / 18.31s / exit 0（`t32-port-failure-retest.log`）。受控复现（`t32_port_helper_probe.py`，日志 `t32-port-helper-probe.log`）：空闲时旧 helper 5/5 一次成功；占住 4000 个临时 TCP 端口后旧 helper 6/6 耗尽 128 次，占 12000 个时 3/6 失败；支持该根因。按授权仅改 `src/backend/tests/logs/test_sources.py` 的 `_free_udp_tcp_port`（并新增 `import random`）：将候选改为随机洗牌扫描 20000–60000 的普通非特权端口，逐个仍必须 UDP 与 TCP 在 `127.0.0.1` 同一数值端口都 bind 成功才返回，全扫描失败保留最后一个 `OSError` 作为 `__cause__`；原判据与断言未变、无 skip/xfail。实际 helper 压测（`t32_port_helper_stress.py`，`t32-port-helper-stress.log`）：空闲 300 次全成功，占住 8000/12000 个临时 TCP 端口各 50 次全成功，释放后 100 次全成功（合计 500/500，且逐次复核 UDP+TCP 双绑定）；该测试文件回归 `12 passed, 2 warnings, 43.13s`，exit 0（`t32-logs-sources-fixed.log`）。**本轮未再跑 44 分钟全量**：修复后的全量复核交 t2 用分片 runner 在新库执行并作为最终门槛；上面全量仍按实际记 1 failed，不改写成通过。

两条固定 warnings：Starlette/httpx `DeprecationWarning`、`app/domains/logs/parser.py:905` 的 `SyntaxWarning`（无效转义），与 t31 相同，不是失败。t32 未新增 skip/xfail。历史 t31 全量基线为 1367 passed / 33 deselected / 3 warnings / 2725.56s（`output/bench/t6-storage/t31-full-fixed.log`），只作对照。

覆盖内容：
- `tests/core/test_tsdb.py`（26 条，无 skip）：配置默认值/环境别名/布尔与范围校验；hypertable 目录；`create_hypertable` 参数（`chunk_time_interval`、`if_not_exists`、`migrate_data`）；压缩设置 SQL；替换索引为非唯一且含分区列；策略阈值与 0 阈值；`ensure_tsdb` 关闭 noop、完整转换与第二次运行幂等、0 压缩不发 ALTER 但移除策略、已压缩不重复设置；缺扩展/未注册版本 fail fast、中途失败包装为 RuntimeError；状态接口的 disabled/ok/degraded/error/可安装未安装/探针失败不泄密；`/health` 与 `/system/info` 加性字段一致（client fixture）。SQL 文本/伪连接断言，不替代真实扩展执行。
- `tests/core/test_tsdb_pg.py`：用 `pg_database_url` 临时库建全部 ORM 表，通过真实 `pg_constraint` 发现 8 条约束并调用 `_drop_replaced_constraints`（第一次 8、第二次 0）、执行 `create_index_statements`（5 条，`pg_indexes` 核对非 UNIQUE 与列序）；验证 `pg_get_serial_sequence` 非空；ORM `session.get`/新增/更新/`GROUP BY protocol` 聚合/时间窗 `SUM(bytes_total)`/倒序 `LIMIT`/子表 `flow_id=None` 后删旧 flows/先删 log_entries 再删 log_sources/`nextval` 预分配后 Core executemany 批量插入。**该测试证明的是普通 PostgreSQL 表上的约束替换与兼容行为，不是 hypertable。**

### 7.2 未验证边界（必须在 t34 保留）

- 本机 `pg_available_extensions` 无 timescaledb，未执行也无法执行：`CREATE EXTENSION timescaledb`；`create_hypertable`（含 `migrate_data => TRUE` 对已有数据表的真实迁移与耗时/锁）；`timescaledb_information.hypertables`/`jobs` 视图的真实列与查询结果；`ALTER TABLE ... SET (timescaledb.compress, ...)`；`add_compression_policy`/`remove_compression_policy`/`add_retention_policy`/`remove_retention_policy` 的真实函数签名与幂等语义。SQL 文本测试只能证明我们发出的字符串符合设计，不能证明所测 TimescaleDB 版本接受它。
- 真实 hypertable 上的 chunk 创建/间隔、重复启动幂等、数据保留与已有普通表数据迁移未实测；压缩后的 chunk 查询/DML/`JSON`/`JSONB` 列与 `metadata`/`extra` 等是否受压缩支持、压缩策略触发、retention 删除 chunk、策略 job 的 `scheduled` 状态、`remove_*_policy(if_exists)` 行为均未验证；不同 TimescaleDB 版本差异未验证。
- 未在真实 hypertable 上跑常用查询（时间窗、geo/topology/traffic 聚合、search 分页、dns/tls/log 查询）的语法、执行计划/索引命中（普通 PG 的 `enable_seqscan=off` 索引选择结论不等于 chunk 上表现）及与普通表结果逐项对比；没有任何性能量测、吞吐/压缩率/延迟基准，不声称压缩收益或延迟改善。未验证真实数据量下的迁移时长、WAL/磁盘占用、备份恢复含压缩 chunk、多 worker 并发启动 `ensure_tsdb`（两个实例同时启动 DDL 竞态）与并发写入压缩。
- t32 用 `NDR_TSDB_ENABLED=0` 跑全量；因此全量通过不代表 enabled=1 的启动路径在缺扩展/有扩展时通过（enabled 的失败/成功路径仅由 fake engine 的单元测试覆盖）。`reset_db` 的 TRUNCATE 在 hypertable 上、`Base.metadata.drop_all/create_all` 在已转换库上的行为未验证。
- `src/deploy` 的安装/迁移脚本、依赖 wheelhouse 与容器镜像由 t33 负责，t32 未修改也未在真实容器/主机运行 TimescaleDB；真实 Redis、多 worker、Kafka 仍未验证（`5/`6 历史边界保留）。

### 7.3 运维注意（上线前检查）

1. **前置条件**：按 [POSTGRESQL_DEPLOYMENT.md](POSTGRESQL_DEPLOYMENT.md) 安装与 PostgreSQL 16 匹配的 TimescaleDB 并在 `postgresql.conf` 设 `shared_preload_libraries=timescaledb`、重启；确认 `pg_available_extensions` 有 timescaledb。生产 `NDR_TSDB_ENABLED=1`；只有无扩展的测试/开发库才可设 0。
2. **首次启用/升级**：先备份（部署文档 `6），在维护窗口执行，确保无旧版本应用并发写入；`migrate_data=>TRUE` 在已有大表上可能耗时并占用锁/磁盘（未实测）。启动失败时进程不会带着错误状态继续对外服务，按日志与部署文档 `8 排查扩展/预加载/权限；错误响应与日志不含 DSN 或口令。
3. **验证状态**：启动后看 `GET /health` 的 `components.tsdb` 或 `GET /system/info` 的 `tsdb`（viewer+）：`status="ok"`、`ready=true`、`extension_available=true`、`hypertables` 四表 `installed=true`、`policies.compression` 按配置有 4 个 job（默认），retention 默认空。`/health` 的 tsdb 是只读观测，TSDB 异常不会把 `/health` 变成 5xx，也不影响 `/ready`（它只做 DB ping）；真正的启用门禁是启动时 `ensure_tsdb` fail fast。`status="error"`/`degraded` 给出机器可读 `error`（`extension_not_installed`/`hypertables_missing`/`database_unavailable`/`status_probe_failed`）。
4. **参数调整**：chunk 间隔/压缩阈值/保留天数与 segmentby 的既有对象更新边界见 `3.2`；调 retention 前确认业务保留周期与磁盘容量，默认 0 不自动删数据。`NDR_TSDB_ENABLED=0` 或阈值 0 都不会回滚已存在的 hypertable/压缩 chunk/已删数据。
5. **日常**：Timescale 后台 job 与应用调度并存；备份/恢复、升级 Timescale 扩展、监控 chunk 大小与 job 失败属于部署运维范围，本轮无真实验证证据。
