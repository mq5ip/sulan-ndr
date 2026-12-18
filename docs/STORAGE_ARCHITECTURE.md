# 存储与缓存架构评估（t6）

> 适用范围：`src/backend/app/` 的存储访问、仪表盘快照缓存与事件总线。本文给出针对真实主机规模（约 700 万 flows / 695 万 24H flows / 56 万对 IP）的 TSDB、Redis、Kafka/MQ 评估结论与已落地的可选实现。
> 配套：实现前后基准数据见 [PERFORMANCE.md](PERFORMANCE.md) §9、§12；接口补充见 [API.md](API.md) §13；部署参数见 [DEPLOYMENT.md](DEPLOYMENT.md) §6。

## 1. 结论摘要

| 组件 | 本轮决策 | 对默认部署的影响 | 落地状态 | 再评估触发条件 |
|---|---|---|---|---|
| SQLite（默认，WAL）+ 索引 | 保持唯一默认存储；继续用 SQL 下推/覆盖索引/分页子查询消除重复聚合 | 无 | 已落地：索引随启动补齐（v1.0.12 起），t6 合并 facets 为单条语句、单 scope `total` 改为标量子查询 | 持续写锁排队、多写入节点、或 §9 中长窗口聚合仍超出可接受预算（由 t17 跟踪） |
| Redis | 仅作为**可选**的共享 L2 快照缓存，与进程内 L1 组合，fail-open | 无（默认 `memory`，不导入 `redis` 包） | 已落地：`app/core/cache_store.py` + `dashboards/service.py:_cached` | 多 worker / 多实例需要共享热快照，或重启后希望保留快照 |
| TSDB（TimescaleDB / ClickHouse 等） | 本轮不引入 | 无 | **未实现**，仅评估（§4） | flows 保留期/原始流写入/大跨度聚合超出单机 SQLite 预算，且已排除查询计划与锁争用因素 |
| Kafka / 外部 MQ | 本轮不引入 | 无 | **未实现**，仅评估（§6）；仍用进程内 EventBus | 多节点事件分发、多消费者、事件重放或独立审计留存成为硬需求 |

结论的顺序很重要：本轮的真实瓶颈是**单机 SQLite 上对 700 万行的重复聚合、窗口函数全物化与页面重复重建**，不是缺少外部分布式组件。先做查询/缓存/并发合并的低风险改进，再按触发条件评估替换存储，才能避免把查询问题搬到一个更贵的系统里。

## 2. 规模画像与瓶颈归因（只读真机采集，未改动主机）

| 指标 | 真机实测（v1.0.12，队长 2026-12-18 只读采集） |
|---|---|
| flows 总行数 | 7,164,235 |
| 最近 24H flows | 6,968,922 |
| 不同 (src_ip,dst_ip) 对 | ≈560,000 |
| 5 列分组 (src,dst,proto,app,direction) 基数 | ≈666,000 |
| 5 列 GROUP BY 计数 | 24.48 s |
| 强制走覆盖索引的 2 列分组 | 14.78 s |
| 覆盖索引全扫（只计数） | 1.87 s |
| 默认 geo 计划（`ix_flows_src_dst` 走 2 列分组） | >250 s |
| 24H 页面 | traffic 60 s 未完成 / 45 s 超时；geo、topology >40 s |
| realtime 页面 | overview 292 ms、traffic 599 ms、topology 694 ms、geo 146 ms |

归因：

- **行数 × 分组成本**：24H 窗口几乎覆盖全表（6.97M / 7.16M），任何按窗口的 `GROUP BY` 都要触碰数百万行；分组基数（56–67 万）远大于返回给前端的弧线/边数量上限，因此「少取行」的常规分页救不了聚合本身。
- **索引选择**：同一个聚合在不同索引下可差一个数量级（2 列覆盖分组 14.78 s 对 5 列分组 24.48 s 对默认计划 >250 s）。SQLite 没有针对多列相关性的统计直方图，`ANALYZE` 也只能给出粗略选择率；因此覆盖索引的列顺序与可走的语句形态比「再加一个索引」更关键。
- **重复执行**：TTL 过期或多个并发请求同时到达时，同一个几十秒的构建会被重复执行；没有并发合并就会把一次慢查询放大为 N 次。
- **与锁争用叠加**：重查询与采集写入并发时出现 `database is locked`、packets 冻结。t18 已落地低风险隔离（采集收包与写库解耦为内存队列 + 后台重试；检测/告警关联分阶段短事务独立重试），见 [PERFORMANCE.md](PERFORMANCE.md) §10；真机未复验，且剩余边界（队列满丢最旧、重试有界、仍为 SQLite 单写者）见该节。
- **不是 Redis/TSDB 能直接消除的**：冷快照仍要跑聚合；外部缓存在 TTL 过期后同样要回源。因此外部组件只在「热快照需要跨进程共享」或「数据规模/写入超出 SQLite 边界」时才产生净收益。

## 3. SQLite 仍为默认的边界

- 默认部署是单机离线，SQLite 单文件（WAL、`busy_timeout`）是零外部依赖、可复制备份、可随包升级的基线；表结构与索引仍由 ORM/迁移自动维护，本轮未新增表。
- 本轮在 SQLite 上的可行性改进（前后基准见 PERFORMANCE.md §9、§12）：
  - `/search/facets`：flows 的 6 个分面字段由 6 条独立 `GROUP BY` 合并为 1 条 `UNION ALL`，每臂仍只取 top-10（`GROUP BY` 值文本、count 降序、值文本升序，与旧实现逐项一致，见 `tests/search/test_search_facets_pushdown.py`）。
  - 单 scope 搜索：`total` 由 `count(*) OVER ()`（SQLite 需先物化窗口内全部匹配行）改为不相关标量子查询 `(SELECT COUNT(*) FROM <model> WHERE <同条件>)`，分页行仍只取一页。
  - 仪表盘：同一快照的并发重建等待上限由固定 30 s 放宽为 `NDR_DASHBOARD_INFLIGHT_WAIT`（默认 120 s，夹取 1–600），匹配真机 24H 构建 >40 s 的现实，避免等待方超时后各自重算。
- **仍存在的边界**：24H 的 traffic/geo/topology 冷构建在 700 万行 SQLite 上仍是十秒级甚至更慢；t17 已用覆盖索引 + 后台快照把请求路径变为占位/热命中（见 PERFORMANCE.md §9），首次构建成本仍在后台发生；读写锁隔离已由 t18 完成首轮落地（见 PERFORMANCE.md §10），但保持 SQLite 单写者，未做分布式写队列。
- **运维建议（未新增自动任务）**：大数据量导入后可在低峰用 `sqlite3 <db> "ANALYZE;"`（或 `PRAGMA optimize`）刷新统计；本轮基准库在生成器里执行了 `ANALYZE`。不要依赖它改变索引列顺序——语句形态与覆盖索引才是决定因素。

## 4. TSDB 评估（TSDB / 时序库）

候选与适配判断：

| 候选 | 与当前数据模型的匹配 | 运维/离线成本 | 判断 |
|---|---|---|---|
| TimescaleDB（PostgreSQL 扩展） | 项目已支持 PostgreSQL 作为可选方言（`DATABASE_URL`）；时序表可做 hypertable + continuous aggregate，告警/资产/IOC 仍留在关系表，事务与关联查询保留 | 需要 PostgreSQL 服务 + 扩展安装（离线需额外包）；需迁移 SQLite 方言细节（`PRAGMA`、日期函数、`ON CONFLICT` 等） | 若未来引入 TSDB，首选评估对象 |
| ClickHouse | 万亿行级聚合与压缩最好；但 SQL 方言、无传统事务，告警/事件/资产的多表关联与更新需重新设计 | 独立服务 + 表 schema + 同步链路；离线单机部署包显著变大 | 仅当多节点/跨月原始流分析成为主线时考虑 |
| InfluxDB 等行协议时序库 | 擅长指标类数值序列；本项目的 flows 是高基数 IP 对、多字符串维度、需要与 alerts 关联的明细，不适合作为唯一存储 | 独立服务；需重构数据模型 | 不建议 |

**为什么不现在引入**：

1. 当前 24H 慢点大头已被定位为可优化的 SQL 形态、索引选择与重复执行（§2）；在 700 万行规模，这些改动的收益确定且不用新增服务。
2. flows 之外的检索（LIKE 关键字跨 `metadata`、按 IP/端口/应用等组合过滤、告警与资产关联）仍依赖关系表的灵活查询；只把 flows 搬进 TSDB 会产生跨库 JOIN 或应用层拼接，`/search`、`/geo`、`/topology` 的语义要保持一致，复杂度会大幅上升。
3. 单机离线部署包目前只有中心服务容器 + 文件依赖（`requirements.txt` 无 redis/kafka/时序驱动，`docker-compose.yml` 仅 `ndr-center`）；新增 TSDB 会引入第二个常驻服务与备份/升级/降级三套流程。

**若触发再评估，建议的渐进路径**：dual-write（flows 写 SQLite 同时写 TSDB，失败不阻塞主写入并记账）→ 历史回填 → 影子读（同一查询双跑比对结果/计数，不一致只告警不回退数据）→ 特性开关按端点灰度 → 读路径切换、SQLite 保留为回退。每一步都要有幂等键与可回滚开关，并给出真实主机基准；本轮**没有**编写任何 TSDB 代码、迁移或基准，以上只是评估路径。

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

- 默认部署**无需**任何新包或服务；`requirements.txt` / 锁定清单未改动。启用 L2 需要两件事：部署机上有 Redis 服务；离线 wheelhouse 补入与目标 Python 匹配的 `redis` 包并在目标机 `pip install --no-index --find-links <wheelhouse> redis`。本轮没有把该包打进发布物，也没有在实体机验证该安装路径。
- 建议 Redis 仅监听 `127.0.0.1`/内网并启用认证；含口令的 `NDR_REDIS_URL` 只写入部署机的 `ndr.env`（受现有权限模型保护），不写入工单/日志/截图。`cache_store.stats()` 只做事后脱敏，不保证第三方库在任何异常文本里都不回显 URL——因此异常只截 160 字符且已做 userinfo 替换。
- 未做：分布式锁、跨进程缓存失效通知、缓存预热、把告警/事件写入 Redis。

## 6. Kafka / MQ 评估

现状：`app/core/events.py` 的 `EventBus` 是进程内队列（`maxsize=20000`，满时丢最旧）+ daemon 分发线程，进行 WebSocket 推送；`publish_after_commit` 保证事务提交后才投递。它不跨进程、不持久化、不支持重放。

**本轮不引入外部 MQ**，理由：

- 单机部署只有一个后端进程和一条写入链路；没有跨节点订阅者，进程内总线已满足实时推送。
- Kafka 需要 broker 及（KRaft 或 ZooKeeper）协调组件、topic 规划、分区与 consumer group 运维、schema 演进、offset 管理；对离线单机包是数个数量级的体积与运维增量。引入它不会让 SQLite 上的聚合变快。
- 现有业务事件（告警/事件/采集/探针状态）是「通知前端刷新」语义，丢失后由轮询/页面重取兜底；没有需要重放或跨系统审计留存的已证实需求。

再评估触发条件：中心接入多节点探针/多写入节点；同一事件需多个独立消费者（如外部 SOAR、审计归档、流式检测）；要求事件重放或独立留存；事件吞吐持续接近进程内队列上限（当前 20000 条，满则丢最旧）。

若触发，最小路径是先在现有 SQLite 中落一张 **outbox 表**（与业务写同事务插入、带事件 ID 与投递状态），由后台 poller 幂等投递（消费者按事件 ID 去重，失败重试 + 死信）；需要更强分发能力时再评估 Kafka（或先用 Redis Streams 作为轻量过渡，但本轮均未实现）。MQ 引入必须保留 SQLite + 进程内总线的默认回退路径。

## 7. 部署档位建议

| 档位 | 存储 | 缓存 | 事件 | 状态 |
|---|---|---|---|---|
| 单机默认（当前实体机 700 万级 flows） | SQLite WAL + 既有复合/覆盖索引 | `memory` L1 + singleflight | 进程内 EventBus | 已落地；§9 有合成基准 |
| 单机多 worker / 多实例 | SQLite（单写者；t18 的写队列/重试均在单进程内存中，不跨 worker 协调） | 可选 Redis L2 | 进程内（各进程独立，无跨进程总线） | 代码已具备，真实 Redis/多 worker 未验证 |
| 多节点高吞吐 | PostgreSQL（现有可选）→ 评估 TimescaleDB；极大跨度原始流 → 评估 ClickHouse | Redis L2 | outbox → 评估 Kafka | 仅评估，未实现 |

## 8. 验证状态与未验证边界

已验证：

- 单测（均为 `python -B -m pytest`）：`tests/core/test_cache_store_redis.py`（11 条，FakeRedis 假模块）覆盖默认 `memory` 不 import `redis`、键前缀、TTL 毫秒、超时参数、损坏值/超限跳过、缺包与命令错误的 fail-open 与熔断恢复、`clear_prefix` 仅删自身前缀、异常文本口令脱敏；`tests/core/test_dashboard_cache_perf.py` 覆盖 L1 命中、singleflight、等待上限夹取与回退；`tests/search/test_search_facets_pushdown.py` 覆盖 facets 单语句与旧实现逐项等价、分页 total。
- 合成基准：`src/scripts/bench_storage.py` 生成与真机同量级（7,000,000 flows）的 SQLite 库，在同一库上以 `--legacy`（旧 SQL 实现）与当前实现对比，t6 搜索/分面实测与超时边界见 PERFORMANCE.md §12，t17 长窗口快照结果见 §9。该基准是本机 Windows + 合成数据、单进程串行、关闭 TTL 的测量，不是生产 SLA，也不是真机复测。
- t19 验证（本机，未真机）：`tests/core/test_ws_ticket_resilience.py` 覆盖内存票据 TTL/单次消费/并发/容量与 SQLite 独立写锁下签发；最终 WS 定向四个文件合跑 **27 passed, 2 warnings in 74.56s**（`tests/core/test_ws.py`、`tests/core/test_ws_ticket_resilience.py`、`tests/security/test_ws_and_auth.py`、`tests/security/test_ws_server_upgrade.py`）；真实 uvicorn warning 级原始握手首次 101 为 0.01s。证据与剩余边界见 PERFORMANCE.md §11。
- t21 验证（本机、合成 7M 库，未真机）：traffic 同步聚合改走单条覆盖索引多语句 SQL，原始基线 123350.9ms → 54132.78ms（同 digest；相邻先新后旧对照约 -18.6%，单样本口径见 PERFORMANCE.md §13）。API 令牌用量改为后台节流写入、快照重聚合全局串行并限最小刷新间隔、采集进度 overlay + `BEGIN IMMEDIATE`、探针统计批处理化与部分索引均有定向回归：t21 定向 108 passed（72.05s）+ 分布式中心 7 passed（15.56s）。修复首轮全量发现的采集默认降序列表缩进回归与日志测试双协议端口探测后，最终完整 backend pytest 1354 个进度点全部通过、退出码 0（1176.4s）。证据见 PERFORMANCE.md §13。

未验证：

- 未在真实主机部署或压测本轮改动；真机 24H 页面耗时仍需升级后由 t17/发布验证复测。
- 未针对真实 Redis 服务/真实网络/多 worker 做过集成或压测（只用假模块验证了协议调用与降级逻辑）；未验证 Redis 服务重启/主从切换。
- 未实现也未基准测试 TSDB 或 Kafka；§4/§6 为架构评估结论。
- 24H traffic/geo/topology 在 700 万行上的冷构建仍慢；缓存不改善首次构建，t17 快照只是把冷构建移出请求线程。
- t18 已在本机单测与合成 7M 库持锁压测中验证写队列隔离（`tests/domains/test_capture_write_decoupling.py`、`tests/domains/test_background_write_isolation.py`；`output/bench/t6-storage/stress18.py`：33s 写锁下 800 块全部后台提交、submit p99 0.1234ms），但**未真机复验**，也不覆盖其他后台写者或多进程；队列为内存有界缓冲，满时丢最旧块。详见 PERFORMANCE.md §10。
- t19 已把短连 ws-ticket 从 SQLite 热路径移到**单进程有界内存**（TTL 30s、原子单次消费、审计锁争用时有界跳过、重启失效），并修正首个 WS 握手的路由惰性构建延迟；这是本地瞬时状态治理，**不写入 Redis/TSDB**，也不作为持久队列或跨节点票据方案。WS 定向 27 例、真实 uvicorn warning 级探针与写锁用例见 PERFORMANCE.md §11；仍未真机复验，多 worker 不共享票据。
- t21 仍未改变存储后端选择（默认 SQLite WAL + memory L1；Redis L2 仅可选、TSDB/Kafka 未实现）。覆盖索引使 7M 库增加约 625MB（启动迁移在维护窗口补建）；同步 traffic 只有合成单样本，未声称真机 SLA。API 令牌 last-used 为最终一致且进程退出可能丢最后一批；采集 overlay 不是持久化确认；大库其它快照键会排在全局重建闸门后；极端并列排序与探针统计规模墙钟未验证。最终全量 backend pytest 及首轮失败修复记录见 PERFORMANCE.md §13.5；真机复验与独立验收仍待完成。
