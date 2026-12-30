# 流量采集与深度解析域（capture）

`backend/app/domains/capture/` 负责旁路全流量采集、PCAP 读写与回放、L2–L7 协议解析、会话重组、文件还原、TLS 指纹与被动解密、采集任务与健康状态。

## 1. 模块划分

| 模块 | 职责 |
| --- | --- |
| `pcap_io.py` | 纯 Python PCAP / PCAPNG 读写（SHB/IDB/EPB/SPB、多 section、纳秒时间戳）、摘要与校验 |
| `packet.py` | Ethernet/VLAN/ARP/IPv4/IPv6 扩展头/TCP/UDP/ICMP 解析（不依赖端口） |
| `bpf.py` | BPF 过滤器子集编译（`host/net/port/portrange/src/dst/tcp/udp/icmp/ip/ip6/arp/not/and/or/()`） |
| `dns_parser.py` | DNS 报文解析/构造、名称压缩、威胁标记基础 |
| `tls_fingerprint.py` | TLS ClientHello/ServerHello/证书解析，JA3/JA3S/JA4/JA4S、证书风险标记与合成构造器 |
| `tls_decrypt.py` | NSS key-log 解析与 TLS 1.2/1.3 被动记录解密引擎 |
| `tls_keys.py` | 加密密钥库、缓存与 `last_used_at` 追踪 |
| `http_parser.py` | HTTP/1.x 请求/响应解析、chunked、multipart、Content-Disposition |
| `protocols.py` | 基于载荷/行为的应用识别：HTTP、DNS、TLS、SMTP、FTP、SMB、Modbus、MQTT、SSH |
| `file_carver.py` | 文件类型魔数识别、哈希、启发式 AV 评估、文件名净化、隔离落盘 |
| `analyzer.py` | 流表、TCP 序号重组、协议处理器、攻击/风险启发式、FTP 数据通道后处理、解密后 HTTP 复用 |
| `interfaces.py` | 网卡枚举、管理口/采集口推荐、原始抓包能力探测与降级说明 |
| `live_capture.py` | Linux AF_PACKET 旁路/混杂模式实时抓包 |
| `storage.py` | 数据目录安全路径解析、PCAP 落盘/切片、按流/告警/过滤条件提取报文 |
| `demo_pcap.py` | 演示流量生成器（多协议、攻击载荷、可疑 TLS、工控/IoT） |
| `service.py` | 任务生命周期、后台运行器、处理管线、持久化与事件、告警/流 PCAP 切片、留存清理、启动恢复、健康评估 |
| `schemas.py` | 请求模型与响应序列化（UTC ISO-8601 Z；`storage_path` 与 secret 不对外暴露） |
| `router.py` | `/api/v1/capture` 路由与启动钩子（恢复任务、注册 `capture.retention` 调度任务） |

## 2. 数据模型

- `CaptureTask`（capture_tasks）：模式 `live/replay/demo`、状态、BPF、回放速度、计数、`is_simulated`、`restart_policy`（`none/on_boot`）、`config`、错误信息。
- `PcapFile`（pcap_files）：文件名、相对数据目录的 `storage_path`、大小、SHA256、包数、起止时间、来源（`live/replay/upload/slice/generated/probe`）、关联流/告警/事件/探针。
- `Flow`（flows）：五元组、`flow_key`、`app_protocol`、方向（`internal`/`inbound`/`outbound`/`external`/`lateral`；`unknown` 仅当源/目的 IP 缺失时，公网↔公网为 `external`）、起止时间、双向包/字节计数、`tcp_state`、`http` JSON、`meta`（DB 列名 `metadata`）、`src_mac`/`dst_mac`（首帧以太网 MAC，非 Ethernet 为空）、`pcap_file_id`、`risk_score`、`alert_count`。
- `DnsRecord`（dns_records）、`TlsSession`（tls_sessions，含解密三列 `decrypt_status/decrypted_protocol/decrypt_error`）、`RecoveredFile`（recovered_files，隔离文件元数据，API 不返回 `storage_path`）。
- `TlsSessionKey`（tls_session_keys）：TLS 密钥密文与元数据（T56 新增，表总数 59）。
- `NetworkInterface`（network_interfaces）：网卡同步记录与角色。

## 3. 采集与回放

- **接口枚举** `GET /capture/interfaces`：返回 `items/recommended_interface/raw_capture_available/platform/simulated/note`；管理口为第一块物理网卡，默认采集口为除管理口/回环/虚拟网卡外的第一块物理网卡；`raw_capture_available` 通过 Linux `AF_PACKET` 实际探测，Windows/无权限为 `false` 并给出降级说明。
- **实时采集**：仅 Linux 且有原始套接字能力时启用；`AF_PACKET/SOCK_RAW` 绑定接口，可选混杂模式，过滤出站回环包，按 BPF/`packet_limit`/`duration_seconds`/`snaplen` 应用限制。
- **降级**：Windows/无权限时自动降级为 PCAP 回放/演示模式；`mode=live` 且 `NDR_DEMO_MODE` 开启时自动降级为演示任务（`is_simulated=true`、`last_error` 记录原因），否则返回 `409 UNSUPPORTED_PLATFORM`。
- **回放**：`POST /capture/replay` 或 `POST /capture/tasks`（`mode=replay` + `pcap_file_id`/`pcap_path`）；默认将时间戳重基到当前时间（保持相对间隔），可通过 `config.preserve_timestamps=true` 保留原始时间；支持 `speed`、`loop`（后台循环）、BPF、包数/时长上限。
- **任务管理**：创建、详情、`start/pause/resume/stop`、`DELETE`（仅非活动任务）；`PATCH /capture/tasks/{id}` 可修改名称/接口/BPF/限额/config/`restart_policy`，活动任务仅允许修改 `restart_policy`。
- **启动恢复**：仅 `mode=live`、非模拟、`restart_policy=on_boot` 且未暂停的任务会在启动时尝试恢复；能力不可用或演示模式时仅将任务标记失败并保留原因，不回退为演示。首次启动在存在第二块物理网卡且无实时任务时可自动创建默认旁路采集任务（数据目录标记 `.capture_auto_created`；`NDR_CAPTURE_AUTO_CREATE=0` 可禁用）。

## 4. 解析与文件还原

- **无端口依赖**：应用层协议由载荷特征/行为判定（HTTP 方法行、TLS 记录头、DNS 头与问题结构、SMB2 魔数、Modbus MBAP、MQTT CONNECT、SSH banner、SMTP/FTP 命令等），演示流量特意使用非标准端口验证。
- **TCP 重组**：按序号存放段，从 SYN 基准或最小序号开始拼接，容忍乱序与缺口，单流上限 2 MiB；支持 SYN/FIN/RST 状态判定与双向包/字节统计。
- **HTTP**：请求/响应配对与交换摘要、multipart 上传文件还原、附件/上传体还原、SQL 注入/XSS/路径穿越/Webshell 特征/扫描器 UA 等攻击标记。
- **DNS**：查询/响应按事务 ID 配对，保存答案、TTL、时延；威胁标记含长域名、TXT 查询、可疑 TLD、高熵子域、DGA 特征、NXDOMAIN 等。
- **TLS**：SNI、版本、套件、JA3/JA3S/JA4/JA4S、ALPN、证书 subject/issuer/serial/SHA256/有效期/自签名/过期/主机名匹配/弱密钥等风险标记；统计上下行包长（min/max/mean/std）与时序（到达间隔、突发数、握手时延、上下行比）；详见 `docs/TLS_DECRYPTION.md`（T56）。
- **SMTP/FTP/SMB/Modbus/MQTT/SSH/ICMP**：会话元数据与工控/IoT 风险（Modbus 写操作/异常响应、MQTT 敏感主题订阅、FTP 明文口令、SMTP 可执行附件等）。
- **文件还原**：上传/下载/附件/右键数据均计算 MD5/SHA1/SHA256，魔数识别类型与扩展名，文件名净化（去除路径/控制字符/`..`），写入 `files/quarantine/<sha[:2]>/<sha>.<ext>`（原子写入、权限 0640、按哈希去重）；**绝不执行**；启发式标记 `malicious/suspicious/unknown`。

## 5. 存储、切片与事件

- 数据目录由 `NDR_DATA_DIR` 决定：`pcap/`（上传/回放/采集/切片）、`files/`（隔离文件）。所有外部路径输入仅允许数据目录内相对路径。
- PCAP 上传：校验/解析摘要，限制 `capture.max_upload_mb`（超限 413），相同 SHA256 返回已有记录（`200` + `duplicate:true`）；删除被告警或攻击链节点引用的 PCAP 返回 `409 CONFLICT` 与 `details.references`。
- 切片：`GET /capture/flows/{id}/pcap` 按流生成切片 PCAP（`source=slice`、`related_flow_id`）；`service.slice_alert_pcap` 供告警/事件链路按流/五元组/时间窗切片（`related_alert_id`、`related_incident_id`）。
- 事件：通过 `publish_after_commit` 发布 `flow.created`、`dns.created`、`tls.created`、`file.recovered` 与任务状态事件 `capture.status`（`topic=capture`）；下游检测、日志、告警等域消费。
- 留存：调度任务 `capture.retention`（每 6 小时）依据 `retention.flow_days`（30）、`retention.pcap_days`（7）、`retention.file_days`（30）清理，保留仍被引用的 PCAP/文件。
- PCAP 容量与磁盘水位控制：`capture.pcap_quota` 调度任务每 30 秒（启动后 5 秒首跑）检查 `retention.pcap_max_mb`（默认 20480MB，0=不限）与 `retention.pcap_disk_max_percent`（默认 85%，50–95）；总容量超限时按创建时间从旧到新删除 PCAP，数据盘使用率达到阈值时清理至低于阈值 5 个百分点（滞回，避免临界抖动），`capture.retention` 执行时也会运行同一配额逻辑。被告警（`Alert.pcap_file_id`）、攻击链节点（`AttackChainNode.ref_type="pcap"`）或 `related_alert_id`/`related_incident_id` 引用的 PCAP 始终跳过；释放不足时记录告警日志。删除顺序为先提交数据库事务再删除磁盘文件，同路径仍被其他 PCAP 记录引用时不删文件。

## 6. API 概览（前缀 `/api/v1/capture`）

- 网卡与任务：`GET /interfaces`；`GET/POST /tasks`；`GET/PATCH/DELETE /tasks/{id}`；`POST /tasks/{id}/start|pause|resume|stop`；`POST /replay`；`GET /stats`。
- PCAP：`GET/POST /pcaps`；`GET/DELETE /pcaps/{id}`；`GET /pcaps/{id}/download`。
- 流量与记录：`GET/POST /flows`；`GET /flows/{id}`；`GET /flows/{id}/pcap`；`GET /dns`、`/dns/{id}`；`GET /tls`、`/tls/{id}`；`GET /files`、`/files/{id}`、`/files/{id}/download`（analyst+，附件 + nosniff，审计含 SHA256）。
- TLS 密钥（T56）：`POST /tls/keys/import`、`GET /tls/keys`、`DELETE /tls/keys/{id}`、`DELETE /tls/keys`；说明见 `docs/TLS_DECRYPTION.md`。
- 写操作需 analyst+（TLS 密钥管理需 admin）；响应时间统一 UTC ISO-8601 `Z`，错误体 `{error:{code,message,details,request_id}}`。

## 7. 健康状态与可靠性

`/api/v1/health` 的 `components.capture` 以真实状态为准：

- `raw_capture` / `simulated` 由能力探测与演示模式共同决定；`ready=true` 必须同时满足：能力可用、非演示模式、存在运行中的非模拟实时任务、运行器线程存活、最近窗口内有新包。
- 其余情况为 `degraded` 并给出 `reason`/`degraded_reasons`（如 `non_linux_platform`、`demo_mode`、`no_live_task`、`live_task_not_running`、`runner_not_running`、`live_task_simulated`、`awaiting_packets`、`packets_stale`、`health_error`）与 `note`；附带 `active_task`、`live_tasks`、`active_tasks`、`running_live_tasks`、`runner_alive`、`interface`、`last_packet_at`、`recent_packets`、`recent_window_seconds`、`receiving`、`capability`、`evaluated_at`。
- 健康查询失败时返回结构化 `degraded` 回退（`reason=health_error`），不会返回 5xx 或伪装正常。

## 8. 演示流量与工具

- `python -m app.domains.capture.demo_pcap --output path.pcap` 生成覆盖 ICMP、DNS（正常/可疑 TXT/NXDOMAIN）、HTTP（下载/上传/攻击）、SMTP 附件、FTP+FTP-DATA、SMB2、Modbus、MQTT、TLS（正常/可疑）、SSH 的演示 PCAP（150 包、16 条流）。
- 演示任务 `POST /capture/tasks`（`mode=demo`）始终可用（`is_simulated=true`），处理后可检索流、DNS、TLS、还原文件与 PCAP。
- 安全约束：演示载荷仅为合成字节序列，包含启发式标记字符串/模拟 PE 头等；不落盘可执行演示文件，文件还原内容仅作为隔离样本元数据与下载对象；不生成真实恶意样本。

## 9. 测试

- `backend/tests/capture/`：`test_pcap_io.py`、`test_parsers.py`、`test_analyzer.py`、`test_demo_pcap.py`、`test_capture_api.py`、`test_capture_health_recovery.py`、`test_capture_bytecode_hygiene.py`、`test_tls_decrypt.py`、`test_tls_decrypt_api.py`（测试支撑 `tls_test_support.py`）。
- `backend/tests/domains/test_capture.py` 为聚合包装（星号导入上述模块），便于按域运行。
- 运行：`cd backend && python -B -m pytest tests/capture -q -p no:warnings`；所有测试不使用 skip/xfail。
## 10. 批量持久化、组提交与写线程观测量（t27）

- `batch_persist.py` 的 `persist_analysis_bulk` 用 Core executemany + `RETURNING id` 一次插入整块 flow 主行（`None` 且有服务端默认值的列跳过不写），DNS/TLS/文件子行仍由 ORM 批量 flush；返回的 flow id 顺序与 flow 列表一致，子行据此回填。
- `_LiveChunkWriter._run` 一次取出最多 `NDR_CAPTURE_GROUP_CHUNKS` 块组成一个组：先逐块预分析（t24 语义不变，分析失败只计丢弃），再单次 `BEGIN IMMEDIATE`、任务行读取一次、每块一个 SAVEPOINT 调用 `_process_task(..., commit=False, counters=False)`，最后统一提交；计数器与状态事件每组各一次。锁错误重试整组，非锁错误只回滚该块并计丢弃。
- 失败块的事件隔离：SQLAlchemy 的 SAVEPOINT 回滚会触发 `after_rollback`，`_discard_pending_events` 会清空整个待提交列表；写线程在每块前快照该列表、失败时恢复，只丢失败块自己的事件。
- 观测：`live_writer_snapshot(task_id)` 提供队列深度/容量、提交/已提交/丢弃/挤出块数、锁重试、持久化次数、组提交数、平均组大小、`commit_ms_avg/max`、已分析/已提交/丢弃的包与字节、线程存活；附加到任务详情、任务列表与 `/health` 的活动任务行（加性字段）。
- WAL：`core/wal.py` 持久设置 `journal_size_limit`（默认 256MiB，`NDR_SQLITE_JOURNAL_SIZE_LIMIT`），后台线程按 `NDR_SQLITE_CHECKPOINT_INTERVAL_SECONDS`（默认 30s）做 PASSIVE，只有不忙时 TRUNCATE，失败只记录。
- 回归：`tests/domains/test_capture_batch_persist_t27.py`、`tests/domains/test_capture_progress_t21.py`、`tests/domains/test_capture_write_decoupling.py`、`tests/core/test_events_batch_t27.py`、`tests/core/test_wal_t27.py`、`tests/core/test_snapshot_schedule_t27.py`；吞吐与边界见 `PERFORMANCE.md` §14。

## 11. r15 实时写端背压与批量配额删除

- `_LIVE_GROUP_CHUNKS` 默认 64（`NDR_CAPTURE_GROUP_CHUNKS` 可覆盖，夹取 1..512），在 512-chunk 队列容量内尽量摊销每组 DB 提交固定开销；`_LIVE_CHUNK_PACKETS` 默认 200 可由 `NDR_CAPTURE_CHUNK_PACKETS` 覆盖（10..100000）。
- 采集读取循环在 `flush()` 提交 chunk 前检查 writer 队列水位：`NDR_CAPTURE_BACKPRESSURE_RATIO` 默认 0.5，达到 `capacity*ratio` 后等待 writer 排空到低水位（`high - capacity//8`，最多等待 15s / stop_event）再提交；`ratio=0` 恢复旧行为。该过载保护避免真实高流量下进入 `shed_chunks` 计数丢弃路径，内核 socket 缓冲对超量帧的丢弃不属于应用计数；已接受 chunk 仍全部持久化、事件顺序不变。
- `_LiveChunkWriter.snapshot()` 在既有字段基础上加性提供 `prepare_ms_avg/prepare_ms_max/lock_ms_avg/process_ms_avg/commit_only_ms_avg/committed_flows`，用于区分准备、行锁等待、chunk 处理与纯 COMMIT/fsync 时间。
- pcap 配额/保留删除：`_delete_pcap_rows` 批量删除入选行并在 PostgreSQL 用单个 `storage_path = ANY($1)` distinct 查询判断是否仍被其他行引用；`_apply_pcap_quota` 只拾取 `id,size_bytes` 列并仅加载最终选中的 PcapFile ORM 行，避免每行 `db.flush()+SELECT count(*) WHERE storage_path` 的 N+1 全表扫描。
- 相关回归：`tests/domains/test_capture_write_decoupling.py`、`tests/domains/test_capture_progress_t21.py`、`tests/capture/test_pcap_quota.py`、`tests/core/test_event_batch_dml_r17.py`。
