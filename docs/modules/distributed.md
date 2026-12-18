# distributed 分布式探针域

> 域代码：`backend/app/domains/distributed/`（中心侧）＋ `backend/probe/`（独立探针代理） ｜ 路由前缀：`/api/v1/distributed`（中心管理）与 `/api/v1/probe`（探针协议） ｜ 模型：`probe_nodes`、`probe_enrollment_tokens`、`probe_commands`、`ingest_batches`、`probe_sync_states`（`backend/app/models/distributed.py`） ｜ 测试：`backend/tests/distributed/`（`tests/domains/test_distributed.py` 为同源包装） ｜ 发布包/一键安装器/演示：`scripts/build-probe-release.sh`、`scripts/build-release.sh`、`deploy/probe/`

本域实现「中心 + 边缘探针」分布式部署：探针在边缘节点复用 capture 采集/解析引擎持续抓包与还原文件，数据先写入本地持久队列，再以幂等批次上传中心；网络中断时继续采集并入队，恢复后按序续传，做到**离线不丢、重传不重**。中心负责节点/令牌/命令/批次管理、看门狗离线判定、批次级幂等入库与跨节点数据去重聚合。

## 1. 模块结构

### 1.1 中心侧 `backend/app/domains/distributed/`

| 文件 | 职责 |
|---|---|
| `router.py` | 导出 `routers = [center_router, probe_router]`（前缀 `/distributed`、`/probe`，由 `app.core.routing` 挂载到 `/api/v1`）与 `on_startup(app)`（注册看门狗定时任务）。中心接口 viewer+ 读 / admin 写并写审计；探针接口使用节点凭据而非 JWT。 |
| `service.py` | 业务逻辑：注册令牌签发/撤销、探针注册（enroll）、节点查询/更新/删除、命令入队与确认、心跳与看门狗、配置版本与 `reload_config` 联动、批次入库（校验和/幂等/逐条 upsert 与去重/关联 flow）、PCAP 入库、同步状态、统计。 |
| `schemas.py` | 请求体 Pydantic 模型（令牌创建、节点 PATCH、命令创建、心跳、注册、命令 ack、ingest 请求等）。 |
| `__init__.py` | 导出路由与服务。 |

### 1.2 探针侧 `backend/probe/`

| 文件 | 职责 |
|---|---|
| `agent.py` | `ProbeAgent`：注册 `enroll`、主循环 `run(stop_event, max_cycles, offline_seconds)`、`capture_cycle()`、`upload_due()`、`send_heartbeat()`、`handle_commands()`、`sync_once()`、`status()`；维护 `offline_until` 模拟断网（离线期间照常采集入队、跳过命令/心跳/上传）。 |
| `queue.py` | `LocalQueue`：SQLite 持久队列（WAL），表 `batches(batch_id, data_type, seq, payload, record_count, byte_size, attempts, next_attempt_at, is_pcap, meta)` + `meta`；容量上限 `max_bytes`（默认 512MB），超限丢弃最旧批次并累计 `dropped_count`/`dropped_bytes`；记录 `sent_count`；`next_attempt_at` 支持指数退避 + 抖动。 |
| `worker.py` | 复用 capture 解析引擎把一次采集的 `AnalysisResult` 转为 flows/dns/tls/files 记录批次与 PCAP 批次（每条记录带 `probe_id`/时间戳/端点信息）。 |
| `client.py` | 中心 HTTP 客户端：`X-Probe-Id` + `X-Probe-Secret` 调用 `/probe/heartbeat`、`/probe/config`、`/probe/commands`、`/probe/commands/{id}/ack`、`/probe/ingest/{data_type}`、`/probe/ingest/pcap`；注册使用 `X-Enrollment-Token`。 |
| `__main__.py` | CLI：`python -m probe enroll|run|once|status` 与 `--version`。 |
| `__init__.py` | 导出 `ProbeAgent`、`VERSION` 等。 |

### 1.3 部署模板 `deploy/probe/`

| 文件 | 职责 |
|---|---|
| `install-probe.sh` | 一键安装器（`install` / `status` / `uninstall`，支持 `--dry-run`、`--sysroot`）：校验参数/架构/Python 3.11/包完整性，离线 venv 安装、`enroll` 注册、事务式切换程序与 systemd 单元、失败自动回滚、升级复用节点身份、卸载默认保留数据（`--purge` 才删除） |
| `probe_entry.py` | 发布包启动入口：先应用 TLS 覆盖（`PROBE_TLS_INSECURE` / `PROBE_CA_CERT`），再包装 `ProbeAgent._capture_source` 启用默认 live 真实旁路采集（复用 capture 的 `live_capture` + `pcap_io`），在无网卡/无 raw 权限/平台不支持/异常时告警并回退演示；`PROBE_CAPTURE_MODE=demo` 或 `off`、`PROBE_PCAP` 保留原回放/演示行为 |
| `run_probe.sh` | POSIX 启动脚本：读取 `probe.env`、导出 `PYTHONDONTWRITEBYTECODE=1`/`PYTHONPATH`，将 `enroll` 的令牌经文件/环境传递（不走 argv），透传 `run`/`once` 的 `--pcap`、`--no-demo` 等 CLI 参数 |
| `sulan-probe.service.in` | systemd 单元模板（`@PROBE_USER@`、`@PROBE_DIR@`、`@ENV_FILE@`、`@PYTHON@`），含 `CAP_NET_RAW`、`EnvironmentFile`、`PYTHONDONTWRITEBYTECODE=1` |
| `probe.env.example` | 安装后 `probe.env` 参考模板（不含注册令牌） |
| `README.md` | 一键部署指南（中心创建令牌 → 下载对应架构探针包 → `install-probe.sh` → 验证/升级/卸载/排障） |
| `demo_dual_probe.py` | 双探针离线/恢复演示（真实中心 + 真实探针线程，离线 ≥30 秒），运行生成 `demo_evidence.log` |

独立探针发布包由 `scripts/build-probe-release.sh` 构建（`scripts/build-release.sh --arch all` 自动调用并将两种架构包放入中心 `offline-all` 的 `probe/` 子目录）：产物 `sulan-probe-<version>-linux-<arch>.zip`（`x86_64` / `aarch64`），顶层目录 `sulan-probe-<version>/`，包含 `install-probe.sh`、`backend/app/`、`backend/probe/`、`backend/requirements.{txt,lock}`、`deploy/probe/`、`wheelhouse/<arch>/`、`README.md`、`VERSION`、`LICENSE`、`RELEASE.json`（`product=Sulan NDR Probe`、`component=probe`、`edition=release`、`license=MPL-2.0`）。包内及构建暂存目录零 `*.pyc`/`__pycache__`、零旧品牌。

## 2. 认证与安全

| 接口组 | 凭据 | 说明 |
|---|---|---|
| `/api/v1/distributed/**` | 用户 JWT（viewer+ 读，admin 写） | 写操作写审计（`probe.update`、`probe.delete`、`probe.enrollment_token.create/revoke`、`probe.command.create`）。 |
| `POST /api/v1/probe/enroll` | `X-Enrollment-Token: tje_<prefix>_<secret>` | 令牌明文仅创建响应返回一次；库中只存 `token_prefix` 与哈希；校验存在/未撤销/未过期/`used_count < max_uses`，失败 401（无效/过期）或 409（用尽/撤销，`details.reason`）；使用后 `used_count += 1`。 |
| 其他 `/api/v1/probe/**` | `X-Probe-Id: <node_id>`、`X-Probe-Secret: <node_secret>` | 密钥仅注册响应返回一次，库中只存 `secret_hash`；恒定时间比较；失败 401；节点 `enabled=false` 返回 403 `FORBIDDEN` `details.reason="node_disabled"`。 |

节点响应中永不返回 `secret_hash`；探针接口不要求用户 JWT，也不写用户审计，但请求会更新 `last_seen`/`last_heartbeat_at` 并记录批次。

## 3. 探针协议（`/api/v1/probe`）

时间一律 UTC ISO-8601 `Z`。

| 方法与路径 | 说明 |
|---|---|
| `POST /probe/enroll` | 请求 `{name, hostname?, ip_address?, platform?, version?, capture_interface?, group_name?}`；`node_id` 由服务端生成；`group_name` 以令牌分组为准（body 不可越权覆盖）；响应 `201 {node_id, node_secret, config, heartbeat_interval_seconds, config_version, center_time}`；节点初始 `status=online`、`last_heartbeat_at=last_seen=now`。 |
| `POST /probe/heartbeat` | 请求可含 `version, uptime_seconds, cpu_usage, memory_usage, disk_usage, backlog_count, backlog_bytes, dropped_count, sent_count, capture_packets, capture_bytes, clock_offset_ms, config_version, interfaces, last_error`；响应 `{ack:true, server_time, config_version, commands_pending, node_id}`。更新节点遥测与 `last_heartbeat_at`，恢复 `online`；若上报的 `config_version < node.config_version` 则确保重新入队 `reload_config` 命令。心跳是探针对已应用配置版本的确认。 |
| `GET /probe/config` | 返回 `{node_id, name, group_name, config_version, capture_interface, bpf_filter, sampling_rate, batch_max_mb, pcap_max_mb, queue_max_mb, heartbeat_interval_seconds, upload, config}`（`batch_max_mb`/`pcap_max_mb`/`heartbeat_interval_seconds` 等来自设置键 `probe.*`）。 |
| `GET /probe/commands` | 返回 `pending`/`delivered` 且未过期命令，按 `issued_at` 升序最多 50 条；取走后 `pending → delivered` 并记录 `delivered_at`。 |
| `POST /probe/commands/{id}/ack` | 请求 `{status: "success"|"failed", result?, error?}`；非本节点命令 404；已终态 409 `details.reason="command_already_completed"`。 |
| `POST /probe/ingest/{data_type}` | `data_type ∈ flows|dns|tls|files|alerts|logs`；可选 `Content-Encoding: gzip`；解压后请求体不超过 `probe.batch_max_mb`（默认 50MB，超限 413 `PAYLOAD_TOO_LARGE`）；非法 `data_type` 404。 |
| `POST /probe/ingest/pcap` | 原始 PCAP 字节；请求头 `X-File-Name`（仅文件名，服务端净化）、`X-Batch-Id`、`X-File-Sha256`；大小上限 `probe.pcap_max_mb`（默认 200MB，超限 413）；校验和不符 422 `CHECKSUM_MISMATCH`；存储到 `<data_dir>/pcaps/probe_<node_id>/<file>`，写 `pcap_files`（`source="probe"`、`probe_id=node_id`）。同 `X-Batch-Id` 或同节点同 sha256 已存在 → 200 `status="duplicate"`；新写入 201 `status="stored"`。 |

### 3.1 批次请求体与校验和

```json
{
  "batch_id": "probe-flows-000001-1a2b3c4d",
  "checksum_sha256": "…64 hex…",
  "records": [ … ],
  "seq_start": 1,
  "seq_end": 1,
  "sent_at": "2026-12-14T13:57:46Z",
  "probe_version": "0.1.0"
}
```

**校验和规范定义（实现细节，已记入 `docs/CONTRACT_CHANGES.md`）**：`checksum_sha256 = sha256(canonical_json)`，其中 canonical JSON 为去掉 `checksum_sha256` 字段后的请求体对象按 `json.dumps(ensure_ascii=False, separators=(',', ':'), sort_keys=True, default=str)` 序列化的 UTF-8 字节（即规范化对象字段而非原始请求字节，gzip 与否不影响校验）。中心使用同一函数 `service.compute_batch_checksum(body)` 计算并比对；不一致返回 422 `CHECKSUM_MISMATCH`，且**不写入** `ingest_batches`（不占用 `batch_id`）。

### 3.2 幂等与入库结果

- `batch_id` 在整个 `ingest_batches` 中唯一。已存在且状态不是 `failed` 的批次直接返回 `200 {batch_id, status:"duplicate", received:0, applied:0, duplicates:<record_count>, failed:0, errors:[], server_seq}`，不重复处理。
- 状态为 `failed` 的批次可重发（重试时复用该批次记录重新处理）。
- 正常处理返回 `{batch_id, status, received, applied, duplicates, failed, errors, server_seq}`：`status` 为 `applied`（`failed=0`）或 `partial`（逐条失败 `failed>0`，`errors` 最多 20 条 `{index, message}`）；整个批次单事务提交，异常时回滚并记录 `status="failed"`（可重发），不产生半成品。
- 成功/部分应用后按 `(node_id, data_type)` upsert `probe_sync_states`：`last_seq = max(last_seq, seq_end)`、`last_batch_id`、`last_sync_at=now`；`server_seq` 返回最新 `last_seq`。
- 批次应用成功后发布事件 `probe.ingest`（`publish_after_commit`）：`{node_id, batch_id, data_type, status, applied, duplicates, failed}`。

### 3.3 逐条去重与关联规则

| data_type | 入库与去重规则 |
|---|---|
| `flows` | 按 `(flow_key, probe_id)` 归并：同键且 `start_time` 相差 ≤300s 的记录合并为同一条 Flow（计数取最大、`meta` 浅合并等），记为 `duplicate`；否则新建 Flow（`probe_id=node_id`）。 |
| `dns` | 通过 `flow_key` 关联本节点 Flow（找不到时按记录端点创建/关联最小 Flow）；`probe_id=node_id`。 |
| `tls` | 同上关联 Flow；`src_ip/src_port/dst_ip/dst_port` 缺失时回退取 Flow 端点，仍缺失则该条失败（记入 `errors`）。 |
| `files` | 按 `(probe_id, sha256, filename, direction)` 去重；新记录 `probe_id=node_id`、`storage_path=""`（文件载荷保留在探针/PCAP 中）。 |
| `alerts` | 按 `alert_uid` 去重：已存在则合并（`severity` 取更高、`confidence`/`hit_count` 取最大、`tags` 并集、`evidence` 合并）并计为 `duplicate`；否则新建。 |
| `logs` | 按 `(probe_id, event_time, hash(raw))` 去重（同批次内也不重复），来源名 `probe:<node_id>`，`fields.probe_id` 标记。 |
| `pcap` | 见 `/probe/ingest/pcap`；PCAP 不参与 `probe_sync_states` 的序列状态（`ingest_batches.data_type="pcap"` 仍会记录）。 |

探针实际产生的数据类型为 `flows`、`dns`、`tls`、`files` 与 `pcap`；`alerts`/`logs` 由中心 ingest 接口同样支持（例如探针本地检测或转发）。

## 4. 中心管理接口（`/api/v1/distributed`）

| 方法与路径 | 权限 | 说明 |
|---|---|---|
| `GET /distributed/nodes` | viewer+ | 过滤 `status, enabled, group_name, platform, is_demo, q`（name/node_id/hostname/ip）；分页；默认按 `name` 排序。返回节点全字段（不含 `secret_hash`）。 |
| `GET /distributed/nodes/{node_id}` | viewer+ | 节点详情，附 `sync_states`、最近 10 条命令 `recent_commands`、最近 10 个批次 `recent_batches`。 |
| `PATCH /distributed/nodes/{node_id}` | admin | 可改 `name, group_name, description, enabled, capture_interface, bpf_filter, sampling_rate(0.01–1.0), tags, config`。接口/BPF/采样率或 `config` 变化 → `config_version += 1` 并自动入队 `reload_config`（payload 为最新配置）。`enabled=false` → 节点 `disabled` 并入队 `stop_capture`（此后心跳/入库 403）；重新启用 → 按心跳新鲜度置 `online/offline` 并入队 `reload_config`+`start_capture`。重名 409 `CONFLICT`。 |
| `DELETE /distributed/nodes/{node_id}` | admin | 删除节点及其令牌/命令/同步状态（命令级联删除）；已入库的 Flow/DNS/TLS/文件/告警/PCAP **保留**（`probe_id=node_id`）→ 204。 |
| `GET /distributed/enrollment-tokens` | admin | 分页列出令牌（只含 `token_prefix`，无明文/哈希）。 |
| `POST /distributed/enrollment-tokens` | admin | `{description?, group_name?, max_uses?(1–1000, 默认 1), expires_in_hours?(1–720, 默认 24)}` → 201，响应含一次性明文 `token="tje_<prefix>_<secret>"`。 |
| `DELETE /distributed/enrollment-tokens/{id}` | admin | 撤销令牌（设置 `revoked_at`）→ 204。 |
| `GET /distributed/probe-deploy-info` | viewer+ | 只读部署信息（additive，无审计、无敏感字段；T72 起与正式 ZIP 一致）：`version`、`build`、`packages[]`（`arch`、`filename=sulan-probe-<version>-linux-<arch>.zip`、`format=zip`、`unpack_dir=sulan-probe-<version>`、`installer`）、`center_url_placeholder`、`unpack_command_template`（`python3 -m zipfile -e <zip> . && cd <dir>`，openEuler 无 unzip 场景）、`install_command` / `install_command_template`、`install_script`、`requirements{os,python,privilege,disk_mb,memory_mb,network}`、`token_endpoint=/api/v1/distributed/enrollment-tokens`、`docs_path=deploy/probe/README.md`、`options`、`notes`。供控制台部署向导直接渲染；不返回任何令牌/节点密钥。 |
| `POST /distributed/nodes/{node_id}/commands` | admin | `{command, payload?, expires_in_seconds?(30–3600, 默认 300)}`；`command` 必须属于 `reload_config|restart_capture|start_capture|stop_capture|sync_now|upgrade|ping` 否则 422；离线节点同样入队 → 201。 |
| `GET /distributed/nodes/{node_id}/commands` | viewer+ | 过滤 `status, command`，支持 `sort`（`issued_at|expires_at|id` 及负向，默认 `-issued_at`）；非法过滤值 422。 |
| `GET /distributed/commands` | viewer+ | 过滤 `node_id, status, command`，支持 `sort`（同上）。 |
| `GET /distributed/commands/{id}` | viewer+ | 命令详情（含 `result`、`error`、结果/投递时间）。 |
| `GET /distributed/batches` | viewer+ | 过滤 `node_id, data_type, status, start, end`（按 `received_at`，时间语义同全局约定），默认 `-received_at`，分页。 |
| `GET /distributed/batches/{id}` | viewer+ | 批次详情（含 `error`、`applied_count/duplicate_count/failed_count` 等 `IngestBatch` 全字段；`{id}` 支持记录主键或 `batch_id`）。 |
| `GET /distributed/stats` | viewer+ | `{nodes:{total,online,offline,degraded,disabled,demo}, batches_24h:{total,applied,duplicate,failed,partial}, records_24h:{flows,dns,tls,files,alerts,logs}, bytes_24h, backlog_total, dropped_total, last_batch_at}`。 |

## 5. 看门狗、配置下发与后台任务

- `on_startup(app)` 调用 `service.ensure_scheduler_jobs()`，在 core 调度器注册 `distributed.watchdog`（每 15s，`initial_delay=5`）。
- 看门狗扫描所有 `enabled=true` 且 `status ∈ online/degraded` 的节点：若 `last_heartbeat_at` 超过 `probe.offline_timeout_seconds`（默认 90s）未更新 → `status=offline`；过期命令标为 `expired`。
- 节点心跳恢复后在下一次心跳内置 `online`；离线期间中心仍记录最后一次遥测值与 `last_heartbeat_at`，`backlog_count/backlog_bytes/dropped_count` 为探针最近一次上报值。
- 相关设置键：`probe.batch_max_mb`（50）、`probe.pcap_max_mb`（200）、`probe.heartbeat_interval_seconds`（30）、`probe.offline_timeout_seconds`（90）；探针本地默认 `queue_max_mb=512`（可被节点 `config` 覆盖）。

## 6. 探针本地行为

- **主循环**（`ProbeAgent.run`）：每轮处理到期命令、心跳、采集（`capture_interval_seconds` 默认 10s）、到期上传（`upload_interval_seconds` 默认 5s）；循环结束（`max_cycles` 或收到 `stop_event`）前会补做一次到期上传与心跳，确保 `max_cycles` 模式下也完成收尾。
- **采集**：原始 `ProbeAgent` 按 capture 引擎产出演示/回放 PCAP 及 flows/dns/tls/files 记录（内置 demo 流量为 16 条流、3 条 DNS、2 条 TLS 会话、5 个还原文件、1 个 PCAP）。经发布包 `probe_entry.py` 启动时（`install-probe.sh` 生成的 systemd 服务即此路径），默认 `PROBE_CAPTURE_MODE=live`：配置了采集网卡且 Linux 具备 raw 权限时通过 `capture.live_capture` 做真实旁路抓包；无网卡、无 `CAP_NET_RAW`、平台不支持或抓包异常时告警一次并回退演示/回放，进程不崩溃。`PROBE_PCAP=<file>` 固定回放指定 PCAP，`--no-demo` 禁用演示流量，`PROBE_CAPTURE_MODE=demo` 或 `off` 跳过实时包装。
- **离线与退避**：中心不可达（连接错误/超时/5xx）时批次留在队列并置 `next_attempt_at`，重试延迟 `min(retry_max_seconds, retry_base_seconds * 2^(attempts-1)) * uniform(0.75, 1.25)`（默认 base 1s、max 60s）。`--offline-seconds N` 模拟启动后离线 N 秒：期间照常采集入队，不发送命令/心跳/上传，到期后按 `seq` 顺序补传。
- **队列容量**：`queue_max_mb`（默认 512MB）；新批次超出容量时从最旧批次开始丢弃直到可容纳，`dropped_count/dropped_bytes` 累加并通过心跳上报中心。
- **命令**：`reload_config` 拉取 `/probe/config` 应用配置并回执；`ping` 返回 pong；`sync_now` 立即上传；`start_capture`/`stop_capture`/`restart_capture` 控制采集开关；`upgrade` 记录当前版本并回执（本地升级由部署脚本执行）。
- **状态文件**：`<data_dir>/node.json`（`node_id`、`node_secret`、`center_url`、名称等）、`<data_dir>/config.json`、`<data_dir>/queue.db`、`<data_dir>/pcaps/`。

## 7. CLI 速查

```bash
python -m probe --version
python -m probe enroll --data-dir DIR --center URL --token tje_... --name NAME [--group-name G] [--capture-interface IF] [--hostname H] [--pcap FILE] [--no-demo] [--no-pcap-upload] [--quiet]
python -m probe run    --data-dir DIR [--center URL] [--cycles N] [--offline-seconds N] [--capture-interval S] [--upload-interval S] [--heartbeat-interval S] [--pcap FILE] [--no-demo] [--no-pcap-upload] [--no-gzip] [--quiet]
python -m probe once   --data-dir DIR [--center URL] [--pcap FILE] [--no-demo] [--no-pcap-upload] [--quiet]
python -m probe status --data-dir DIR
```

`enroll`、`run`、`once`、`status` 输出 JSON；默认数据目录为 `$PROBE_DATA_DIR` 或当前目录下 `probe_data`。

## 8. 测试与演示

- `pytest tests/distributed` 当前共 44 个用例：T52 时 31 个（当时与 `tests/core` 81 个用例合并回归 112 passed，`tests/domains/test_distributed.py` 包装单独运行 31 passed），T8 新增 `test_probe_version.py` 13 个（不依赖旧 pyc 的版本解析、安装路径版本与真实中心注册后的版本回读）；T8 定向实际结果见 §9。
  - `test_probe_queue.py`（8）：持久队列入队/顺序/ack 删除、容量上限丢弃最旧与计数、退避与抖动、重启后保留、损坏 payload 隔离等；
  - `test_probe_agent.py`（6）：注册/配置覆盖、单次同步、离线 N 轮后恢复无丢失无重复、真实时钟下 `max_cycles` 收尾后积压归零、命令处理（reload_config/ping/stop_capture 等）；
  - `test_distributed_api.py`（7）：令牌生命周期与角色、注册与节点鉴权、心跳与禁用 403、命令生命周期与 ack 冲突、批次校验和/幂等/重发/gzip/超限/部分失败、flows+alerts 去重合并、dns/tls/files/logs 关联与去重、PCAP 入库去重与校验和；
  - `test_distributed_center.py`（6）：节点列表/过滤/详情、PATCH 配置版本与自动命令、删除节点保留数据、命令/批次过滤与排序、看门狗离线标记与调度任务、`/distributed/stats` 统计。
- `test_probe_version.py`（13）：`agent.py` 不再内置写死 `0.1.0`，从同包三层祖先的 `VERSION` 读取（异常/非法值回退 `0.1.0`）；覆盖干净副本替换 VERSION 后的子进程读回、合法 rc 版本与拒绝空/过长/注入值、真实 enroll+heartbeat 后中心版本等于源码 VERSION。
- `test_probe_deploy_info.py`（4）：未登录 401；viewer/analyst/admin 登录 200；字段、探针包命名 `sulan-probe-<version>-linux-<arch>.zip`、格式 `zip` 与 `python3 -m zipfile -e` 解包命令、安装命令/要求/文档路径断言；响应不含明文令牌/节点密钥且读取不增加审计日志。
- 双探针离线演示：`python deploy/probe/demo_dual_probe.py --offline-seconds 32` → 真实中心 + 两个真实探针线程，`probe-a` 离线 32s 后恢复；运行后由脚本生成 `deploy/probe/demo_evidence.log`（运行时产物），交付验收时 **21/21 项检查通过**：
  - 离线快照：`probe-a` 本地积压 50 批 / 436,259 字节、`dropped_count=0`，中心 `last_heartbeat_at` 已陈旧约 26.9s；`probe-b` 在线、本地积压 0、已发送 55 批；
  - 恢复：离线窗口结束后 9.5s 内 `probe-a` 本地与中心积压均归零、心跳恢复新鲜；
  - 最终：两探针各 22 个采集周期 → 各 110 批（flows/dns/tls/files/pcap 各 22），中心 110 个唯一 `batch_id`；`probe-a` 批次记录合计 `received=594 = applied 153 + duplicates 441 + failed 0`，全部 `status=applied`；中心按探针去重后各 16 条流；`/distributed/stats` 两节点 `online`、`backlog_total=0`、`dropped_total=0`。

## 9. 已知边界

- 发布包默认尝试真实旁路采集（`PROBE_CAPTURE_MODE=live`），但需要 Linux + `CAP_NET_RAW`/root + 可用采集网卡；条件不满足或抓包异常时按 capture 域降级策略告警并回退演示/回放，不代表真实抓包成功。
- `upgrade` 命令只做版本回执，不自行替换二进制；升级由 `deploy/` 部署脚本/包管理完成。
- 探针队列丢弃最旧批次是容量保护行为，会体现在 `dropped_count` 与拒绝/丢失统计中，不属于静默丢失。
- 同一节点重装（清空数据目录并重新 enroll）会得到新 `node_id`，旧节点数据按旧 `probe_id` 保留，不会自动迁移。
- 集群节点分组由注册令牌的 `group_name` 决定（服务端忽略 body 覆盖）；探针 CLI 的 `--group-name` 仅本地回退/提示，安装器 `--group` 同样不改变服务端分组。
- 一键安装器的验证：`deploy/tests/verify_probe_install.sh` 通过本地 mock HTTPS 中心、mock `systemctl`/`useradd`/`chown`/`chmod` 与 `--sysroot` 验证 dry-run、首次安装（CA 信任）、升级复用节点、失败回滚、错误令牌回滚、`--insecure` + 环境变量令牌、status、默认卸载与 `--purge`、权限与令牌不泄漏、零字节码/零旧品牌、systemd `ExecStart` 与 `StartLimit*` 节位置、用户创建顺序等（当前 **121 项断言全部通过**）；**T55 已在本机 openEuler 24.03 x86_64 真实 systemd 完成单探针安装（`--ca-cert`）/注册/心跳/ens192 live 上报（82 批/53 条/150.4 KB）/`uninstall --purge` 验收**，期间修复：安装器先创建/复用专用用户再 `chown -R`（mock `chown` 在用户不存在时失败）；`ExecStart=/bin/sh /opt/sulan-probe/app/deploy/probe/run_probe.sh run`（原 venv Python 执行 shell 脚本崩溃循环），`StartLimitIntervalSec`/`StartLimitBurst` 位于 `[Unit]`；`run_probe.sh` 设置 `NDR_DATA_DIR=${NDR_DATA_DIR:-$PROBE_DATA_DIR}` 使后端 `.secret` 落入探针数据目录。**真实 aarch64 硬件与多探针并发仍未实机验证（WSL2 等价环境验证记录见下条）**，首次上线需在目标主机按 `deploy/probe/README.md` 验收。

- **T8（2026-12-18）WSL2 等价 Linux 真实验收（临时源码构建，非发布）**：在 WSL2 Debian 12.15 x86_64、Python 3.11.2、systemd 可用（整体 degraded 只因 `kmod-static-nodes.service` 失败）的环境，使用源码临时构建的 1.0.12 x86_64 ZIP 与本机自签 HTTPS 中心完成一键安装（`--ca-cert`、`--interface lo`）；实际 `sulan-probe.service` active/enabled，中心节点 wsl-lab/probe-82bb57c7 online 且 `version=1.0.12`（非 0.1.0 回退值），归属该 probe_id 的真实环回 TCP 流量入库。PATCH 配置后 `config_version=2`，`ping`、`reload_config`、`stop_capture`、`start_capture` 回执均 success；停止确认后 12 秒内端口 47822 为 0 条，恢复后端口 47823 的 5 条完成流全部上报。终止中心进程而保持探针服务运行的断链窗口内，本地持久队列继续收到 flows/pcap 且网络失败批 attempts 增长；重启同一中心/DB 后无需人工重启探针即可自动补传，5 条带标记流中心入库且本地 offline_marked_records_still_pending=0。**共生成 6 条带标记连接但只观察到 5 条完整成流，缺失 1 条根因未确认；不能宣称无损采集或已修复所有边界丢流**。恢复后成功心跳期间遥测 `last_error` 仍显示上次的 `Connection refused`。同版本重复安装（不提供令牌）复用原 node_id、保留 config_version=2 和数据并 active；未做跨版本升级和失败回滚真实验证。`uninstall --purge` 后独立检查退出 0：程序/数据目录和 unit 不存在、sulan-probe 用户不存在、服务 inactive/not-found。此次仅证明该 WSL2+lo+环回合成流量+临时包，不替代 openEuler 生产网卡、aarch64、多探针或公网证书验收；临时环境验收后注销。

## 10. 探针发布包与一键安装流程

1. 管理员在中心创建一次性注册令牌（`POST /api/v1/distributed/enrollment-tokens`，响应中明文只出现一次；分组由令牌 `group_name` 决定），保存到探针主机 600 文件（或仅在首次安装时通过环境变量 `PROBE_ENROLL_TOKEN` 传入）；安装器不接受 `--token`，令牌不写入 `probe.env`/unit/日志/进程参数。
2. 从中心发布产物（仓库根 `releases/`，或 `offline-all` 的 `probe/` 子目录）取与探针主机架构一致（`x86_64`/`aarch64`）的 `sulan-probe-<version>-linux-<arch>.zip`，用 `SHA256SUMS` 校验后解压（`python3 -m zipfile -e <zip> .`），顶层目录 `sulan-probe-<version>/`。
3. 执行 `sudo ./install-probe.sh --center https://<center>:9443 --token-file <file> --name <node-name> --interface <nic> [--ca-cert <pem> | --insecure] [--group <g>] [--hostname <h>] [--prefix /opt/sulan-probe] [--data-dir /var/lib/sulan-probe] [--no-start] [--dry-run]`：离线 venv 由包内 `wheelhouse/<arch>` 安装（`--no-index --find-links ... --only-binary=:all: --no-compile`），通过 `probe_entry.py enroll` 注册，写 `<data-dir>`（700，`node.json` 600）与 `/opt/sulan-probe/probe.env`（600，无令牌），生成 `/etc/systemd/system/sulan-probe.service`（专用用户 `sulan-probe`、`CAP_NET_RAW`、`PYTHONDONTWRITEBYTECODE=1`、`ExecStart=/bin/sh /opt/sulan-probe/app/deploy/probe/run_probe.sh run`、`StartLimitIntervalSec`/`StartLimitBurst` 在 `[Unit]`），启动并本地 `status` 自检；失败自动回滚（恢复旧程序/env/unit/数据快照，清理本次新建的用户/目录/单元）。
4. 验证：`sudo /opt/sulan-probe/install-probe.sh status`、`systemctl status sulan-probe`、`journalctl -u sulan-probe`，以及中心节点列表在线/心跳；`GET /api/v1/distributed/probe-deploy-info` 提供与发布包一致的部署元数据（供 UI 展示）。
5. 升级：用同架构新包再次运行 `install-probe.sh --center ... [--name ...] [--interface ...]`，检测到 `<data-dir>/node.json` 且中心 URL 一致时复用节点身份（无需再提供令牌）；事务失败自动回滚并保留旧服务；成功后只保留一个新 venv。
6. 卸载：`sudo /opt/sulan-probe/install-probe.sh uninstall [--dry-run]` 停止/禁用服务并删除 unit、程序目录与专用用户；默认保留 `<data-dir>`（`node.json`/队列），**`--purge` 才删除数据目录**。
7. 采集与配置：安装后默认 `PROBE_CAPTURE_MODE=live`；未指定 `--interface`、无 raw 权限或抓包异常时告警并回退演示。回放/演示通过 `probe.env` 的 `PROBE_PCAP`、`PROBE_CAPTURE_MODE=demo`（或 `off`）或手动 `run_probe.sh run --pcap ... --no-demo`（先停服务）配置；自签中心推荐 `--ca-cert`（仍校验证书 SAN 覆盖访问地址），`--insecure` 仅受控环境显式使用并告警。详细步骤见 `deploy/probe/README.md`。
