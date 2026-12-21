# 溯澜 NDR 探针（Sulan NDR Probe）部署指南

溯澜 NDR 分布式探针运行在边缘主机，主动出站接入中心（默认 HTTPS 9443/tcp），持续旁路采集流量、把解析记录与 PCAP 写入本地持久队列，再按幂等批次上传中心；中心不可达时继续采集入队，恢复后自动按序补传。

> 发布包：`sulan-probe-<version>-linux-x86_64.zip`（仅 x86_64，位于发布目录 `releases/`），包含本 README、一键安装器 `install-probe.sh`、探针与所需后端代码、离线 `wheelhouse/x86_64`、systemd 单元模板与 `RELEASE.json`。离线全量包 `sulan-ndr-<version>-offline-all.zip` 的 `probe/` 子目录收录 x86_64 探针 ZIP，仓库 `releases/SHA256SUMS` 一并覆盖全部发布包。v2.0.1 起不再提供 aarch64 探针包。解压 `.zip` 可使用 `unzip` 或 `python3 -m zipfile`（openEuler 24.03 自带 Python 3.11）；安装器 `--bundle` 内置安全解压，无需预装 `unzip`。

## 1. 工作原理

- **注册**：管理员在中心创建一次性注册令牌（`POST /api/v1/distributed/enrollment-tokens`，返回 `tje_<prefix>_<secret>`，中心只保存前缀与哈希）。探针执行 `enroll` 后获得 `node_id` 与 `node_secret`，只返回一次，保存在 `<data_dir>/node.json`（权限 600）。节点分组由令牌的 `group_name` 决定。
- **采集**：发布包内的启动包装 `deploy/probe/probe_entry.py` 默认启用真实旁路采集（`PROBE_CAPTURE_MODE=live`），通过中心同源 capture 引擎的 `live_capture`（Linux AF_PACKET，需要 `CAP_NET_RAW` 或 root）按采集网卡抓包；没有配置网卡、缺少 raw 权限、平台不支持或抓包异常时记录一次告警并回退演示流量，保证探针进程不中断。可用环境变量显式切换为演示/回放（见 §6）。
- **持久队列**：记录批次与 PCAP 先写入本地 SQLite 队列（`<data_dir>/queue.db`，WAL 模式，默认容量 512MB，超限丢弃最旧批次并累计 `dropped_count`），随后分批上传。
- **上传**：`flows|dns|tls|files|alerts|logs` 以 JSON 批次（默认 gzip）上传到 `POST /api/v1/probe/ingest/{data_type}`；PCAP 以原始字节上传到 `POST /api/v1/probe/ingest/pcap`。每批次带唯一 `batch_id` 与校验和，中心按 `batch_id` 幂等：重复批次返回 `status=duplicate`，不重复入库。
- **离线续传**：中心不可达（连接失败/超时/5xx）时批次保留在队列中，按 `seq` 顺序重试并指数退避；离线期间继续采集入队，在线确认（ack）后才从队列删除。
- **心跳与命令**：探针按中心下发的 `heartbeat_interval_seconds`（默认 30s）上报资源、积压、时钟偏移与采集统计；中心看门狗按 `probe.offline_timeout_seconds`（默认 90s）判定节点离线。中心可下发 `reload_config`、`restart_capture`、`start_capture`、`stop_capture`、`sync_now`、`upgrade`、`ping` 命令，其中 `upgrade` 只做版本回执，实际升级由新探针包的 `install-probe.sh` 完成。

## 2. 环境要求

| 项目 | 要求 |
|---|---|
| 操作系统 | Linux，目标为 openEuler 24.03 LTS（仅 x86_64 架构）；v2.0.1 起不支持 aarch64 |
| Python | 3.11（安装器校验 `python3` 版本为 3.11；运行依赖随包离线 wheelhouse 提供，不联网 pip） |
| 权限 | 安装、注册 systemd 服务与更新单元需要 root；实时旁路抓包需要 root 或服务授予的 `CAP_NET_RAW`（安装器生成的单元已包含） |
| 资源 | 磁盘至少约 300MB（程序、venv、队列与 PCAP 缓存；队列上限可在节点配置中调整）；内存建议 512MB 以上 |
| 网络 | 探针主机需能**出站**访问中心 `https://<center>:9443`（HTTPS 9443/tcp）；中心不需要主动访问探针端口 |
| 时间 | 建议启用 NTP/chrony，保持探针与中心时钟一致 |
| TLS | 默认使用系统根证书校验中心证书；中心为自签证书时通过 `--ca-cert` 导入中心证书，或显式 `--insecure`（仅测试/受控环境） |
| 服务管理 | 目标主机需运行 systemd；`--no-start` 可只安装不启动，`--dry-run` 只做校验与计划输出 |

## 3. 一键安装（推荐）

下面的流程在中心创建令牌、把对应架构的探针包与令牌文件复制到探针主机后，一条命令完成离线安装、注册与 systemd 启动。

### 3.1 在中心创建注册令牌

在控制台「分布式探针」页面创建注册令牌，或由管理员调用 API（令牌明文只在创建响应中显示一次，请立即保存）：

```bash
curl -k -X POST https://<center>:9443/api/v1/distributed/enrollment-tokens \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"description":"edge-01","group_name":"edge","max_uses":1,"expires_in_hours":24}'
# 响应包含一次性 token: tje_<prefix>_<secret>
```

将令牌保存到探针主机的权限为 600 的文件（例如 `/root/enroll.token`），不要通过命令行参数、聊天工具或工单传递明文；安装完成后删除该文件。节点分组以令牌的 `group_name` 为准，`--group` 仅作为首次注册提示/本地回退，不会覆盖令牌分组。

### 3.2 下载并解包探针包

从发布目录 `releases/`（或 `offline-all` ZIP 内 `probe/` 子目录）取与探针主机架构一致的 ZIP，并用 `SHA256SUMS` 校验：

```bash
sha256sum -c SHA256SUMS 2>/dev/null | grep sulan-probe || true
# 解压（任选其一；openEuler 无 unzip 时用 python3）
unzip sulan-probe-1.0.0-linux-x86_64.zip -d .
# 或: python3 -m zipfile -e sulan-probe-1.0.0-linux-x86_64.zip .
cd sulan-probe-1.0.0
# 其中包含: install-probe.sh  backend/  deploy/probe/  wheelhouse/x86_64/  README.md  RELEASE.json  VERSION
```

若中心主机只有 `offline-all` ZIP，可在其上执行 `python3 -m zipfile -e sulan-ndr-<version>-offline-all.zip <目录>`，再取 `<目录>/sulan-ndr-<version>/probe/sulan-probe-<version>-linux-<arch>.zip`。

`aarch64` 主机不受支持（v2.0.1 起仅提供 `sulan-probe-<version>-linux-x86_64.zip`，包内 `wheelhouse/x86_64/`；安装器会拒绝非 x86_64 架构）。包内不包含字节码（无 `*.pyc`/`__pycache__`）或敏感运行数据。

### 3.3 执行安装

首次安装需要中心 URL、令牌文件与新节点名；实时采集应指定网卡：

```bash
sudo ./install-probe.sh \
  --center https://10.0.0.10:9443 \
  --token-file /root/enroll.token \
  --name probe-edge-01 \
  --interface eth0
```

中心使用自签证书时，把中心证书（例如中心主机 `/opt/sulan-ndr/deploy/certs/server.crt`）复制为探针主机上的文件并显式信任：

```bash
sudo ./install-probe.sh --center https://192.0.2.138:9443 \
  --token-file /root/enroll.token --name probe-edge-01 --interface eth0 \
  --ca-cert /root/center-ca.pem
# 仅受控测试环境可临时使用（会打印告警，不推荐生产）:
# sudo ./install-probe.sh ... --insecure
```

注意：`--ca-cert` 只增加受信任的 CA，仍会校验证书主机名/SAN；请用探针实际访问的 IP 或域名对应、SAN 覆盖该地址的中心证书。若探针以证书 SAN 之外的地址访问中心，需让中心证书包含该 SAN，或重新签发后再连接。

#### 常用选项

| 选项 | 说明 |
|---|---|
| `install`（默认）/ `status` / `uninstall` | 首个子命令；省略为 `install` |
| `--center URL` | 中心根地址，必须为 `https://主机[:端口]`（不含 `/api/v1`，安装器会规范化）；端口默认 443 |
| `--token-file FILE` | 一次性注册令牌文件（权限建议 600）；首次安装必须提供 `--token-file` 或环境变量 `PROBE_ENROLL_TOKEN`；不接受 `--token` |
| `--bundle PATH` | 仅 `install` 操作：探针发布包 `.zip` 或已解压目录；使用独立安装器或已安装安装器升级时无需手工解压（内置安全校验与解压，需 `python3 zipfile` 或 `unzip`） |
| `--name NAME` | 节点名称（首次必须；升级时保留原节点身份，名称可省略） |
| `--group GROUP` | 可选；仅首次注册提示/本地回退，中心以令牌分组为准 |
| `--interface IFACE` | 实时采集网卡（如 `eth0`、`ens192`）；写入 `PROBE_CAPTURE_INTERFACE` |
| `--hostname HOST` | 可选，注册时上报的主机名（默认取系统主机名） |
| `--prefix DIR` | 安装目录，默认 `/opt/sulan-probe` |
| `--data-dir DIR` | 数据目录，默认 `/var/lib/sulan-probe`（不得位于 `--prefix` 内） |
| `--user USER` | 服务运行用户，默认 `sulan-probe`（不得为 root） |
| `--ca-cert FILE` | 导入中心自签 CA 证书，复制到 `<prefix>/ca/center-ca.pem` 并在 `probe.env` 配置信任 |
| `--insecure` | 显式禁用中心 TLS 证书校验（与 `--ca-cert` 互斥，仅受控环境） |
| `--no-start` | 安装并启用单元但不立即启动/重启 |
| `--dry-run` | 只校验参数与包内容、打印计划，不创建用户/目录/文件、不调用 systemd、不注册节点 |
| `--sysroot DIR` | 测试/打包用：把根目录替换为指定 sysroot（本地验证用，生产不要使用） |
| `uninstall [--purge]` | 停止并禁用服务，删除单元、程序目录与专用用户；默认保留数据目录，`--purge` 一并删除数据目录 |
| `--help` | 打印完整用法 |

#### 安装器做了什么

1. 校验参数、路径、中心 URL（必须 HTTPS）、系统架构、Python 3.11、包内 `backend/`/`deploy/probe/`/`wheelhouse/<arch>/` 完整性；
2. 在临时 staging 目录复制程序、清理并断言零字节码；用 `python3 -m venv` 创建新虚拟环境，从包内 `wheelhouse/<arch>` 以 `--no-index --find-links ... --only-binary=:all: --no-compile` 离线安装 `requirements.lock`，并执行快速导入自检；
3. 首次安装时通过临时 600 令牌文件执行 `probe_entry.py enroll`（令牌不出现在命令行参数、日志或 `probe.env` 中），生成 `node.json`（600）、设置数据目录 700 与专用用户属主；
4. 以事务方式切换程序目录，写入 `/opt/sulan-probe/probe.env`（600，不含令牌）与 `/etc/systemd/system/sulan-probe.service`（最小权限、`CAP_NET_RAW`、`EnvironmentFile`、`PYTHONDONTWRITEBYTECODE=1`）；
5. 创建 `sulan-probe` 系统用户、`systemctl daemon-reload`、`enable`，启动服务并等待 `is-active`，随后执行本地 `probe_entry.py status --data-dir ...` 自检；
6. 任一步骤失败时自动回滚：停止新服务、恢复旧程序/配置/单元/数据快照，若本次新建用户/目录/单元则清理，不留下半成品服务与目录。

**重复安装即升级**：检测现有 `node.json` 并校验中心 URL 一致后复用节点身份（`node_secret` 不重新签发）；保留旧数据目录与节点标识；成功后清理旧版本 venv，只保留新 venv。旧配置中的采集模式/网卡/TLS 设置会被继承，除非本次命令显式覆盖。

### 3.4 验证安装与中心在线

```bash
sudo ./install-probe.sh status
# 或使用安装后的副本: sudo /opt/sulan-probe/install-probe.sh status
sudo systemctl status sulan-probe --no-pager
sudo journalctl -u sulan-probe -n 100 --no-pager
```

`status` 输出 `product`、`installed`、`prefix`、`data_dir`、`service`（`active`/`inactive`/`unknown`）、`release`、`node_id`、`node_name`、`center`、`group`、`capture_mode`、`capture_interface`、`tls` 等字段，但绝不显示 `node_secret`。随后在中心控制台「分布式探针」确认节点在线、心跳时间与积压为 0，或调用中心接口：

```bash
curl -k -H "Authorization: Bearer $TOKEN" https://<center>:9443/api/v1/distributed/nodes
```

节点上线后，可按需在中心 PATCH 节点 `capture_interface`、`bpf_filter`、`sampling_rate` 等配置，探针下次心跳/命令轮询时应用。

## 4. 升级

1. 在发布目录 `releases/`（或 `offline-all` ZIP 的 `probe/` 子目录）下载与探针主机架构一致的新版本探针 ZIP（不要混用架构），核对 `SHA256SUMS`；
2. 解包后在新包目录执行与首次相同的安装命令，或直接使用已安装副本带 `--bundle` 升级（无需预解压）：

```bash
sudo /opt/sulan-probe/install-probe.sh install --bundle /root/sulan-probe-1.0.1-linux-x86_64.zip \
  --center https://10.0.0.10:9443 --name probe-edge-01 --interface eth0
```

   若探针主机已有 `node.json` 且中心 URL 相同，**无需再提供注册令牌**，安装器复用现有节点身份：

```bash
sudo ./install-probe.sh --center https://10.0.0.10:9443 \
  --name probe-edge-01 --interface eth0 [--ca-cert /root/center-ca.pem | --insecure]
```

3. 安装器会备份旧程序、`probe.env`、unit、CA 与数据目录中的 `node.json`/`config.json`/`queue.db*`，部署新版本并重启服务；如新版本启动或状态自检失败，自动回滚到旧版本并恢复旧服务状态；
4. 升级后用 `sudo /opt/sulan-probe/install-probe.sh status`、`journalctl -u sulan-probe` 和中心节点状态确认版本与在线情况。

注意：不要把新探针节点注册成另一个节点（清空数据目录再 enroll 会产生新 `node_id`，旧节点数据不会自动迁移）；如需更换中心地址，应先在中心处理旧节点并在探针主机执行 `uninstall --purge` 后重新安装。

## 5. 卸载

```bash
sudo /opt/sulan-probe/install-probe.sh uninstall          # 保留 /var/lib/sulan-probe 数据目录
sudo /opt/sulan-probe/install-probe.sh uninstall --purge  # 同时删除数据目录（队列、node.json 等）
sudo /opt/sulan-probe/install-probe.sh uninstall --dry-run --purge  # 只打印计划
```

卸载会停止并禁用 `sulan-probe.service`、重载 systemd、删除单元与 `/opt/sulan-probe`（删除前校验该目录确为探针安装目录）、删除专用用户（若存在）。默认保留数据目录以便审计/保留节点标识；**需要彻底清理队列与节点密钥时必须显式加 `--purge`**。

## 6. 配置与采集模式

### 6.1 /opt/sulan-probe/probe.env

安装器生成的 `/opt/sulan-probe/probe.env` 权限为 600（root:root），systemd 通过 `EnvironmentFile` 加载；该文件**不包含注册令牌**。主要键：

| 键 | 说明 |
|---|---|
| `PROBE_DATA_DIR` | 数据目录（默认 `/var/lib/sulan-probe`） |
| `PROBE_CENTER_URL` | 中心根地址（不含 `/api/v1`） |
| `PROBE_NAME` | 节点名称 |
| `PROBE_BACKEND_DIR` | 程序后端路径（默认 `/opt/sulan-probe/app/backend`） |
| `PROBE_PYTHON` | 探针 venv Python（`/opt/sulan-probe/venvs/<release>/bin/python`） |
| `PROBE_CAPTURE_MODE` | `live`（默认，真实抓包）或 `demo`/`off`（不做实时抓包包装，回退内置演示/回放行为） |
| `PROBE_CAPTURE_INTERFACE` | 实时采集网卡（`--interface` 写入；未指定时尝试中心下发的 `capture_interface`） |
| `PROBE_PCAP` | 可选，指定 PCAP 文件固定回放（优先于实时抓包） |
| `PROBE_LIVE_MAX_PACKETS` | 每周期最多抓取包数（默认 20000） |
| `PROBE_CA_CERT` / `PROBE_TLS_INSECURE` | 中心 TLS 信任（`--ca-cert` 写入 CA 路径；`--insecure` 写入 `PROBE_TLS_INSECURE=1`） |

修改 `probe.env` 后执行 `sudo systemctl restart sulan-probe`，再用 `install-probe.sh status` 与中心节点状态确认。

### 6.2 实时采集、演示回退与回放

- **生产默认**：`PROBE_CAPTURE_MODE=live` + `--interface <网卡>`，由 `probe_entry.py` 包装 `ProbeAgent._capture_source`，使用 capture 引擎的 `app.domains.capture.live_capture.iter_live_packets` 在网卡上做旁路抓包（AF_PACKET，需要 `CAP_NET_RAW`；服务单元已授予），并构造 PCAP 交给探针队列上传。
- **自动回退**：若未配置采集网卡、当前平台不具备 raw 抓包能力、或抓包抛异常，探针记录一次告警日志并回退到内置演示/回放行为，不会让探针进程崩溃；请检查 `journalctl -u sulan-probe` 中的“回退演示流量”提示，并确认 `--interface` 与权限。
- **显式演示/回放**：安装器不提供 `--pcap`、`--no-demo` 选项（它们属于探针 CLI 参数），生产默认始终为 live。需要回放/演示时编辑 `/opt/sulan-probe/probe.env`：
  - 回放固定 PCAP：`PROBE_PCAP=/var/lib/sulan-probe/samples/capture.pcap`（设置后优先于 live；该文件需对服务用户 `sulan-probe` 可读）；
  - 强制不走实时抓包：`PROBE_CAPTURE_MODE=demo`（或 `off`，两者均跳过实时包装，使用探针内置演示/回放逻辑）；
  - 修改后 `sudo systemctl restart sulan-probe`。
- **手动前台 CLI 排障**（先停服务，避免与 systemd 实例争用同一队列）：

```bash
sudo systemctl stop sulan-probe
sudo env PROBE_ENV_FILE=/opt/sulan-probe/probe.env \
  /opt/sulan-probe/app/deploy/probe/run_probe.sh run --no-demo --cycles 1
# 或直接由 probe_entry.py 透传 CLI 参数:
sudo env PROBE_ENV_FILE=/opt/sulan-probe/probe.env \
  /opt/sulan-probe/app/deploy/probe/run_probe.sh run --pcap /path/demo.pcap
sudo systemctl start sulan-probe
```

`run_probe.sh` 会把 `run`/`once` 后的额外参数透传给探针 CLI；`--no-demo` 禁用探针内置演示流量，`--pcap <file>` 固定回放指定文件。正常服务运行仍建议通过 `probe.env` 配置，以保证 systemd 重启后保持行为。

### 6.3 数据目录

- `<data_dir>/node.json`（600）：`node_id`、`node_secret`、`center_url`、名称、分组等注册身份，**不可泄露**；
- `<data_dir>/config.json`：探针缓存的中心配置与状态；
- `<data_dir>/queue.db`（WAL）：待上传批次队列；`<data_dir>/pcaps/`：本地 PCAP 缓存；
- 默认数据目录属主 `sulan-probe:sulan-probe`，权限 700。

## 7. 网络与防火墙

- 探针只需能**出站**连接中心 `<center>:9443/tcp`（HTTPS API）；探针不监听入站端口，中心不需要访问探针任何端口；
- openEuler 的 firewalld 默认通常放行出站流量；如主机或上级网络实施出站白名单/安全组，请放行探针到中心 9443/tcp。中心侧需保证 9443/tcp 对探针网段可达（中心自身已为控制台开放 9443/tcp）；
- 如探针与中心之间有代理，请确保 HTTPS 访问中心直连或按代理环境配置；中心自签证书需按 §3.3 信任；
- 时钟偏移会影响事件时间线，建议启用 chrony/NTP；探针会在心跳中上报时钟偏移。

## 8. 排障

| 现象 | 处理 |
|---|---|
| 安装报 token/401/409 | 令牌错误、已撤销、已过期或 `max_uses` 用尽；在中心重新创建令牌并更新令牌文件；注意首次安装必须提供令牌且不能使用 `--token` |
| TLS 证书校验失败（x509 / hostname mismatch） | 确认 `--center` 使用证书 SAN 覆盖的主机名/IP；通过 `--ca-cert` 导入中心证书（并保持主机名校验）；仅受控环境可显式 `--insecure` |
| 连接被拒/超时/404 | 检查 `--center` 是否为中心根地址 `https://host:port`（不带 `/api/v1`）、中心服务与 9443/tcp 出站是否可达 |
| 服务未启动或启动失败 | `systemctl status sulan-probe`、`journalctl -u sulan-probe -n 200`；安装阶段失败会被自动回滚，按提示修复后重试安装 |
| `enroll` 401/409 | 令牌无效/过期/撤销/用尽；创建新令牌（若节点未注册成功） |
| 节点在中心显示 `offline` | 检查探针进程、到中心网络与防火墙；恢复心跳后自动回 `online`，积压批次继续补传 |
| 心跳/上传返回 403 `node_disabled` | 节点被管理员禁用；在中心 PATCH `enabled=true` 重新启用 |
| 采集为演示流量 | 检查是否指定 `--interface`、服务是否以包含 `CAP_NET_RAW` 的单元运行、网卡是否存在；`journalctl` 会输出回退原因；`status` 可看 `capture_mode`/`capture_interface` |
| 队列持续增长 | 查看中心 `/distributed/nodes/{id}` 的 `backlog_count/backlog_bytes/dropped_count/last_error`，检查网络与中心入库；`dropped_count>0` 表示触达队列容量上限丢弃了最旧批次 |
| 卸载后想彻底清理 | 默认保留数据目录；使用 `uninstall --purge` 显式删除（会删除 `node.json` 与未上传队列） |
| 旧版本/半成品残留 | 安装失败自动回滚；如遇异常，保留输出与日志，确认 `/opt/sulan-probe`、unit 与用户状态后再重试 |

## 9. 本地验证与已知边界

- 仓库 `deploy/tests/verify_probe_install.sh` 使用本地 mock HTTPS 中心、mock `systemctl`/`useradd`/`chown`/`chmod` 与 `--sysroot` 验证安装器：dry-run、首次安装（CA 信任）、升级复用节点身份、失败回滚、错误令牌回滚、`--insecure` + 环境变量令牌、status、默认卸载与 `--purge`、令牌不落盘/不进日志/不进命令行参数、生成文件权限与 systemd 单元渲染、包内零字节码与零旧品牌标记；该脚本当前 **127 项断言全部通过**（T64 起探针包统一为 ZIP，并新增独立 `install-probe.sh --bundle <ZIP> --dry-run` 校验/解压/不写前缀/不泄漏令牌断言；T55 已含 systemd `ExecStart`/`StartLimit*` 节位置、用户创建顺序与失败回滚等断言）。
- **T55 已在本机 openEuler 24.03 x86_64 真实 systemd 完成单探针安装/注册/心跳/ens192 live 采集上报/卸载验收**：使用当次最终 x86_64 探针发布包（T55 时为 tar.gz，T64 起统一为 ZIP）、`install-probe.sh --ca-cert --name t55-probe --interface ens192` 安装成功，systemd active、enroll 成功、节点 online、心跳刷新、中心近 24h 探针入库 82 批/53 条/150.4 KB（积压 2/丢弃 0），验收后 `uninstall --purge` 清理单元/程序/用户/数据。期间修复：安装器先创建/复用专用用户再 `chown -R`（mock `chown` 在用户不存在时失败）；unit `ExecStart=/bin/sh /opt/sulan-probe/app/deploy/probe/run_probe.sh run`（原 venv Python 直接执行 shell 脚本崩溃循环）；`StartLimitIntervalSec`/`StartLimitBurst` 位于 `[Unit]`；`run_probe.sh` 设置 `NDR_DATA_DIR=${NDR_DATA_DIR:-$PROBE_DATA_DIR}` 使 `.secret` 写入探针数据目录；`verify_probe_install.sh` 断言增至 121。**真实 aarch64 硬件与多探针并发仍未实机验证；WSL2 等价机的断网续传实测见下条**；本地 mock/sysroot 验证不替代目标主机首次部署验收。首次部署请在目标主机确认 `systemctl status sulan-probe`、`journalctl -u sulan-probe`、中心节点在线与抓包计数增长。
- **T8（2026-12-18）WSL2 等价 Linux 真实验收（临时源码构建，非发布）**：在 WSL2 Debian 12.15 x86_64（内核 6.18.33[.]1、Python 3.11.2；systemd 因 `kmod-static-nodes.service` 失败而整体 degraded，探针单元 `sulan-probe.service` 自身 active/enabled）用本次临时构建的 1.0.12 x86_64 探针 ZIP 完成真实安装，使用自签测试 CA（`--ca-cert`）与 `--interface lo`；中心是带本地自签 HTTPS 的独立进程，节点 wsl-lab/probe-82bb57c7 online、version=1.0.12、capture_interface=lo。以受控本机 TCP 请求/响应产生真实环回报文（非生产流量），flows 归到该 probe_id；平台 PATCH 后 config_version=2，ping、自动/显式 reload_config、stop_capture、start_capture 均回执 success；停止采集确认后等待超过两个采集周期，端口 47822 入库 0 条，恢复后端口 47823 的 5 条完成流全部入库。终止中心进程并确认 HTTPS 不可达（探针服务不停止）后生成 6 条带标记 TCP 连接，只读 `queue.db` 可见 flows/pcap 持续入队、网络失败批 attempts 增长；重启同一中心与数据库后探针无需人工重启自动补传，5 条标记流到中心且 offline_marked_records_still_pending=0。**实测记录为 5/6 形成完整入库流，缺失 1 条根因未确认，不能把本次结果表述为无损**；恢复并继续成功心跳后节点遥测的 last_error 仍保留上次连接拒绝文本。重复执行 1.0.12 安装（不提供令牌）复用原 node_id、保留 config_version=2 与数据并以新 PID active，未验证跨版本升级/安装失败回滚；`uninstall --purge` 后程序目录、数据目录、unit 与账号均删除（独立断言 exit 0）。真实 aarch64、多探针并发与生产网卡流量仍未验证；临时测试环境验收后注销。
- 探针发布包 wheelhouse 面向 CPython 3.11（`manylinux` x86_64，仅 x86_64），与 openEuler 24.03 自带 Python 版本一致；安装器会校验 `python3` 为 3.11。
- 探针采集依赖中心同源的 capture 解析引擎，包内携带所需 `backend/app` 与 `backend/probe` 代码；探针队列/客户端本身使用标准库。

## 10. 双探针离线演示（开发/验收用）

`demo_dual_probe.py` 在单进程内启动真实中心（uvicorn 随机本地端口 + 临时 SQLite）与两个真实探针线程：创建一次性令牌（`max_uses=2`）并注册 `probe-a`、`probe-b`；`probe-a` 启动后强制离线 ≥30 秒（默认 35s，`--offline-seconds` 可调，最小 30），离线期间加速采集并入本地队列；恢复后自动补传，校验所有批次恰好到达一次、流按 `flow_key+probe_id` 去重、无丢包、`dropped_count=0` 等。

```bash
python deploy/probe/demo_dual_probe.py --offline-seconds 32
# 退出码 0 表示全部检查通过；证据写入 deploy/probe/demo_evidence.log（运行时产物）
```

最近一次仓库验收运行（`--offline-seconds 32`）为 21/21 项检查通过，离线期间 `probe-a` 本地积压 50 批、中心 `last_heartbeat_at` 陈旧，`probe-b` 在线且无积压；恢复后两边积压归零、心跳恢复。该演示仅用于开发/离线验收，不依赖真实 systemd。

## 11. 相关文档

- 中心分布式探针域接口与协议：`docs/modules/distributed.md`
- 中心部署与离线发布包：`docs/DEPLOYMENT.md`（分布式探针章节）
- 中心只读部署信息接口：`GET /api/v1/distributed/probe-deploy-info`（登录用户 viewer+ 可读，返回与发布包一致的包名、安装命令模板与要求）
- 探针源码：`backend/probe/`；部署模板与包装脚本：`deploy/probe/`；测试：`deploy/tests/verify_probe_install.sh`、`deploy/tests/mock_probe_center.py`、`backend/tests/distributed/`
