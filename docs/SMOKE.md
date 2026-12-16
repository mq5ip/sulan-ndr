# 溯澜 NDR 后端全链路冒烟报告

> 本文件由 `scripts/smoke_backend.py` 自动生成（T18 集成冒烟），请勿手工编辑数值；重新运行即可刷新。  
> 冒烟环境为 **Windows 本地演示模式**（非 Linux）：所有 Linux 特权/真实设备行为均以模拟路径验证，未伪造真实执行结果。

## 运行环境

| 项目 | 值 |
| --- | --- |
| 生成时间（UTC） | 2026-12-15T02:35:04Z |
| 运行平台 | Windows-11-10.0.26300-SP0 |
| Python | 3.14.3 (CPython) |
| 后端版本 | 1.0.0 |
| 数据目录 | 临时目录（运行结束后自动删除，不污染仓库 `data/`；已删除） |
| 启动方式 | `scripts/seed_demo.py --data-dir <tmp> --reset` → `uvicorn app.main:app`（`NDR_DEMO_MODE=true`、`NDR_SEED_DEMO=false`、`NDR_RESPONSE_LIVE_ENABLED=false`、`NDR_HOST_OPS_ENABLED=false`） |

## 结果总览

| 指标 | 值 |
| --- | --- |
| 检查项总数 | 88 |
| 通过 | 88 |
| 失败 | 0 |
| 耗时 | 38.6 s |
| 退出码 | 0 |

## 演示种子摘要（`scripts/seed_demo.py`）

| 步骤 | 状态 | 耗时(ms) | 关键结果 |
| --- | --- | --- | --- |
| 业务资产 (`assets`) | done | 58 | created=14; existing=0; total=14 |
| 威胁情报 IOC (`iocs`) | done | 15 | created=7; existing=0 |
| 响应设备与策略 (`response`) | done | 9 | device_id=1; device_name=演示边界防火墙 USG6000E; device_created=True; policies_created=2; policies_existing=0 |
| 演示流量回放 (`traffic`) | done | 1605 | pcap=pcap/demo_seed.pcap; pcap_meta{packets=150, size_bytes=21132, reused=False}; replays_started=2; replays_skipped=0; waited_ms=1223; counts{flows=32, alerts=20, c2_alerts=4, incidents=1, actions_pending=4, actions_success=14} |
| 事件研判与攻击链 (`incidents`) | done | 34 | incident_id=1; incident_uid=INC-20261215-0001; chain_id=1; chain_uid=CHAIN-D4C60180547C40879752; nodes=13; edges=17; algorithm=time_ip_mitre |
| 日志接入 (`logs`) | done | 14 | source_id=1; source_name=演示安全设备日志源; source_created=True; received=10; parsed=10; failed=0; total_entries=10 |
| 通知渠道与播报 (`notifications`) | done | 11069 | channels_created=2; channel_ids{演示 Webhook 通知（未启用）=1, 演示邮件通知（未启用）=2}; route_id=1; routes_created=1; broadcasts_created=2; pending_broadcasts=19; total_broadcasts=19 |
| 演示探针节点 (`probe`) | done | 23 | node_id=probe-1a8e7b08; node_name=演示分支探针 DEMO-PROBE-01; created=True; is_demo=True; batch_id=demo-seed-probe-1a8e7b08-flows-1; batch_status=applied; batch_received=2; heartbeat_at=2026-12-15T02:35:20.208Z |
| AI 研判（本地降级） (`ai`) | done | 21 | insight_id=1; insight_uid=INS-3BC27D3B02F14CBE; kind=incident_triage; ref_type=incident; ref_id=1; cached=False; provider=fallback; model=fallback; is_fallback=True; verdict=likely_true_positive; summary_preview=本地规则引擎研判：安全事件「横向移动与 C2 关联：src_ip=10.10.1.21」级别 critical（严... |

- 种子版本：`1.0.0`；首次执行耗时 12854 ms；重复执行（不带 `--reset`）：already_seeded=true（未新增数据）。

## 检查明细

### 0. 演示种子（scripts/seed_demo.py）（2/2 通过）

| 检查项 | 结果 | 耗时(ms) | 说明 |
| --- | --- | --- | --- |
| 干净数据目录首次执行 seed（--reset）成功 | 通过 | 16194.5 | version=1.0.0，9 个步骤完成，耗时 12854 ms |
| 重复执行 seed 幂等（不新增数据） | 通过 | 2929.5 | already_seeded=true，9 步全部跳过，耗时 0 ms |

### 1. 服务与版本（3/3 通过）

| 检查项 | 结果 | 耗时(ms) | 说明 |
| --- | --- | --- | --- |
| GET /api/v1/health（服务与数据库） | 通过 | 14.8 | status=ok, version=1.0.0, uptime=2.419s, DB latency=0.28ms |
| GET /api/v1/version | 通过 | 2.2 | name=Sulan NDR, version=1.0.0, api_version=v1, python=3.14.3 |
| 未知 /api/v1 路径返回 404 NOT_FOUND | 通过 | 451.1 | 404 NOT_FOUND，request_id=req_02166eeddaad47f689040d40 |

### 2. 认证、RBAC 与 API 令牌（10/10 通过）

| 检查项 | 结果 | 耗时(ms) | 说明 |
| --- | --- | --- | --- |
| POST /auth/login（默认管理员首次登录） | 通过 | 78.7 | access_token 已签发（expires_in=900s），must_change_password=true |
| 强制改密门控（改密前仅允许 auth 白名单端点） | 通过 | 6.2 | 改密前访问 /assets 被拒：403 FORBIDDEN / details.reason=password_change_required |
| POST /auth/change-password（修改初始密码） | 通过 | 200.7 | admin 修改初始密码成功 |
| 旧密码不再可登录 | 通过 | 729.0 | 旧密码登录返回 401 |
| POST /auth/login（新密码）并取得管理员令牌 | 通过 | 898.6 | 新密码登录成功，role=admin，expires_in=900s |
| GET /auth/me | 通过 | 396.1 | GET /auth/me 返回 admin/admin |
| POST /api-tokens（创建只读 API 令牌） | 通过 | 969.4 | 创建 API 令牌成功（明文仅本次返回，scope=assets:read） |
| API 令牌（X-API-Key）读取资产 | 通过 | 5307.5 | X-API-Key 读取 /assets 成功（total=14） |
| API 令牌 scope 限制（assets:read 不可写） | 通过 | 5.1 | 只读 scope 令牌写资产被拒（403 FORBIDDEN） |
| RBAC：viewer 只读、不可创建资产 | 通过 | 166.1 | viewer 可读 /assets（200），写资产被拒（403 FORBIDDEN） |

### 3. 资产（4/4 通过）

| 检查项 | 结果 | 耗时(ms) | 说明 |
| --- | --- | --- | --- |
| GET /assets（演示资产清单） | 通过 | 16.1 | total=14，含 10.10.1.21（FIN-PC-021, id=5） |
| GET /assets/{id} | 通过 | 5.7 | ip=10.10.1.21, hostname=FIN-PC-021, risk_level=high |
| GET /assets/{id}/profile | 通过 | 33.1 | profile 含 ['risk', 'alerts', 'incidents', 'flows', 'logs', 'files', 'timeline'] |
| GET /assets/stats | 通过 | 15.4 | stats keys=['total', 'by_status', 'by_device_type', 'by_importance', 'by_risk_level', 'internal', 'external', 'new_24h'] |

### 4. 采集回放与解析（流量 / DNS / TLS / 文件 / PCAP）（6/6 通过）

| 检查项 | 结果 | 耗时(ms) | 说明 |
| --- | --- | --- | --- |
| GET /capture/tasks（演示回放任务） | 通过 | 7.6 | 2 个采集任务，mode=['replay'] |
| GET /capture/flows（解析后的流） | 通过 | 10.6 | total=34，其中 32 条关联 PCAP，含内部主机 10.10.1.21 |
| GET /capture/pcaps 与 PCAP 下载 | 通过 | 17.9 | pcaps=1；下载 id=1 得到 21132 字节，魔数 d4c3b2a1（合法 PCAP） |
| GET /capture/dns 与 /capture/tls | 通过 | 16.9 | DNS 记录 6 条，TLS 会话 4 条 |
| GET /capture/files（文件还原） | 通过 | 8.8 | 还原文件 10 个；样本首项 filename=report.zip sha256=702989fb46b9e0b1... |
| GET /capture/stats | 通过 | 10.5 | stats keys=['flows_total', 'flows_24h', 'dns_24h', 'tls_24h', 'files_total', 'pcap_files_total', 'pcap_bytes_total', 'active_tasks'] |

### 5. 告警、事件与攻击链（8/8 通过）

| 检查项 | 结果 | 耗时(ms) | 说明 |
| --- | --- | --- | --- |
| GET /alerts（IPS/AV/关联/行为等检测结果） | 通过 | 9.7 | total=20；按来源 {'intel': 12, 'ids': 6, 'av': 2}；按级别 {'high': 16, 'medium': 4} |
| GET /alerts/{id} | 通过 | 5.7 | id=20, title=威胁情报命中：45.83.220.66（c2）, severity=high, source=intel |
| GET /alerts/stats | 通过 | 7.5 | stats keys=['total', 'by_severity', 'by_status', 'by_source', 'by_engine', 'open', 'unassigned', 'escalated'] |
| GET /incidents（关联生成的事件） | 通过 | 5.7 | total=1；首个事件 id=1 uid=INC-20261215-0001 severity=critical status=investigating alerts=4 |
| GET /incidents/{id} | 通过 | 8.8 | title=横向移动与 C2 关联：src_ip=10.10.1.21；字段 ['id', 'incident_uid', 'title', 'summary', 'severity', 'status', 'priority', 'risk_score', 'confidence', 'attack_type', 'attack_stage', 'kill_chain_phases', 'mitre_tactics', 'src_ip'] |
| GET /incidents/{id}/timeline | 通过 | 7.8 | 时间线 9 条 |
| GET /incidents/{id}/attack-chain（攻击链图谱） | 通过 | 8.7 | chain CHAIN-D4C60180547C40879752：13 节点 / 17 边，algorithm=time_ip_mitre，confidence=0.81 |
| GET /attack-chains | 通过 | 9.5 | attack-chains total=1 |

### 6. 全流量检索与 PCAP 取证（4/4 通过）

| 检查项 | 结果 | 耗时(ms) | 说明 |
| --- | --- | --- | --- |
| GET /search?q=10.10.1.21&scope=all（统一检索） | 通过 | 27.2 | q=10.10.1.21，命中分组 ['flows=30', 'dns=6', 'logs=5', 'alerts=20']；took_ms=19 |
| GET /search?scope=flows（单域检索） | 通过 | 7.6 | scope=flows total=30（返回 20 条） |
| POST /search/pcap/extract（时间窗提取 → 下载） | 通过 | 27.6 | 提取出 PCAP id=2，21132 字节（d4c3b2a1），packet_count=150；下载 200 |
| POST /search/pcap/extract（按 flow 提取） | 通过 | 15.3 | 按 flow id=32 提取 PCAP id=3 size=798 |

### 7. 威胁情报与沙箱（静态分析，不执行样本）（5/5 通过）

| 检查项 | 结果 | 耗时(ms) | 说明 |
| --- | --- | --- | --- |
| GET /intel/iocs（演示威胁情报） | 通过 | 7.5 | total=7，含 C2 IOC 45.83.220.66 |
| POST /intel/lookup（本地 IOC 命中，无远程源时降级） | 通过 | 9.7 | indicator=45.83.220.66，verdict=malicious，score=92.0，local.matched=true，degraded=False，sources=1 |
| POST /intel/lookup（未知指标不报错） | 通过 | 6.7 | 未知指标 normal 返回 200：verdict=unknown，local.matched=false，degraded=False |
| GET /intel/stats | 通过 | 5.2 | stats keys=['total', 'active', 'expired', 'by_type', 'by_level', 'by_threat_type', 'hits_total', 'top_hit'] |
| POST /intel/sandbox/submissions（本地静态分析，明确未执行样本） | 通过 | 15.5 | HTTP 201；submission id=1 engine=local_static verdict=clean；limitations=静态分析，未执行样本 |

### 8. 检测引擎、规则特征库与分析器（6/6 通过）

| 检查项 | 结果 | 耗时(ms) | 说明 |
| --- | --- | --- | --- |
| GET /detection/engines（6 个检测引擎） | 通过 | 7.2 | 6 个引擎：['anomaly', 'av', 'behavior', 'ids', 'intel', 'sandbox'] |
| GET /detection/ids-rules（内置特征库已装载） | 通过 | 9.7 | IDS 规则 105 条（内置+自定义） |
| GET /detection/av-signatures（内置特征库已装载） | 通过 | 9.1 | AV 特征 53 条 |
| GET /signatures/status 与 /signatures/packages（内置离线特征库） | 通过 | 38.5 | 特征库状态 keys=['ids', 'av', 'active_packages', 'sources', 'builtin', 'auto_enabled']；packages=2 kinds=['av', 'ips'] |
| GET /analytics/detectors（13 个内置检测器） | 通过 | 6.8 | 13 个分析检测器：['port_scan', 'host_sweep', 'brute_force', 'dns_tunnel', 'dga_domain', 'c2_beacon', 'data_exfiltration', 'traffic_anomaly', 'lateral_movement', 'long_connection', 'icmp_tunnel', 'tor_anonymizer', 'tls_anomaly'] |
| GET /analytics/stats | 通过 | 6.1 | stats keys=['detectors', 'alerts_24h_by_detector', 'last_run_at', 'last_alert_at', 'engines'] |

### 9. 日志接入（3/3 通过）

| 检查项 | 结果 | 耗时(ms) | 说明 |
| --- | --- | --- | --- |
| GET /logs/sources | 通过 | 8.9 | 日志源 1 个：['演示安全设备日志源'] |
| GET /logs/entries（日志归一化入库） | 通过 | 8.9 | 日志条目 10 条（已归一化） |
| GET /logs/stats | 通过 | 16.2 | stats keys=['total', 'by_severity', 'by_source', 'by_log_type', 'top_src_ips', 'top_dst_ips', 'timeline', 'parse_failed'] |

### 10. 分布式探针（3/3 通过）

| 检查项 | 结果 | 耗时(ms) | 说明 |
| --- | --- | --- | --- |
| GET /distributed/nodes（演示探针节点在线） | 通过 | 8.2 | 1 个节点：probe-1a8e7b08（演示分支探针 DEMO-PROBE-01，status=online，is_demo=true） |
| GET /distributed/batches | 通过 | 7.3 | 入库批次 1 个（含探针实时批次） |
| GET /distributed/stats | 通过 | 60.7 | stats keys=['nodes', 'batches_24h', 'records_24h', 'bytes_24h', 'backlog_total', 'dropped_total', 'last_batch_at'] |

### 11. 态势看板数据接口（6 个）（1/1 通过）

| 检查项 | 结果 | 耗时(ms) | 说明 |
| --- | --- | --- | --- |
| GET /dashboards/{overview,traffic,threats,topology,geo,attack-chains} | 通过 | 5741.9 | 全部 200：overview(14 keys)，traffic(13 keys)，threats(17 keys)，topology(7 keys)，geo(10 keys)，attack-chains(7 keys) |

### 12. AI 研判（无远程模型时的降级路径）（5/5 通过）

| 检查项 | 结果 | 耗时(ms) | 说明 |
| --- | --- | --- | --- |
| GET /ai/status（未配置远程模型 → 降级） | 通过 | 8.2 | degraded=true，mode=fallback，default_provider=None，local_engine={'available': True, 'name': '本地规则引擎', 'description': '基于告警/事件/文件/IOC/流量结构化摘要的确定性规则研判与叙述生成；无远程模型可用时自动启用。'} |
| GET /ai/insights（种子事件研判为本地降级结果） | 通过 | 8.3 | 1 条洞察；首条 kind=incident_triage ref=incident:1 verdict=likely_true_positive is_fallback=true provider=fallback |
| POST /ai/insights（相同输入命中缓存） | 通过 | 14.1 | 重复请求命中缓存：HTTP 200 cached=true，insight id=1，is_fallback=true，verdict=likely_true_positive |
| POST /ai/conversations + /messages（降级回复） | 通过 | 22.9 | 会话 id=1；回复 provider=fallback is_fallback=true，内容 248 字 |
| POST /ai/reports（日报，降级可生成） | 通过 | 23.0 | report id=1 status=ready，is_fallback=True，标题=每日安全报告 2026-12-15，正文 4579 字 |

### 13. 响应处置与防火墙联动（模拟模式）（11/11 通过）

| 检查项 | 结果 | 耗时(ms) | 说明 |
| --- | --- | --- | --- |
| GET /response/vendors（国产防火墙厂商适配清单） | 通过 | 7.6 | 11 个厂商适配：['huawei_usg', 'sangfor_af', 'qianxin', 'hillstone', 'topsec', 'venustech', 'nsfocus', 'h3c', 'dptech', 'dbappsecurity', 'generic'] |
| GET /response/firewalls（演示模拟设备） | 通过 | 8.2 | 1 台设备；首台 id=1 name=演示边界防火墙 USG6000E vendor=huawei_usg mode=simulated is_simulated=True |
| GET /response/policies（默认审批 + 演练策略） | 通过 | 7.8 | 2 条响应策略：[('演示策略：C2 外联封禁（需审批）', 'approval', False), ('演示策略：高危告警封禁演练（Dry-Run）', 'dry_run', True)] |
| GET /response/actions（种子动作：待审批 + dry_run 成功） | 通过 | 9.4 | 18 个动作：pending_approval=4，success(dry_run)=14，is_simulated 全为 true |
| POST /response/actions/{id}/approve 与 /rollback（审批→模拟执行→补偿待审批→补偿成功→原动作 rolled_back） | 通过 | 51.2 | approve id=15 → success（simulated=true, executed=false）；rollback → 201 补偿动作 id=19（unblock_ip，pending_approval）；审批补偿 → success，原动作置 rolled_back |
| POST /response/actions/{id}/reject（拒绝待审批动作） | 通过 | 9.8 | reject id=10 → status=rejected |
| POST /response/actions（dry_run 立即模拟执行） | 通过 | 11.7 | 创建 dry_run block_ip → 201 status=success，is_simulated=true，result.executed=false，未下发真实设备 |
| 受保护目标（127.0.0.1）不可封禁 | 通过 | 6.2 | 封禁 127.0.0.1 被拒：400 TARGET_BLOCKED（details={'reason': 'protected_target', 'target': '127.0.0.1'}） |
| 防火墙 live 模式门控（默认关闭） | 通过 | 5.8 | 创建 live 设备被拒：409 LIVE_MODE_DISABLED（默认关闭真实下发） |
| 主机隔离门控（默认关闭） | 通过 | 6.7 | 主机隔离被拒：409 HOST_OPS_DISABLED（未开启 NDR_HOST_OPS_ENABLED / host.ops_enabled） |
| GET /response/stats 与动作执行日志 | 通过 | 13.4 | stats keys=['total', 'by_status', 'by_action_type', 'by_device', 'simulated', 'live']；动作 id=15 执行日志 1 条 |

### 14. 通知渠道与语音播报（4/4 通过）

| 检查项 | 结果 | 耗时(ms) | 说明 |
| --- | --- | --- | --- |
| GET /notifications/channels（演示渠道禁用） | 通过 | 7.4 | 2 个渠道（均已禁用，无外呼）：['演示 Webhook 通知（未启用）', '演示邮件通知（未启用）'] |
| GET /notifications/routes | 通过 | 7.2 | 1 条通知路由 |
| GET /notifications/deliveries 与 /stats | 通过 | 17.0 | deliveries 可查询（keys=['items', 'total', 'page', 'page_size', 'pages']）；stats keys=['total', 'by_status', 'by_channel', 'by_event_type', 'last_24h', 'last_sent_at'] |
| 播报队列幂等 ack（queued→spoken）、replay、suppress | 通过 | 44.2 | 队列 19 条；播报 id=18 ack queued→spoken(duration=1.2s)；replay→新播报 id=20；id=19 suppress→suppressed |

### 15. 系统设置、服务管理、网络（模拟）与审计（13/13 通过）

| 检查项 | 结果 | 耗时(ms) | 说明 |
| --- | --- | --- | --- |
| GET /system/info（能力开关与安全边界） | 通过 | 32.5 | demo_mode=true，is_linux=false，offline_signature_upgrade=true，sandbox_dynamic=false，live_response=false，host_ops=false，ai_enabled=True |
| GET /system/version | 通过 | 3.1 | version=1.0.0，name=Sulan NDR |
| GET /system/settings（设置注册表 + 敏感值脱敏） | 通过 | 6.4 | 54 个设置项；secret 项 0 个且 value 均为 null；含 response.live_enabled / host.ops_enabled |
| GET /system/services | 通过 | 4.3 | 服务 1 个：['ndr-api']；platform.is_linux=false |
| POST /system/services/ndr-api/restart（Windows 模拟，不真实执行） | 通过 | 5.7 | 非 Linux 模拟：HTTP 200，simulated=true，executed=false，status=simulated（未真实重启服务） |
| POST /system/host/reboot 门控（默认关闭） | 通过 | 6.6 | 主机重启被拒：409 HOST_OPS_DISABLED（默认关闭特权操作） |
| POST /system/confirmations（高危操作确认令牌，TTL<=120s） | 通过 | 8.1 | 签发确认令牌成功：action=network.apply target=eth0，expires_in=120s，token 前缀 cf_zkE…（单次有效） |
| GET /network/interfaces（非 Linux 模拟视图） | 通过 | 7.7 | 3 块网卡（simulated=true）；样例：[('lo', 'other', '127.0.0.1'), ('eth0', 'management', '192.168.1.10'), ('eth1', 'capture', None)] |
| PATCH /network/interfaces/{name}（元数据修改，无特权副作用） | 通过 | 9.3 | PATCH /network/interfaces/eth1 仅修改元数据 alias=smoke-capture（不触碰系统网卡配置） |
| GET /network/routes 与 /network/dns | 通过 | 11.8 | routes 可读（0 条）；dns servers=[] simulated=True |
| PATCH /network/interfaces/{name}（L3 配置在非 Linux 仅模拟或需令牌） | 通过 | 6.8 | 非 Linux 下 PATCH L3 配置返回 200 simulated=true（写入配置视图，不真实改网卡） |
| GET /system/geoip/lookup | 通过 | 5.5 | geoip lookup 200：{'ip': '10.10.1.21', 'matched': True, 'country_code': 'CN', 'country_name': '中国', 'region': '北京', 'city': '北京', 'latitude': 39.9042, 'longit |
| GET /audit-logs（认证/写操作审计已落库） | 通过 | 8.4 | 审计日志 total=120；样例动作：['ai.conversation.create', 'ai.insight.create', 'ai.message.create', 'ai.report.create', 'api_token.create', 'attack_chain.rebuild', 'auth.change_password', 'auth.login'] |

## 外部依赖与降级验证声明

本次冒烟在 Windows 演示模式下、完全离线完成（未联网、未使用 Docker、未接触真实设备），以下能力**未在真实外部环境验证**，仅验证了降级/模拟路径：

| 能力 | 本次验证方式 | 说明 |
| --- | --- | --- |
| Linux 特权操作（服务重启、主机重启、网卡/路由/DNS 写入、原始套接字抓包） | 非 Linux 模拟路径（simulated=true, executed=false / 功能关闭返回 HOST_OPS_DISABLED） | 未以 root 在 Linux 上真实执行；真实执行路径需在 Linux 主机复核 |
| 国产防火墙 live 下发 | 门控 409 LIVE_MODE_DISABLED（默认关闭 live）；模拟设备执行 simulated=true | 未连接任何真实防火墙；适配器对真实设备的 REST/SSH 调用未验证 |
| 远程 AI 模型 | 无可用 Provider 时降级（is_fallback=true、provider=fallback） | 未配置真实 API Key，未调用任何远程模型服务 |
| 企业微信/飞书/钉钉/Webhook/邮件外部投递 | 演示渠道为禁用状态，未发起外呼；投递链路由自动化测试用 mock 覆盖 | 未向真实 IM/SMTP 发送消息 |
| 采集抓包（live 网卡） | 演示流量回放 + 演示探针批次入库 | 未在真实镜像网卡上抓包 |
| 特征库在线升级源 | 内置/离线包与状态接口 | 未联网拉取真实特征源 |
| Docker Compose / install.sh 一键部署 | 未在本次冒烟中运行 | 部署脚本由部署任务离线测试覆盖，需在 Linux 主机复核 |
| 真实探针进程与断网续传 | 演示探针节点（is_demo=true）的注册/心跳/批次入库 | 真实探针进程/离线队列由 tests/distributed 自动化测试覆盖 |

## 复现步骤

~~~bash
# 在仓库根目录（Windows/Linux 均可，使用已安装依赖的 Python）
python scripts/smoke_backend.py --markdown docs/SMOKE.md
~~~

脚本行为：在系统临时目录创建隔离数据目录 → 运行 `scripts/seed_demo.py --reset --json` → 再次运行 seed 验证幂等 → 启动 `uvicorn app.main:app` 随机端口 → 执行全部检查 → 写报告 → 停止子进程并删除临时目录。

— 报告结束 —
