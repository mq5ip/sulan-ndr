# 溯澜 NDR（Sulan NDR）

> **综合运维管理平台 · IOP** ｜ 官网：<https://www.iop-plat.cn/>
>
> **IOP 综合运维管理平台**统一纳管网络设备、主机、数据库、虚拟化、网站与机房，提供拓扑、大屏、3D 机柜、AI 智能体、巡检、堡垒机与工单闭环，支持私有化部署。溯澜 NDR 是我们在网络安全可观测方向的开源实践；如需了解平台能力、预约演示或获取商业支持，请访问 [https://www.iop-plat.cn/](https://www.iop-plat.cn/)。

[![License: MPL-2.0](https://img.shields.io/badge/License-MPL--2.0-brightgreen.svg)](LICENSE)

**溯澜 NDR**（流量分析追踪威胁检测系统，Network Detection & Response）以旁路镜像方式接入核心交换或边界链路，围绕「**采集 → 解析 → 检测 → 关联 → 响应 → 运营**」构建闭环：全流量采集与协议解析、IDS/AV/行为异常/流量异常/IOC 情报/沙箱静态分析多引擎检测、事件与攻击链关联、全流量回溯与 PCAP 取证、响应处置、资产与日志融合、AI 研判、通知播报与分布式探针。

单机一体化架构，默认无需 Redis、Celery、Elasticsearch 等外部组件；支持 openEuler 24.03 LTS（x86_64 / aarch64）一键部署与离线运行。

## 目录

- [核心能力](#核心能力)
- [界面预览](#界面预览)
- [系统架构](#系统架构)
- [快速开始](#快速开始)
- [文档](#文档)
- [仓库与发布](#仓库与发布)
- [安全边界与合规](#安全边界与合规)
- [许可](#许可)

## 核心能力

| 模块 | 能力说明 |
|---|---|
| 态势大屏 | 态势总览、网络拓扑、地理态势、攻击链四块 1920×1080 大屏，四套主题与对比度校验；拓扑、地球与攻击链为可交互 3D 透视场景 |
| 总览控制台 | KPI、趋势、严重级分布、Top 攻击源/告警类型、系统健康与最近 60 秒实时状态 |
| 采集与解析 | 采集任务（live / replay / demo）、网口选择、PCAP 库、Flow / DNS / TLS / 还原文件检索 |
| 多引擎检测 | IDS 规则、AV 特征、行为/流量异常、IOC 匹配、沙箱静态分析；规则管理、命中统计、特征库升级与回滚 |
| 告警与事件 | 告警列表与证据、MITRE ATT&CK 映射、确认/处置/关闭/误报、关联规则、事件工作台与攻击链重建 |
| 全流量回溯与取证 | 跨 Flow、DNS、TLS、文件、日志、告警、IOC 联合检索；按 flow/alert/incident/时间窗 + BPF 切片导出 PCAP |
| 资产与情报 | 资产台账、导入导出、被动发现候选确认、风险评分；IOC 库、情报源订阅、威胁情报查询、沙箱静态分析 |
| AI 研判 | OpenAI 兼容远程服务商与本地降级引擎；告警/事件/文件/IOC 研判、响应建议、AI 助手与日报/周报 |
| 响应处置 | 国产防火墙与通用 REST/Webhook/SSH CLI/NETCONF 预设；11 家能力矩阵、策略、审批、执行、重试、补偿回滚与审计（默认模拟，真实设备验证边界见下） |
| 通知播报 | 企业微信、飞书、钉钉、Webhook、邮件；路由、静默时段、限流去重、重试；默认浏览器本地语音，可选 OpenAI 兼容/Azure 外部 TTS（API Key 仅写不回显） |
| 日志接入 | Syslog UDP/TCP（5514）、HTTP 批量写入、文件回放；RFC3164 / RFC5424 / CEF / LEEF / JSON / key=value 归一化 |
| 分布式探针 | 注册令牌、心跳与配置下发、批次幂等入库、离线队列断网续传、PCAP 上传、独立探针包与一键安装器 |
| 系统管理 | 用户与角色（RBAC）、API 令牌（Scope）、审计日志、系统设置、GeoIP 国家与城市参考数据、HTTPS 证书/PFX 导入校验与重启提示、主机监控、网络配置、系统内离线升级 |
| 认证与安全 | 首登强制改密、图形验证码、TOTP 两步验证、JWT 刷新轮换与重放吊销、写操作审计 |

## 界面预览

> 截图取自验证环境，部分页面为演示/合成数据，仅用于功能展示。

| 登录界面 | 总览控制台（实时状态） |
|---|---|
| ![登录界面](docs/assets/screenshots/login.png) | ![总览控制台](docs/assets/screenshots/dashboard.png) |
| 登录界面：首登改密、图形验证码与 TOTP 两步验证 | 总览控制台：KPI、采集与实时通道状态、告警与事件趋势 |
| **态势总览大屏（实时）** | **AI 研判助手** |
| ![态势总览大屏](docs/assets/screenshots/screen-overview.png) | ![AI 研判助手](docs/assets/screenshots/ai-assistant.png) |
| 态势总览大屏：1920×1080 实时态势，流量、告警与事件一屏总览 | AI 研判助手：OpenAI 兼容服务商与本地降级引擎 |
| **IOC 情报源订阅** | **系统内离线升级** |
| ![IOC 情报源订阅](docs/assets/screenshots/ioc-feeds.png) | ![系统内离线升级](docs/assets/screenshots/system-upgrade.png) |
| IOC 情报源订阅：内置源与自定义源、定时同步与入库 IOC | 系统内离线升级：ZIP 上传、SHA-256 校验、二次确认与失败回滚 |

## 系统架构

```text
镜像流量 ──► 探针/本地采集（AF_PACKET / replay / demo）──► 协议解析（Flow/DNS/TLS/HTTP 文件还原/PCAP）
                                                                  │
                                                                  ▼
                     多引擎检测（IDS/AV/行为异常/流量异常/IOC/沙箱静态）──► 告警 ──► 关联规则/事件/攻击链
                                                                  │                              │
                                                                  ▼                              ▼
     运营控制台 / 态势大屏 ◄── HTTPS REST + WebSocket ── 中心（FastAPI + PostgreSQL 16/TimescaleDB + 进程内事件总线/独立事件工作进程）
                                                                  │
                      响应处置（模拟/live 审批回滚）· 通知播报 · AI 研判（远程/本地降级）· 特征库与 GeoIP 升级
```

- **中心节点**：Python 3.11、FastAPI、SQLAlchemy 2、Pydantic v2、PostgreSQL 16 + TimescaleDB（`flows/dns_records/tls_sessions/log_entries` 超表）；React 18 + TypeScript + Vite + Tailwind CSS + ECharts 控制台，构建产物由后端在 9443 端口同源托管；
- **接口**：统一 `/api/v1`，短期 Access JWT（15 分钟）+ 旋转 Refresh Token，或带 Scope 的 API Token；WebSocket 使用一次性票据鉴权；
- **分布式探针**：运行在边缘主机，主动出站连接中心 9443（HTTPS/WSS）；离线期间本地 SQLite 队列持续缓存采集结果，恢复后按批次幂等补传；
- **存储**：中心节点业务数据存储于 PostgreSQL 16 + TimescaleDB，PCAP、日志、GeoIP 等文件位于 `<data_dir>`；探针离线队列使用本地 SQLite。

## 快速开始

### 1. 获取发布包

离线发布包与 `SHA256SUMS` 统一发布在 Releases 页面（仓库不提交大体积 ZIP）：

- **Gitee Releases（主发布源，国内推荐）**：<https://gitee.com/mq5ip/sulan-ndr/releases>
- **GitHub Releases**：<https://github.com/mq5ip/sulan-ndr/releases>

发布物包含：中心节点 x86_64 / aarch64 离线包、合并离线包 `offline-all`、独立探针 x86_64 / aarch64 包，以及 `SHA256SUMS`。请先校验 SHA-256，再按[部署说明](docs/DEPLOYMENT.md)安装。

正式 Release 共 8 个资产：上述 5 个 ZIP、`SHA256SUMS`、在线升级清单 `update-manifest.json` 及其 Ed25519 分离签名 `update-manifest.json.sig`。当前源码版本为 `2.0.0`；各资产的构建号与校验值以 Releases 页面、随包 `RELEASE.json` 与 `SHA256SUMS` 为准。受信发布公钥位于 `backend/app/domains/system/trusted_release_key.pub`（指纹 `aa75f922c3f782dc8bccb7b4bbc1562b8780c282ef53d99e9c22c08840d89879`）。在线升级清单的正式签名与 Release 上传由维护者在本机使用发布私钥完成，仓库不包含私钥；在签名清单发布前，在线升级保持 fail-closed。

```bash
# 以合并离线包为例（版本号与校验值以 Releases 页面为准）
sha256sum -c SHA256SUMS 2>/dev/null | grep -E 'sulan-(ndr|probe)-'
python3 -m zipfile -e sulan-ndr-<版本>-offline-all.zip .
cd sulan-ndr-<版本>
sudo bash install.sh install --bundle sulan-ndr-<版本>-offline-all.zip --offline --yes
```

安装后访问 `https://<管理IP>:9443/`；初始管理员口令随机生成并保存在权限 600 的 `ndr.env`（或 `<data_dir>/initial_admin_password.txt`），**首次登录强制改密**，无固定默认口令。

### 2. 从源码本地运行（开发 / 演示）

环境要求：Python 3.11（推荐；其他 3.x 版本可能遇到依赖兼容问题）、Node.js 20+；中心节点需可用 PostgreSQL 16+（含 TimescaleDB 扩展，详见 `docs/POSTGRESQL_DEPLOYMENT.md`）。

```bash
cd backend
python -m venv .venv
# Linux/macOS: source .venv/bin/activate ；Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000

# 另开终端：前端开发服务
cd frontend
npm ci
npm run dev
```

中心节点的接口契约见 [docs/API.md](docs/API.md)，部署与升级步骤见 [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)，运维与排障见 [docs/OPERATIONS.md](docs/OPERATIONS.md)。

## 文档

| 文档 | 说明 |
|---|---|
| [部署说明](docs/DEPLOYMENT.md) | 环境要求、发布包校验、离线/在线部署、探针部署、备份与卸载 |
| [运维手册](docs/OPERATIONS.md) | 服务启停、监控、备份恢复、升级回滚与排障 |
| [架构设计](docs/ARCHITECTURE.md) | 系统分层、模块边界、数据流与关键设计 |
| [API 契约](docs/API.md) | 认证、统一响应约定、接口索引与 WebSocket 协议 |
| [发布清单签名与上传](docs/RELEASE_SIGNING.md) | Ed25519 清单签名、验签、Release 资产与发布流程 |
| [验证记录](docs/DEPLOYMENT_VERIFICATION.md)、[QA 报告](docs/QA_REPORT.md)、[UI QA](docs/UI_QA.md) | 实测结果、已知边界与匿名化示例主机信息 |
| [安全审计](docs/SECURITY_REPORT.md)、[安全审计记录](docs/SECURITY_AUDIT.md)、[发布安全扫描](docs/RELEASE_SECURITY_CHECK.md) | 安全整改、加固项与发布包敏感扫描记录 |
| [环境审计](docs/ENV_AUDIT.md)、[性能基准](docs/BENCHMARK.md)、[设计系统](docs/DESIGN_SYSTEM.md) | 部署环境核对、性能与界面设计说明 |

## 仓库与发布

| 平台 | 仓库 | Releases |
|---|---|---|
| Gitee（主发布源） | <https://gitee.com/mq5ip/sulan-ndr> | <https://gitee.com/mq5ip/sulan-ndr/releases> |
| GitHub（镜像） | <https://github.com/mq5ip/sulan-ndr> | <https://github.com/mq5ip/sulan-ndr/releases> |

- **官网 / 落地页（LP）**：<https://www.iop-plat.cn/>（综合运维管理平台，非 NDR 升级源，仅作展示与引流）
- **版本号**：`VERSION`（当前 2.0.0）；发布包中 `RELEASE.json` 记录构建号、edition 与许可。
- **v2.0.0 主要改进（大版本）**：中心节点存储切换为 PostgreSQL 16 + TimescaleDB（`flows/dns_records/tls_sessions/log_entries` 超表；原生部署/升级支持官方源准备、复用预装 PG≥16 与完整本地包目录）；新增带 Ed25519 验签的在线升级与系统升级页；针对真机约 100k pps 镜像接口与 71M flows 大库的 T5 验收失败完成 r15 数据面修复：独立事件处理子进程与异步应用识别注解落库、IDS contains 合并正则桶、应用指纹倒排索引、实时写端组提交（默认 64）与队列高/低水位背压、pcap 配额/保留批量删除、启动快照预热与慢刷新保护、`/health` 与 writer 加性诊断字段。真机热补丁 522s 配对验收 T5-01/02/04 PASS（event_bus dropped=0、writer shed_chunks=0、同进程不重启），T5-03 功能矩阵 80/80 通过（原始探针固定 2s 容差/导航 abort 的 50 FAIL 已逐项披露）；本机后端全量 QA 结果见 Releases 发布说明。**边界**：真机证据为对 r14 release 目录的源码热补丁验收，不是 2.0.0 签名离线包的 `install.sh upgrade` 覆盖升级；主机历史 pcap 被告警引用导致配额无法释放空间，过载时内核 socket 层丢弃不计入应用层计数丢失；真实防火墙设备 0/11（仅协议级）、动态沙箱默认开启未交付（默认仍 local_static，remote_api 仅元数据）、探针仅 WSL2 等价 Linux 验证（离线窗口 5/6 成流）、导入证书后的独立监听进程重启握手、生产 SSL 解密及真实 TTS 供应商或物理发声未验证等既有边界仍适用。详见 Releases 发布说明及 docs/PERFORMANCE.md、docs/DEPLOYMENT.md、docs/OPERATIONS.md。
- **在线升级**：Gitee Releases 作为中心升级源，支持内置升级源检查、Ed25519 签名校验、管理员确认与失败回滚；管理员也可在控制台「系统升级」页上传离线 ZIP 完成系统内升级（SHA-256 校验 + 二次确认 + 失败自动回滚）。受信公钥位于 `backend/app/domains/system/trusted_release_key.pub`；签名缺失或无效时在线升级按 fail-closed 拒绝（页面显示不可用），离线升级不受影响。签名、密钥托管与发布步骤见 [docs/RELEASE_SIGNING.md](docs/RELEASE_SIGNING.md)。
- **本仓库结构**：

```text
backend/     中心节点与探针后端（FastAPI、检测引擎、业务域与测试）
frontend/    React + TypeScript 控制台（Vite、Tailwind CSS、ECharts）
deploy/      部署脚本、wheelhouse 离线依赖、Docker 资源、证书模板与探针部署资源
scripts/     构建、发布清单、签名/验签、Release 上传与敏感扫描脚本
docs/        架构、API、部署、运维、验证与安全文档
install.sh   安装 / 升级 / 备份 / 卸载入口
VERSION      版本文本
LICENSE      MPL-2.0 完整许可原文
```

## 安全边界与合规

- **响应默认模拟**：防火墙/主机处置默认 `mode=simulated`、`executed=false`；真实 `live` 执行需同时满足环境变量开关、系统设置、设备 live 模式、管理员审批与审计，且内置受保护目标拒绝处置；AI 建议永不自动执行；
- **出站防护**：通知、AI 服务商、情报源、响应设备、升级源、GeoIP 下载统一经过 SSRF 守卫，默认拒绝私网/回环/链路本地/云元数据地址，特定场景需管理员显式开启；
- **沙箱只做静态分析/模拟**，不执行恶意样本；系统不提供主动扫描、漏洞利用、口令爆破或串接阻断；
- **能力诚实标注**：非 Linux 或缺少权限时的特权操作、AI 远程模型不可用、探针无法抓包等场景均显式降级并在 UI 标注，不伪造成功；
- **凭据与数据**：仓库不包含数据库、密钥、证书私钥、用户数据、日志或真实主机配置；文档中的主机地址均为 RFC 5737 示例地址；
- **未验证边界**：真实 Docker 守护进程构建/运行、真实 aarch64 硬件、真实第三方 IM/SMTP/远程 AI/防火墙 live 外联、公网 GeoIP 升级源等已知边界详见 [docs/QA_REPORT.md](docs/QA_REPORT.md) 与 [docs/DEPLOYMENT_VERIFICATION.md](docs/DEPLOYMENT_VERIFICATION.md)。

## 许可

本项目以 **Mozilla Public License Version 2.0（MPL-2.0）** 发布。完整英文许可原文见 [LICENSE](LICENSE)；每个正式发布 ZIP（中心 x86_64 / aarch64 / offline-all，以及探针 x86_64 / aarch64）解压后的顶层目录均包含同一份 `LICENSE`，包内 `RELEASE.json` 标注 `"license": "MPL-2.0"`。许可协议官方说明：<https://www.mozilla.org/en-US/MPL/2.0/>。

---

<p align="center">溯澜 NDR · 以镜观流，以鉴断链 ｜ <a href="https://www.iop-plat.cn/">综合运维管理平台 IOP</a></p>
