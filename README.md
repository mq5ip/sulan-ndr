# 溯澜 NDR（Sulan NDR）

> **综合运维管理平台 · IOP** ｜ 官网：<https://www.iop-plat.cn/>
>
> **IOP 综合运维管理平台**统一纳管网络设备、主机、数据库、虚拟化、网站与机房，提供拓扑、大屏、3D 机柜、AI 智能体、巡检、堡垒机与工单闭环，支持私有化部署。溯澜 NDR 是我们在网络安全可观测方向的开源实践；如需了解平台能力、预约演示或获取商业支持，请访问 [https://www.iop-plat.cn/](https://www.iop-plat.cn/)。

[![License: MPL-2.0](https://img.shields.io/badge/License-MPL--2.0-brightgreen.svg)](LICENSE)
[![CI](https://github.com/zhangxian12191219-commits/sulan-ndr/actions/workflows/ci.yml/badge.svg)](https://github.com/zhangxian12191219-commits/sulan-ndr/actions/workflows/ci.yml)

**溯澜 NDR**（流量分析追踪威胁检测系统，Network Detection & Response）以旁路镜像方式接入核心交换或边界链路，围绕「**采集 → 解析 → 检测 → 关联 → 响应 → 运营**」构建闭环：全流量采集与协议解析、IDS/AV/行为异常/流量异常/IOC 情报/沙箱静态分析多引擎检测、事件与攻击链关联、全流量回溯与 PCAP 取证、响应处置、资产与日志融合、AI 研判、通知播报与分布式探针。

单机一体化架构，默认无需 Redis、Celery、Elasticsearch 等外部组件；支持 openEuler 24.03 LTS（x86_64 / aarch64）一键部署与离线运行。

## 目录

- [核心能力](#核心能力)
- [界面截图](#界面截图)
- [系统架构](#系统架构)
- [快速开始](#快速开始)
- [手册与文档](#手册与文档)
- [仓库与发布](#仓库与发布)
- [安全边界与合规](#安全边界与合规)
- [贡献与许可](#贡献与许可)

## 核心能力

| 模块 | 能力说明 |
|---|---|
| 态势大屏 | 态势总览、网络拓扑、地理态势、攻击链四块 1920×1080 大屏，四套主题，实时统计推送 |
| 总览控制台 | KPI、趋势、严重级分布、Top 攻击源/告警类型、系统健康与最近 60 秒实时状态 |
| 采集与解析 | 采集任务（live / replay / demo）、网口选择、PCAP 库、Flow / DNS / TLS / 还原文件检索 |
| 多引擎检测 | IDS 规则、AV 特征、行为/流量异常、IOC 匹配、沙箱静态分析；规则管理、命中统计、特征库升级与回滚 |
| 告警与事件 | 告警列表与证据、MITRE ATT&CK 映射、确认/处置/关闭/误报、关联规则、事件工作台与攻击链重建 |
| 全流量回溯与取证 | 跨 Flow、DNS、TLS、文件、日志、告警、IOC 联合检索；按 flow/alert/incident/时间窗 + BPF 切片导出 PCAP |
| 资产与情报 | 资产台账、导入导出、被动发现候选确认、风险评分；IOC 库、情报源订阅、威胁情报查询、沙箱静态分析 |
| AI 研判 | OpenAI 兼容远程服务商与本地降级引擎；告警/事件/文件/IOC 研判、响应建议、AI 助手与日报/周报 |
| 响应处置 | 国产防火墙与通用 REST/Webhook/SSH CLI 预设；策略、审批、执行、重试、回滚与动作日志 |
| 通知播报 | 企业微信、飞书、钉钉、Webhook、邮件；路由、静默时段、限流去重、重试与浏览器本地语音播报 |
| 日志接入 | Syslog UDP/TCP（5514）、HTTP 批量写入、文件回放；RFC3164 / RFC5424 / CEF / LEEF / JSON / key=value 归一化 |
| 分布式探针 | 注册令牌、心跳与配置下发、批次幂等入库、离线队列断网续传、PCAP 上传、独立探针包与一键安装器 |
| 系统管理 | 用户与角色（RBAC）、API 令牌（Scope）、审计日志、系统设置、GeoIP 库、主机监控、网络配置、系统内离线升级 |
| 认证与安全 | 首登强制改密、图形验证码、TOTP 两步验证、JWT 刷新轮换与重放吊销、写操作审计 |

## 界面截图

下图为演示数据环境截图（演示模式下界面会显式标注「演示模式 / 演示数据」）。

**登录**

![登录](manuals/assets/screenshots/login.png)

**控制台总览**

![控制台总览](manuals/assets/screenshots/dashboard.png)

**态势大屏 · 态势总览**

![态势大屏](manuals/assets/screenshots/screen-overview.png)

**AI 助手（未配置外部模型时本地降级引擎）**

![AI 助手](manuals/assets/screenshots/ai-assistant.png)

**IOC 订阅源**

![IOC 订阅源](manuals/assets/screenshots/ioc-feeds.png)

**系统升级（管理端离线包上传、SHA-256 校验、二次确认与失败回滚）**

![系统升级](manuals/assets/screenshots/system-upgrade.png)

## 系统架构

```text
镜像流量 ──► 探针/本地采集（AF_PACKET / replay / demo）──► 协议解析（Flow/DNS/TLS/HTTP 文件还原/PCAP）
                                                                  │
                                                                  ▼
                     多引擎检测（IDS/AV/行为异常/流量异常/IOC/沙箱静态）──► 告警 ──► 关联规则/事件/攻击链
                                                                  │                              │
                                                                  ▼                              ▼
     运营控制台 / 态势大屏 ◄── HTTPS REST + WebSocket ── 中心（FastAPI + SQLite WAL + 进程内事件总线/调度器）
                                                                  │
                      响应处置（模拟/live 审批回滚）· 通知播报 · AI 研判（远程/本地降级）· 特征库与 GeoIP 升级
```

- **中心节点**：Python 3.11、FastAPI、SQLAlchemy 2、Pydantic v2、SQLite WAL；React 18 + TypeScript + Vite + Tailwind CSS + ECharts 控制台，构建产物由后端在 9443 端口同源托管；
- **接口**：统一 `/api/v1`，短期 Access JWT（15 分钟）+ 旋转 Refresh Token，或带 Scope 的 API Token；WebSocket 使用一次性票据鉴权；
- **分布式探针**：运行在边缘主机，主动出站连接中心 9443（HTTPS/WSS）；离线期间本地 SQLite 队列持续缓存采集结果，恢复后按批次幂等补传；
- **存储**：`<data_dir>/ndr.db`、PCAP、日志、GeoIP、队列与审计等，全部本地文件化，便于备份与离线迁移。

## 快速开始

### 1. 获取发布包

离线发布包与 `SHA256SUMS` 统一发布在 Releases 页面（仓库不提交大体积 ZIP）：

- **Gitee Releases（主发布源，国内推荐）**：<https://gitee.com/Mr_Zhang1023/sulan-ndr/releases>
- **GitHub Releases**：<https://github.com/zhangxian12191219-commits/sulan-ndr/releases>

发布物包含：中心节点 x86_64 / aarch64 离线包、合并离线包 `offline-all`、独立探针 x86_64 / aarch64 包，以及 `SHA256SUMS`。请先校验 SHA-256，再按[安装部署手册](manuals/安装部署手册.md)安装。

```bash
# 以合并离线包为例（版本号与校验值以 Releases 页面为准）
sha256sum -c SHA256SUMS 2>/dev/null | grep -E 'sulan-(ndr|probe)-'
python3 -m zipfile -e sulan-ndr-<版本>-offline-all.zip .
cd sulan-ndr-<版本>
sudo bash install.sh install --bundle sulan-ndr-<版本>-offline-all.zip --offline --yes
```

安装后访问 `https://<管理IP>:9443/`；初始管理员口令随机生成并保存在权限 600 的 `ndr.env`（或 `<data_dir>/initial_admin_password.txt`），**首次登录强制改密**，无固定默认口令。

### 2. 从源码本地运行（开发 / 演示）

环境要求：Python 3.11（推荐；其他 3.x 版本可能遇到依赖兼容问题）、Node.js 20+。

```bash
cd src/backend
python -m venv .venv
# Linux/macOS: source .venv/bin/activate ；Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000

# 另开终端：前端开发服务
cd src/frontend
npm ci
npm run dev
```

详细步骤（Windows 演示、演示种子、全链路冒烟与测试）见 [`src/README.md`](src/README.md)。中心节点的接口契约见 [`src/docs/API.md`](src/docs/API.md) 与 [`manuals/API文档.md`](manuals/API文档.md)。

## 手册与文档

| 文档 | 说明 |
|---|---|
| [产品介绍](manuals/产品介绍.md) | 产品定位、核心价值、功能总览、架构、部署形态与安全边界 |
| [安装部署手册](manuals/安装部署手册.md) | 环境要求、发布包校验、离线/在线部署、探针部署、升级/回滚/备份/卸载与排障 |
| [操作手册](manuals/操作手册.md) | 控制台、大屏与各业务模块的日常操作流程 |
| [API 文档](manuals/API文档.md) | 认证、约定、接口索引与 WebSocket 协议 |
| [源码与开发运维说明](src/README.md) | 快速开始、功能矩阵、构建发布、测试与安全残余风险 |
| [架构设计](src/docs/ARCHITECTURE.md) ｜ [API 契约](src/docs/API.md) ｜ [部署说明](src/docs/DEPLOYMENT.md) ｜ [运维手册](src/docs/OPERATIONS.md) | 深度技术资料 |
| [验证记录](src/docs/DEPLOYMENT_VERIFICATION.md) ｜ [QA 报告](src/docs/QA_REPORT.md) ｜ [UI QA](src/docs/UI_QA.md) | 实测与未验证边界（含匿名化处理后的示例主机信息） |
| [安全审计](src/docs/SECURITY_REPORT.md) ｜ [发布安全扫描](src/docs/RELEASE_SECURITY_CHECK.md) | 安全整改与发布包敏感扫描记录 |

## 仓库与发布

| 平台 | 仓库 | Releases |
|---|---|---|
| Gitee（主发布源） | <https://gitee.com/Mr_Zhang1023/sulan-ndr> | <https://gitee.com/Mr_Zhang1023/sulan-ndr/releases> |
| GitHub（镜像与 CI） | <https://github.com/zhangxian12191219-commits/sulan-ndr> | <https://github.com/zhangxian12191219-commits/sulan-ndr/releases> |

- **官网 / 落地页（LP）**：<https://www.iop-plat.cn/>
- **版本号**：`src/VERSION`（当前 1.0.0）；发布包中 `RELEASE.json` 记录构建号、edition 与许可。
- **在线升级**：Gitee Releases 同时作为中心升级源，支持内置升级源检查、Ed25519 签名校验、管理员确认与失败回滚；管理员也可在控制台「系统升级」页上传离线 ZIP 完成系统内升级（SHA-256 校验 + 二次确认 + 失败自动回滚）。发布签名、密钥托管与发布步骤见 [`src/docs/RELEASE_SIGNING.md`](src/docs/RELEASE_SIGNING.md)。
- **CI**：GitHub Actions 执行后端 pytest、前端 `tsc --noEmit` / Vitest / build（见 [`.github/workflows/ci.yml`](.github/workflows/ci.yml)）；推送 `v*` 标签触发发布工作流 [`.github/workflows/release.yml`](.github/workflows/release.yml)（构建、签名、校验并发布到 Gitee/GitHub Releases；需配置签名密钥 Secret，未配置时只构建不发布并明确失败）。
- **双仓同步**：`origin` 指向 Gitee（主发布源），`github` 指向 GitHub（镜像与 CI），`origin` 已配置双 pushurl 可一次推送两仓；一键推送与校验脚本 `scripts/git-push-all.sh`，分支/标签策略与凭据要求见 [CONTRIBUTING.md](CONTRIBUTING.md) 第 7 节。
- **本仓库结构**：

```text
src/         完整可构建源码（backend / frontend / deploy / scripts / docs）
manuals/     中文交付手册与界面截图（assets/）
scripts/     开源敏感扫描脚本等仓库工具
releases/    SHA256SUMS 校验清单（大体积 ZIP 不入库，从 Releases 下载）
LICENSE      MPL-2.0 完整许可原文（与 src/LICENSE 一致）
```

## 安全边界与合规

- **响应默认模拟**：防火墙/主机处置默认 `mode=simulated`、`executed=false`；真实 `live` 执行需同时满足环境变量开关、系统设置、设备 live 模式、管理员审批与审计，且内置受保护目标拒绝处置；AI 建议永不自动执行；
- **出站防护**：通知、AI 服务商、情报源、响应设备、升级源、GeoIP 下载统一经过 SSRF 守卫，默认拒绝私网/回环/链路本地/云元数据地址，特定场景需管理员显式开启；
- **沙箱只做静态分析/模拟**，不执行恶意样本；系统不提供主动扫描、漏洞利用、口令爆破或串接阻断；
- **能力诚实标注**：非 Linux 或缺少权限时的特权操作、AI 远程模型不可用、探针无法抓包等场景均显式降级并在 UI 标注，不伪造成功；
- **凭据与数据**：仓库不包含数据库、密钥、证书私钥、用户数据、日志或真实主机配置；文档中的主机地址均为 RFC 5737 示例地址；
- **未验证边界**：真实 Docker 守护进程构建/运行、真实 aarch64 硬件、真实第三方 IM/SMTP/远程 AI/防火墙 live 外联、公网 GeoIP 升级源等已知边界详见 [`src/README.md`](src/README.md) 与 [`src/docs/QA_REPORT.md`](src/docs/QA_REPORT.md)。

安全漏洞请按 [SECURITY.md](SECURITY.md) 私下报告，勿在公开 Issue 中披露。发布前敏感扫描方法与结果见 [`docs/OPEN_SOURCE_SCAN_REPORT.md`](docs/OPEN_SOURCE_SCAN_REPORT.md)。

## 贡献与许可

- 欢迎提交 Issue 与 Pull Request，参与前请阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [行为准则](CODE_OF_CONDUCT.md)。
- 本项目以 **Mozilla Public License Version 2.0（MPL-2.0）** 发布。完整英文许可原文见 [`LICENSE`](LICENSE) 与 [`src/LICENSE`](src/LICENSE)（内容一致）；每个正式发布 ZIP（中心 x86_64 / aarch64 / offline-all，以及探针 x86_64 / aarch64）解压后的顶层目录均包含同一份 `LICENSE`，包内 `RELEASE.json` 标注 `"license": "MPL-2.0"`。许可协议官方说明：<https://www.mozilla.org/en-US/MPL/2.0/>。
- 第三方组件、数据与商标归属说明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

---

<p align="center">溯澜 NDR · 以镜观流，以鉴断链 ｜ <a href="https://www.iop-plat.cn/">综合运维管理平台 IOP</a></p>
