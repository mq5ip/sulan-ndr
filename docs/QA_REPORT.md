# 溯澜 NDR v1.0.0 全链路验收与质量报告（T20 基线，含 T72/T75/T66/T64/T65/T55 发布补充记录）

> 版本：1.0.0 ｜ 验收日期：2026-12-15（Asia/Shanghai）｜ 验收人：architect（T20）
> 配套文档：`docs/SECURITY_REPORT.md`（T32 安全整改）、`docs/SECURITY_AUDIT.md`（T30）、`docs/CODE_REVIEW.md`（T31）、`docs/SMOKE.md`（后端全链路冒烟）、`docs/DEPLOYMENT.md`（部署）、`docs/UI_QA.md`（前端走查）

## 1. 验收范围与环境

本报告记录 T20 验收：在 T32 安全整改与 T18 集成收口之后，独立复核（1）安全门禁是否真实生效，（2）前后端测试与后端全链路冒烟是否通过，（3）一键部署离线安装脚本在隔离模拟环境中的 14 个验证段落是否通过，（4）发布前仍存在的边界与待办。**只把本轮实测的结果写成"通过"**；未执行或环境不可达的项目单列为"未验证边界"。

### 1.1 环境

| 项目 | 值 |
| --- | --- |
| 工作目录 | `D:\流量分析追踪威胁检测系统开发`（无 `.git` 仓库，变更以文件清单对账） |
| 操作系统 | Windows（MSYS/Git Bash 用于部署脚本隔离模拟；**非**真实 openEuler/Linux） |
| Python | python（3.14） |
| Node / 前端 | 已安装 Node；Vitest 15 文件 / 123 用例 |
| 浏览器走查 | 内置浏览器直连生产模式 uvicorn `127.0.0.1:18920`（临时数据目录，验收后销毁） |
| 部署脚本验证 | `deploy/tests/verify_deploy.sh` + mockbin（模拟 systemctl/dnf/openssl/useradd/chown/curl/venv pip/ln + mock 健康服务）与临时 sysroot |
| 外部依赖 | 无外网、无 Docker 守护进程、无真实 Linux 特权、无真实防火墙/IM/SMTP/远程 AI（均按模拟/降级路径验证，未伪造成功） |

### 1.2 结果总览

| 验收项 | 结果 | 证据 |
| --- | --- | --- |
| F-01 初始管理员口令端到端 | **通过** 19/19 | 第 3.1 节 |
| 初始口令回归测试 | **通过** 2 passed | `tests/integration/test_initial_password.py` |
| 生产模式 HTTP 安全头/文档/SSRF/WS 票据 | **通过** 31/31 | 第 3.2 节 |
| 浏览器安全走查（登录→改密→WS→页面） | **通过**（4 项观察见 3.3） | 第 3.3 节 |
| 安全回归套件 `tests/security` | **通过** 57 passed | 第 3.4 节 |
| 后端全链路冒烟 `scripts/smoke_backend.py` | **通过**（**T72 实测** 88 passed / 0 failed / 88 checks，32.8s，退出码 0；T55 历史 36.0s） | 第 4.1 节、§17 |
| 前端类型检查/单测/构建 | **通过**（**T72 实测**：tsc 0 错误、Vitest **63 文件 / 497 用例通过**（无 skip/xfail）、`npm run build` 成功（2675 modules，`index-CUAAQQPE.js` 1,942,256 B、`index-Dnmq5ZNP.css` 94,777 B）；T64/T65 历史 47 文件 390 用例；T55 历史 46/384；T44 历史 23/223；T20 历史 15/123） | 第 4.2 节、§17 |
| 后端全量 pytest | **通过**（**T72 实测**：**1023 passed, 31 deselected, 3 warnings in 891.05s**，退出码 0；0 failed / 0 error / 0 skipped；31 deselected 为 `tests/domains/conftest.py` 对 `tests/domains/test_distributed.py` wrapper 与 `tests/distributed` 规范项的收集期去重，同一测试只执行一次，不是 skip；3 warnings 为既有 `logs/parser.py:905` SyntaxWarning、DupLication 等。T75 定向 136 passed；T64/T55 历史 957 passed；T44 历史 861；T20 历史 720） | 第 4.3 节、§17 |
| openEuler 部署脚本与安装器验证 | **通过（T72 最新，本地+冻结树）**：最终构建 **`1.0.0.20261216033959.nogit`**（release edition + 环境门控 + 内置源 + T74/T75/T76 系统内离线升级 + T72 实机修复）；对最终 `releases/sulan-ndr-1.0.0-offline-all.zip` 解压冻结树运行 `verify_deploy.sh` **19 段（1–18 + 2b）PASS=680 / FAIL=0**（退出码 0；第 18 节含 helper 自测 115 项与 UMask/umask 077 权限回归）；`verify_probe_install.sh` 对最终探针 ZIP **PASS=150 / FAIL=0**；`verify_wheelhouse.py --lock` PASS（双架构各 36 wheel：30 pure+6 native）；历史：T75 PASS=661、T66 PASS=493、T64 PASS=418、T55 PASS=387、T43 PASS=336；详见 `docs/DEPLOYMENT_VERIFICATION.md` T72 节 | 第 5 节、§17 |
| 真实 openEuler / Docker / aarch64 实机 | **已在新正式主机 `203.0.113.10`（`198.51.100.20`，openEuler 24.03 LTS-SP4 x86_64）完成真实验收**：从旧 release `1.0.0-20261215140854` 升级到 T72 最终构建；systemd active/enabled、health/ready/version（build、`Sulan NDR`、edition=release）、`doctor` PASS=22/WARN=0/FAIL=0、HTTPS 9443 证书/安全头/文档 404、firewalld 放通 9443/tcp 与 5514/udp,tcp、管理员摘要与 `must_change_password=0` 不变、采集口 `enp2s0f1` live 收包、WebSocket 正常；管理员通过控制台 `/system/upgrade` 真实上传正式离线 ZIP 完成系统内离线升级（queued→validating→upgrading→restarting→succeeded、重启恢复、备份/审计）；UI E2E 38 项检查通过、42 张 `output/capture/t72-*.png`；ET Open 真实公网升级/回滚；旧实验主机 `192.0.2.138` 已取消不再使用。**未验证**：真实 Docker 守护进程、aarch64 真机、多探针并发/断网续传、真实第三方 IM/SMTP/防火墙 live/远程 AI、公网在线 pip 与 GeoIP 下载、全页面逐项 CRUD | §17、历史 §16/§13 |
| 发布包/README | **通过（T72 最新发布收口）**：仓库根 `releases/` 五份 ZIP（中心 x86_64/aarch64/offline-all + 独立探针 x86_64/aarch64）与 `SHA256SUMS`；T72 构建 **`1.0.0.20261216033959.nogit`**；五 ZIP 顶层含 MPL-2.0 `LICENSE`（16,726 字节/373 行/SHA-256 `fab3dd6b…638e85`）与 `RELEASE.json license=MPL-2.0`、`edition=release`；中心/探针包已剥离 `seeds`、`demo_pcap.py`、`scripts/seed_demo.py`、`scripts/smoke_backend.py` 并断言；发布敏感扫描 10 标签全部 `PASS`、`violations=0`、`extra_literal_hits=0`（中心 files=319、探针 233、offline-all 825 archives 2/3；`docs/RELEASE_SECURITY_CHECK.md`）；`shasum -c` 全 OK、零 pyc、零旧品牌；文档/手册同步（根 README、src/README、四本 manuals、DEPLOYMENT/DEPLOYMENT_VERIFICATION/OPERATIONS/QA_REPORT/UI_QA/RELEASE_SECURITY_CHECK/CONTRACT_CHANGES、API/modules/distributed） | §17 |

**发布建议（T72 最新，本地门禁 + 新主机实机验收）**：构建 **`1.0.0.20261216033959.nogit`**，五 ZIP + `SHA256SUMS` 已重建并校验；本地 `verify_deploy.sh` **19 段 PASS=680**、`verify_probe_install.sh` **150**、后端全量 **1023 passed（31 重复 wrapper 去重）**、smoke **88/88**、前端 **tsc 0 / Vitest 63 文件 497 / build ok**；新正式主机 `203.0.113.10` 完成真实升级、系统内离线升级、新功能/门控/内置源/release 隐藏演示/UI E2E 与清理；未验证边界见第 17 节与 `docs/DEPLOYMENT_VERIFICATION.md` 第 8 节。

---

## 2. 安全整改背景（T30/T31 → T32）

- T30 动态安全审计：`docs/SECURITY_AUDIT.md`（F-01..F-17）；T31 静态代码审查：`docs/CODE_REVIEW.md`（S-01..S-12、Q-01..Q-10）。
- T32 合并去重整改与逐项复测结果：`docs/SECURITY_REPORT.md`（39 条发现：Critical/High 全修，Medium 按原则修复并记录残余风险与决策点，未 skip/xfail/删除断言）。
- 本轮 T20 不重复 T32 的逐项修复说明，只对最关键门禁做**独立的端到端复测**，确认源码修复在真实生产配置下生效。

---

## 3. 安全门禁验收（新鲜证据）

### 3.1 初始管理员口令（F-01 / F-15 / S-09）

T32 已取消固定默认口令 `<旧默认口令>`：未设置 `NDR_INITIAL_ADMIN_PASSWORD` 时生成随机强口令写入 `<data_dir>/initial_admin_password.txt`（POSIX 0600），日志只打印文件路径；环境变量注入时不生成文件；首登强制改密，改密成功后删除口令文件。

本轮端到端脚本（`%TEMP%\ndr_t20_f01.py`，验收后删除）**19/19 PASS**，覆盖两种模式：

| 场景 | 验证点 | 结果 |
| --- | --- | --- |
| 无环境变量 | 启动后生成 `data/initial_admin_password.txt`（实测 28 字符随机口令，非固定口令） | PASS |
| 无环境变量 | 旧固定口令 `<旧默认口令>` 登录返回 401 | PASS |
| 无环境变量 | 随机口令登录 200 且 `must_change_password=true` | PASS |
| 无环境变量 | 改密前访问 `/api/v1/users` 返回 403 `details.reason=password_change_required` | PASS |
| 无环境变量 | 改密成功后口令文件被删除，重新登录 `must_change_password=false` | PASS |
| 无环境变量 | 启动/登录日志不包含口令明文 | PASS |
| 有 `NDR_INITIAL_ADMIN_PASSWORD` | 不生成随机口令文件；环境变量口令登录 200 且强制改密 | PASS |

已知平台边界：Windows 上 `chmod 0600` 不生效（实测文件权限 0o666）；POSIX 下 0600 由 `backend/app/core/bootstrap.py:53-56` 保证，并由 `test_initial_password.py` 的 POSIX 分支断言（Windows 跳过 mode 断言）。部署到 Linux 后应在实机复核 `stat -c %a data/initial_admin_password.txt == 600`。

新增回归测试 `backend/tests/integration/test_initial_password.py`（子进程隔离环境变量 + TestClient，真实走启动→登录→改密流程）：

    test_generated_initial_password_file_flow                          PASSED
    test_env_initial_password_no_generated_file_and_force_change       PASSED
    2 passed in 8.86s（EXIT=0）

> 备注：`scripts/smoke_backend.py` 与 `scripts/seed_demo.py` 在临时数据目录中使用测试专用环境变量口令，不依赖生成文件，且不打印口令。

### 3.2 生产模式 HTTP 安全验收（31/31 PASS）

以 `NDR_ENV=production`、`NDR_DEMO_MODE=false`、`NDR_SEED_DEMO=false` 启动 uvicorn（临时数据目录、127.0.0.1），脚本 `%TEMP%\ndr_t20_http.py`（验收后删除）**31/31 PASS**：

| 类别 | 复测内容 | 结果 |
| --- | --- | --- |
| 文档暴露（F-13） | `/docs`、`/redoc` 仅返回 SPA HTML，不是 Swagger/ReDoc；`/api/v1/openapi.json` 返回 404 JSON 错误体；`/openapi.json` 为 SPA HTML 且不含 schema | PASS |
| 响应头（F-14/S-10） | `Content-Security-Policy` 含 `default-src 'self'`、`object-src 'none'`、`frame-ancestors 'none'`；`X-Content-Type-Options: nosniff`；`X-Frame-Options: DENY`；`Referrer-Policy: no-referrer`；`Permissions-Policy` | PASS |
| HSTS | 纯 HTTP 响应不带 HSTS；带 `X-Forwarded-Proto: https` 时 `Strict-Transport-Security: max-age=31536000; includeSubDomains` | PASS |
| 登录/改密 | 环境变量口令登录成功并强制改密；旧固定口令 401 | PASS |
| WS 票据（F-03/F-08） | `POST /api/v1/auth/ws-ticket` 返回 201、票据前缀 `wst_`、TTL 30s | PASS |
| SSRF（F-02/S-07/S-08） | 通知渠道 webhook `http://127.1`、`http://2130706433`、`http://127.0.0.1.nip.io`、`http://0x7f000001`、`http://[::ffff:127.0.0.1]`、`http://169.254.169.254`、`http://10.0.0.5:8080` 全部 422 `details.reason=ssrf_blocked` | PASS |
| SSRF（AI） | AI Provider `http://127.1/v1` 422；即使 `allow_local=true` 搭配私网 `http://10.1.2.3/v1` 仍 422 | PASS |
| SSRF（intel） | Intel generic provider `http://127.1` 422 | PASS |
| 合法公网 | `https://hooks.example.com/hook` 创建通知渠道 201 | PASS |

### 3.3 浏览器安全走查

生产模式 uvicorn `127.0.0.1:18920`（独立临时数据目录，`NDR_ENV=production`、`NDR_DEMO_MODE=false`、`NDR_SEED_DEMO=false`、`NDR_INITIAL_ADMIN_PASSWORD=<隔离测试口令>`）下，用内置浏览器实际执行：

1. **登录 → 强制改密**：`admin / <隔离测试口令>` 登录后自动跳转 `/change-password`；改密为新口令后自动回 `/login`，新口令登录成功，手动导航 `/dashboard` 正常渲染（title「总览 · 溯澜 NDR」，侧栏与正文完整）。
2. **令牌存储观察（F-09/S-10 残余风险确认）**：`localStorage` 存在键 `tj.auth.tokens`（JSON 含 `accessToken`、`refreshToken`、`mustChangePassword`）与 `tj.login.username`；`document.cookie` 为空。这证实 T32 报告中"localStorage 存储令牌"的残余风险仍然存在（已由严格 CSP/HSTS 缓解，彻底消除需 HttpOnly Cookie 或内存令牌，列为 v1.1）。
3. **WS 拒绝旧 `?token=` 并验证一次性票据**：用 `browser_eval` 构造
   `ws://127.0.0.1:18920/api/v1/ws?token=<accessToken>` → 连接被关闭，close code **4401**、reason `unauthorized`；
   `POST /api/v1/auth/ws-ticket` 返回 201 后使用 `?ticket=` 连接成功，收到 `pong`、`subscribed ["alerts","stats"]` 与 `stats.tick` 事件；
   **同一 ticket 重复使用**再次被 close 4401 `unauthorized`（一次性消费有效）。
   另：强制改密阶段前端调用 `POST /api/v1/auth/ws-ticket` 收到 403（must_change_password 门控生效），改密后才 201。
4. **核心页面渲染**：`/alerts`（告警中心）、`/detection`（检测引擎与规则）、`/response`（响应处置）、`/system`（系统设置）、`/about`（关于）均正常渲染，页面 h1 与 title 对应，未出现错误页/空白页。

限制说明：本轮未做浏览器 console 错误的全量捕获，也未做多视口视觉走查（视觉走查见 `docs/UI_QA.md`）；页面渲染检查为 DOM 文本级确认，非像素级回归。

### 3.4 安全回归套件

    cd backend
    python -m pytest tests/security -o addopts='' -q -p no:warnings --basetemp=%TEMP%/ndr_t20_bt_sec
    → 57 passed in 16.65s（EXIT=0）

覆盖：`test_outbound_ssrf.py`（统一出站守卫：私网/回环/元数据/十进制与十六进制 IP/nginx 风格 `.nip.io` 解析、AI allow_local 仅回环、重定向拒绝、CSV 公式注入）、`test_regex_safety.py`（ReDoS 启发式与内置规则白名单边界）、`test_ws_and_auth.py`（WS 票据、token 版本吊销、must_change_password 门控、登录错误统一、XFF 受信代理、生产安全头、probe 依赖/探测规范等）。

### 3.5 T32 残余风险复核（摘自 `docs/SECURITY_REPORT.md` §5）

| 编号 | 残余项 | 现状/理由 | 验收结论 |
| --- | --- | --- | --- |
| F-09/S-10 | 令牌存 localStorage | 已加严格 CSP/HSTS/nosniff/X-Frame-Options/Markdown 净化/文件名清洗；彻底改为 HttpOnly Cookie 列为 v1.1 | 接受（已确认并记录） |
| F-11 | Dockerfile 仍 root 运行 | host 网络采集需 NET_RAW/NET_ADMIN，无 Docker 环境无法验证非 root 改造；compose 已 no-new-privileges，systemd 非 root | 接受（发布说明需注明；建议后续非 root） |
| Q-01 | `write_audit` 在主事务 savepoint 内 | 成功操作与业务同事务；失败请求由域内显式提交；改独立事务需重构提交边界并规避 SQLite 锁竞争 | 接受（决策点） |
| F-12/Q-08 | 依赖锁定 | `backend/requirements.lock` 精确固定版本；未加 pip hash、未跑 pip-audit/npm audit（离线） | 部分闭环（发布前需把 lock 纳入离线包，T21） |
| S-03 | 多 worker 登录限流 | 单进程 LRU 有界；多 worker 不共享，当前默认单 worker | 接受（部署保持单 worker 或由网关限流） |
| Q-07 | 探针 `--token` 保留 | 默认 https；新增 `--token-file` / `NDR_ENROLL_TOKEN`；`--token` 兼容保留并提示 | 接受 |
| F-16/F-17 | AI 共享资产、Provider 密钥加密 | 设计取舍，依赖 `NDR_SECRET_KEY` 文件权限与备份安全 | 接受 |

---

## 4. 全链路测试结果

### 4.1 后端全链路冒烟（`scripts/smoke_backend.py`）

本轮以当前源码干净重跑（临时数据目录、真实 uvicorn、生产构建的 `frontend/dist` 存在）：

    python scripts/smoke_backend.py
    → 88 passed, 0 failed / 88 checks（59.1s，EXIT=0）

结果已刷新到 `docs/SMOKE.md`（15 组检查覆盖：种子与幂等、服务版本、认证/RBAC/API Token、资产、采集回放与解析、告警/事件/攻击链、检索与 PCAP 提取、情报与沙箱、检测规则/特征库/分析器、日志、分布式探针、6 类看板、AI 降级、响应模拟（含审批与回滚）、通知与播报、系统/网络/审计）。外部依赖不可达项在 `docs/SMOKE.md`「外部依赖降级声明」中逐条列为"降级验证/未验证"。

### 4.2 前端三门

    cd frontend
    npx tsc --noEmit        → 0
    npx vitest run          → Test Files 15 passed (15)，Tests 123 passed (123)，10.75s
    npm run build           → 0（built in 10.89s）

构建已重建 `frontend/dist`。发布包中的 `dist` 由 T21 在最终代码冻结后统一重建并注入 `ndr-version/ndr-build` meta（见第 7 节）。

### 4.3 后端全量 pytest

    cd backend
    python -m pytest tests -o addopts='' -q -p no:warnings --basetemp=%TEMP%/ndr_t20_bt_full2
    → 720 passed, 27 deselected in 741.31s（0:12:21），EXIT=0；0 failed / 0 error / 0 skipped

- **27 deselected** 是 `tests/domains/test_distributed.py` 兼容包装器在完整 `tests/` 收集时被 `tests/domains/conftest.py` 去重（其 27 个用例已由 `tests/distributed/` 原生节点执行，非跳过/屏蔽失败）。
- **首轮全量出现 2 个环境性失败并已定位修复**：首轮 (716 passed, 2 failed, 27 deselected in 806.25s) 失败于 `tests/logs/test_sources.py::test_port_conflict_returns_409` 与 `test_running_source_rejects_network_field_change`，响应中源状态为 `error`，`last_error` 为 Windows `[WinError 10013] 以一种访问权限不允许的方式做了一个访问套接字的尝试`。根因：测试辅助 `_free_port()` 用 **TCP** 套接字探测空闲端口，而 syslog 源绑定 **UDP**；该主机存在 Windows UDP 排除端口段（`netsh interface ipv4 show excludedportrange protocol=udp` 显示大量区间，如 50971–51070、51071–51170 等），TCP 空闲的端口对 UDP 绑定被系统拒绝（权限错误）。**不是生产代码缺陷，也不是要放宽断言**：将 `backend/tests/logs/test_sources.py` 的 `_free_port(socktype=socket.SOCK_DGRAM)` 改为使用与被测 syslog 源相同的套接字类型探测端口后，`pytest tests/logs/test_sources.py` 连续 3 次均为 11 passed（约 16s/次），再次全量 720 passed / EXIT=0。
- **全量未包含的专项**：`tests/integration/test_initial_password.py` 为本轮新增并单独运行 2 passed（§3.1）；再次全量运行已包含该文件（720 = T32 的 718 + 新增 2）。
- 测试临时目录卫生：会话结束由 `tests/conftest.py` 的 `pytest_sessionfinish`/`atexit` 清理 `ndr_test_*`；本轮不新增残留（`%TEMP%` 中仅存在其它成员/较早会话遗留目录，未删除非本轮产物）。

---

## 5. openEuler 24.03 LTS 部署验收

### 5.1 交付物静态核对

| 检查项 | 结果 |
| --- | --- |
| `install.sh` / `scripts/build-release.sh` / `scripts/build-wheelhouse.sh` / `deploy/lib/common.sh` / `deploy/tests/verify_deploy.sh` bash 语法（`bash -n`） | 全部 exit 0 |
| 版本一致性 | `VERSION` = `1.0.0`、`backend/app/__init__.py`"1.0.0"`、`frontend/package.json`"1.0.0"`、`frontend/src/lib/version.ts`"1.0.0"` 一致（前端有 `version.test.ts` 断言） |
| 初始口令 | `install.sh` 不再在安装输出中回显口令明文；密钥/口令写入权限 600 的 `/etc/sulan-ndr/ndr.env`，安装摘要仅提示读取位置；文档与验证脚本同步 |
| systemd 单元 | `deploy/systemd/sulan-ndr.service.in`：`User=@USER@ / Group=@USER`@、`--forwarded-allow-ips 127.0.0.1`、`AmbientCapabilities=CAP_NET_RAW`、`NoNewPrivileges=true`、`PrivateTmp=true` |
| 前端版本注入 | 发布包/安装时向 `frontend/dist/index.html` 注入 `ndr-version` / `ndr-build` meta（dist 无 `version.json`；文档原写法已修正） |

### 5.2 文档与包一致性修复

本轮验收发现并修正了部署文档与验证脚本的多处漂移：

1. `deploy/tests/verify_deploy.sh`：SQLite 表数期望 57→**58**（T32 新增 WS 票据表 `ws_tickets`）两处；安装摘要旧断言"回显初始密码"改为断言输出包含"初始口令保存在"且**不包含**密码明文（`<验证脚本固定测试口令>`），以匹配 F-01/S-09 整改。
2. `docs/DEPLOYMENT.md`：systemd 服务名与运行用户修正为 `sulan-ndr.service / User=ndr / Group=ndr`；依赖清单修正为实际 7 个系统包（python3、python3-pip、python3-devel、gcc、openssl、tar、curl；systemd 预装不重复安装，Docker 组件不自动安装）；补充 firewalld 说明（`install.sh` 不擅自改防火墙，给出放行 9443/tcp、5514/udp、5514/tcp 的 `firewall-cmd` 示例）；"前端 version.json"改为 `index.html` 注入 `ndr-version/ndr-build` meta。
3. `docs/DEPLOYMENT.md` §14.1 验证记录由 252 更新为 253，并记录上述两处断言修正。

### 5.3 `deploy/tests/verify_deploy.sh` 干净重跑（PASS=253，FAIL=0）

使用重新打包的离线包 `%TEMP%\ndr_t20_bundle\sulan-ndr-1.0.0-offline-all.tar.gz` 与修正后的脚本在隔离 sysroot/mockbin 中运行 14 个段落，**EXIT=0，PASS=253，FAIL=0**：

| 段落 | 覆盖内容 | 结果 |
| --- | --- | --- |
| 1 | `--help`、参数校验 | 通过 |
| 2 | 离线包安装（`--offline --bundle`，原生 systemd 模式；架构选择与 wheelhouse `--find-links` 断言） | 通过 |
| 3 | `status` / `doctor` / `backup` | 通过 |
| 4 | 幂等重装（命中已安装走 upgrade，保留数据/密钥/证书/口令） | 通过 |
| 5 | 升级到 1.0.1（保留数据，版本/构建注入一致） | 通过 |
| 6 | 数据库 schema 兼容迁移（真实 SQLite + 真实 `deploy/migrate.py`） | 通过 |
| 7 | `backup` / `restore`（含无效归档、恢复后健康失败回退） | 通过 |
| 8 | 升级失败自动回滚：数据库迁移失败 | 通过 |
| 9 | 升级失败自动回滚：新版本健康检查失败 | 通过 |
| 10 | 双架构：强制 aarch64 离线安装（`install.json arch`、发布目录含 `wheelhouse/aarch64` 不含 `x86_64`、mock pip 实际使用 aarch64 wheelhouse、`uninstall --purge` 清理数据/安装目录） | 通过（8 项断言全 PASS） |
| 11 | 离线与 Docker 错误路径（缺 wheelhouse、wheelhouse 混入 Windows wheel、`--docker` 无 docker 时给出 openEuler 离线/原生替代指引且不写安装清单） | 通过（12 项断言全 PASS） |
| 12 | 卸载（默认保留数据/证书/备份） | 通过 |
| 13 | 卸载后重装（复用保留的 `data_dir` 与端口） | 通过 |
| 14 | 彻底卸载 `--purge`（确认保护，清理用户/目录/单元，`status` 返回 3） | 通过 |

### 5.4 未验证边界（必须知悉）

- **未在真实 openEuler 24.03 LTS 主机上执行**：dnf 依赖安装、真实 systemd 托管启动/重启、真实 uvicorn+TLS 9443 进程、真实 `firewalld` 端口、真实目录权限/用户创建均由 mock 或静态断言验证，**未实机运行**。在真实主机上必须至少验证：`bash install.sh --offline --bundle ...` 全流程、`systemctl status sulan-ndr`、`https://<host>:9443` 证书与登录、`ss -lntup` 端口（9443/tcp、5514/udp、5514/tcp）、`firewall-cmd --list-ports`、`stat -c %a data/initial_admin_password.txt`（应为 600）、日志目录与 `data_dir` 权限、重启后数据与密钥保留。
- **无 Docker 环境**：`docker build/run`、`docker compose` HTTPS 代理、`nginx.conf` 真实反向代理与 HSTS/CSP/WS 升级未在容器内验证（nginx 配置已静态核对，生产 HTTP 安全头由应用层实测）。
- **无真实 aarch64 主机**：aarch64 仅验证打包内容、轮子架构与安装脚本选择逻辑（mock pip），未在 ARM 机器上实际运行 Python 进程。
- **真实浏览器经 HTTPS 代理的端到端**：本轮浏览器走查是直连 uvicorn HTTP；nginx 443 的 HSTS/WS 代理转发未实测。
- **真实外部联动**：真实防火墙设备 live 外呼、企业微信/飞书/钉钉/SMTP 投递、远程 AI、在线特征库升级源均未实测，仅有模拟/本地桩验证。
- **Windows 文件权限**：`chmod 0600` 在 Windows 上无效（0o666），POSIX 0600 需 Linux 实机复核。

---

## 6. 发布前必做清单（交接 T21）

以下项在本轮验收时确认**尚未完成**或**需要最终重建**，由 T21（README/运维手册/发布包）收尾，不能在未完成时宣称 v1.0.0 已发布：

1. **重建 `frontend/dist` 与离线发布包**：当前 `dist/` 下三个 `sulan-ndr-1.0.0-*.tar.gz` 时间戳为 2026-12-14 22:13（T32 安全整改与 T20 重建 dist 之前），是**旧包**；T21 必须用最终源码重新 `npm run build` 后运行 `scripts/build-release.sh`（必要时 `--arch all`；有 Docker 时再加 `--docker`），重新生成 x86_64/aarch64/offline-all 与 `SHA256SUMS`，并重新运行 `deploy/tests/verify_deploy.sh` 基于**新包**确认 PASS=253。
2. **补齐发布包载荷**：`scripts/build-release.sh` 的 `copy_common()` 当前只复制 `backend/app`、`backend/requirements.txt`、`frontend/dist`、`deploy/*`、`docs/DEPLOYMENT.md`、部分 `scripts/*`；**未包含** `backend/requirements.lock`、`frontend/nginx.conf`、`backend/probe/`（分布式探针客户端）、`docs/ARCHITECTURE.md` 等交付文档、`README.md`、`docs/OPERATIONS.md`、`scripts/seed_demo.py`、`scripts/smoke_backend.py`、`deploy/tests/verify_deploy.sh`。T21 应把这些纳入发布包（尤其是 `requirements.lock`、`nginx.conf`、`backend/probe/` 与 `README.md`），并在 `docs/DEPLOYMENT.md` 更新最终包内容与校验结果。
3. **README.md 与运维手册**：仓库当前**无 `README.md`**，`docs/OPERATIONS.md` 尚未创建；T21 需交付项目总览、快速开始（Windows 演示 / Linux 原生 / Docker）、默认安全初始化流程（随机初始口令文件）、演示种子与冒烟、运维手册与升级/回滚/备份说明，并与最终安全语义（WS 票据、随机口令、SSRF 限制、live 模式门控、残余风险）保持一致。
4. **文档最终一致性**：`frontend/README.md`、`docs/API.md`、`docs/DEPLOYMENT.md` 已在 T32/T20 更新，T21 打包后需复核版本号/meta 注入、包 SHA256SUMS、安装输出（不含口令）与文档命令一致。
5. **实机冒烟**：在真实 openEuler 24.03 LTS（x86_64，条件允许时加 aarch64）执行第 5.4 节列出的实机检查并记录证据；无真实主机时在发布说明中明确标注"镜像/部署脚本已在 mock/sysroot 环境验证，实机待验"。

### 6.1 T21 收尾完成记录（2026-12-15，历史：T21 时点产物）

T21 已关闭第 6 节第 1–4 项，第 5 项（实机冒烟）保持未验证边界：

1. **前端与发布包重建（完成；T21 历史数据，T33 依赖修复后已重新构建）**：删除旧 `frontend/dist` 后 `npm run build` 干净重建（7 个文件），`npx vitest run` 15 文件 / 123 用例通过；`bash scripts/build-release.sh --arch all --out dist` 生成 T21 时点三包与 `SHA256SUMS`，构建号 `1.0.0.20261214181252.nogit`（x86_64 12,399,935 B / aarch64 12,241,842 B / offline-all 22,864,218 B）。**T33 修复缺失依赖 `requests` 与 `probe/__main__.py` 语法错误后已重建 dist，当前包大小/SHA-256 以 `dist/SHA256SUMS` 为准，实机部署验证见 `docs/DEPLOYMENT_VERIFICATION.md`。**
2. **发布包载荷（完成）**：`copy_common()` 已纳入 `README.md`、`docs/OPERATIONS.md` 及全部验收文档、`backend/requirements.lock`、`frontend/nginx.conf`、`backend/probe/`、`deploy/probe/*`、`scripts/seed_demo.py`、`scripts/smoke_backend.py`、`deploy/tests/verify_deploy.sh`；解压核对 offline-all 含 315 个文件（x86_64/aarch64 各 284 个），无 `__pycache__`/`data/ndr.db`/`node_modules`；前端 `index.html` 已注入 `ndr-version=1.0.0` 与 `ndr-build`。
3. **README 与运维手册（完成）**：新增 `README.md`（项目总览、17 项需求映射、安全初始化、Windows 演示 / Linux 原生 / Docker 快速开始、演示种子与冒烟、测试与验证、版本发布、边界声明）与 `docs/OPERATIONS.md`（日常运维、备份恢复、升级回滚、故障排查、探针运维、安全运维）。
4. **文档与脚本一致性（完成）**：`deploy/probe/README.md` 与 `probe.env.example` 示例改为 `https://10.0.0.10:9443` 与 `--token-file`；`deploy/tests/verify_deploy.sh` 增强为 15 段：第 2 节追加最终包载荷与 nginx HTTPS/HSTS/CSP/安全头检查，新增 2b 生产模式安全行为节（F-01 随机初始口令文件、旧固定口令 401、首登强制改密、改密后文件删除、`/docs`/`/redoc`/`/api/v1/openapi.json` 关闭、健康检查 200），并对最终离线包复跑 **PASS=293 / FAIL=0**（EXIT=0）。
5. **实机验证（T20 时点未完成；T33/T41 已补足）**：T33 已在真实 openEuler 24.03 LTS x86_64 主机完成原生 systemd 离线安装/升级与基础安全验收；T41 完成旧品牌安装实机迁移与最终包升级、GeoIP/IPS/AV/国产防火墙预设/2FA/验证码接口验收（详见 `docs/DEPLOYMENT_VERIFICATION.md`）。真实 Docker 守护进程、aarch64、自动化浏览器端到端仍未验证，发布包与 README 中已明确标注为未验证边界。

---

## 7. 复现验证命令

    # 1) 后端安全回归
    cd backend
    python -m pytest tests/security -o addopts='' -q -p no:warnings --basetemp=%TEMP%/ndr_t20_bt_sec

    # 2) 初始口令回归
    python -m pytest tests/integration/test_initial_password.py -o addopts='' -q -p no:warnings

    # 3) 后端全量
    python -m pytest tests -o addopts='' -q -p no:warnings --basetemp=%TEMP%/ndr_t20_bt_full

    # 4) 全链路冒烟（写 docs/SMOKE.md）
    cd ..
    python scripts/smoke_backend.py

    # 5) 前端三门
    cd frontend
    npx tsc --noEmit
    npx vitest run
    npm run build

    # 6) 部署脚本隔离验证（Windows Git Bash 或 Linux）
    cd ..
    bash scripts/build-release.sh --arch all --out %TEMP%/ndr_t20_bundle
    bash deploy/tests/verify_deploy.sh --bundle %TEMP%/ndr_t20_bundle/sulan-ndr-1.0.0-offline-all.tar.gz

---

## 8. 结论

1. **安全门禁通过**：F-01 初始口令（随机生成 + 0600 文件 + 强制改密 + 不落日志）、生产模式文档关闭与安全响应头、WS 一次性票据替代 URL 令牌并拒绝 `?token=`、统一出站 SSRF 防护（DNS 解析后逐地址拦截私网/回环/元数据、禁重定向）均有本轮独立复测证据；`tests/security` 57 项回归全过。
2. **核心能力通过**：后端全链路冒烟 88/88、前端 tsc/vitest/build 全过、后端全量 pytest 720 passed / 27 deselected / 0 failed / 0 skipped（EXIT=0）。
3. **部署脚本通过**：T20 时点 14 个模拟验证段落 PASS=253 / FAIL=0；T21 在最终包上以增强后的脚本复跑 15 段 PASS=293 / FAIL=0（§6.1）；T41 修复旧品牌迁移 `cp -a` 后重建最终 `dist/` 三包，对最终 `offline-all` 包复跑 16 段 **PASS=330 / FAIL=0**，并在真实 openEuler 24.03 主机完成旧品牌迁移与升级（该迁移能力已在 T44 移除，见 §12）；T43 补齐 WebSocket 依赖闭环并新增第 16 节真实 WebSocket 升级/鉴权验证，对当时 `offline-all` 包复跑 17 段 **PASS=336 / FAIL=0**；**T44 最终发布窗口**按最新源码重建三包（构建号 `1.0.0.20261215053620.nogit`），对最终 `offline-all` 包复跑 17 段 **PASS=362 / FAIL=0**，并在真实 openEuler 24.03 主机完成升级、真实 WS、T47 采集、E-05 Syslog 与 Playwright 验收（§12 与 `docs/DEPLOYMENT_VERIFICATION.md`）。
4. **仍有明确边界**：T33/T41/T43/T44 已在真实 openEuler 24.03 LTS x86_64 主机完成安装/升级、接口/首登改密/主机监控/firewalld、新功能接口、生产 WebSocket/Playwright 实时通道、真实 UDP/TCP 5514 Syslog、T47 采集自动创建/恢复、证书重签与凭据卫生清理；T44 已移除旧品牌自动迁移能力（T41 历史迁移完成）。**仍未验证**：真实 Docker 守护进程构建/运行、真实 aarch64 真机、全页面逐项 CRUD/表单浏览器自动化交互、真实外部联动与公网升级源；T32 残余风险（localStorage 令牌、Dockerfile root、审计 savepoint、多 worker 限流等）为已记录决策点；`install.sh upgrade` 重写 `ndr.env` 可能带回失效初始口令行的运维注意点见 §12。

## 9. T41 实机迁移与最终发布包补充记录（2026-12-15）

- 本文 §1–§8 的前端 15 文件/123 用例、pytest 720 passed 等数字为 T20/T21 时点记录；T41/T42 时点为后端 pytest 781 passed / 27 deselected、前端 17 文件/163 用例，T45 主题/外观后前端为 18 文件/177 用例，冒烟 88/88；最新统计以 `README.md`、`docs/SMOKE.md` 与 §13 T55 最终验收记录为准（T44 时点记录见 §12）。
- 最终发布包：三架构（x86_64、aarch64、offline-all），构建号 `1.0.0.20261215025522.nogit`，`dist/SHA256SUMS` 全量校验 OK；`offline-all` 28,124,647 B / SHA-256 `6027c3bab407d138644f801b5e4a2740b988959e8e3a4f2af46c5c623b942200`。
- 隔离模拟验证：对最终 `offline-all` 包运行 `verify_deploy.sh` 16 段 PASS=330 / FAIL=0。
- 实机迁移：旧品牌安装目录与 systemd 单元（旧品牌字面量见 `docs/DEPLOYMENT_VERIFICATION.md` T41 历史记录）→ `/opt/sulan-ndr` + `sulan-ndr.service`；旧单元停用并移除，数据/证书/`.secret`（sha256 不变）/管理员账号保留，旧安装归档于 `backups/legacy-install-*`；升级自动备份 `backups/pre_upgrade_1.0.0_*.tar.gz`。
- 实机验收：health/ready/version 200、HTTPS 登录页标题「溯澜 NDR」与构建号注入一致、安全响应头齐备、新前端资源 200、临时验证管理员首登强制改密链路、连续 3 次失败触发验证码、2FA 状态、主机监控、GeoIP 内置库（711,225 条，2026-12）、IPS 105 条 / AV 53 条内置特征库、11 个防火墙厂商预设（10 家国产厂商 + 通用：6 家专用 REST 模板、天融信/绿盟/迪普通用 REST 映射、启明星辰 webhook；均默认模拟，详见 `docs/API.md` §14.1）。
- 管理员凭据状态：`admin` 口令已由用户在 2026-12-14 23:36 通过界面修改，`ndr.env` 中安装初始口令已失效且未重置（T41 未修改 `admin` 行）；文档不记录任何口令明文。
- 未验证边界与清理：真实 Docker 守护进程/容器运行、Docker 模式旧品牌迁移、aarch64 真机、自动化浏览器端到端、真实外部联动、真实主机 5514 监听；主机 `/tmp` 上传包/解包目录/日志与本地临时日志已清理。证据详见 `docs/DEPLOYMENT_VERIFICATION.md`。

## 10. T43 生产 WebSocket 修复与最终发布包补充记录（2026-12-15）

- 背景与根因：T41 上线后前端顶栏显示“实时连接已断开，正在重连…”。经实机 `journalctl -u sulan-ndr` 与抓包确认：旧发布包依赖/锁/双架构 wheelhouse 均缺 WebSocket 服务端实现库，uvicorn 0.57.0 输出 `Unsupported upgrade request.` 与 `No supported WebSocket library detected.`，`/api/v1/ws` Upgrade 被当作普通 HTTP 处理并返回应用 404 `NOT_FOUND`（非 101 后 4401）。
- 修复：`backend/requirements.txt` 加 `websockets>=15.0,<16.0`；`requirements.lock` 固定 `websockets==15.0.1`；双架构 wheelhouse 各加入 `websockets-15.0.1-py3-none-any.whl`（共各 33 wheel）；`deploy/wheelhouse/verify_wheelhouse.py` 默认同时按 lock 精确校验双向一致；`backend/app/core/ws.py` 新增 `websocket_runtime_info()`，`/api/v1/health` 加性暴露 `components.websocket.server`（available/status/implementation/version/supported/versions）；`install.sh` 发布目录补复制 `requirements.lock`；`verify_deploy.sh` 新增第 16 节真实 WebSocket 升级与鉴权探针（`deploy/tests/ws_upgrade_probe.py`，含 `--ws none` 负向自检）；新增 `backend/tests/security/test_ws_server_upgrade.py`。
- 测试与隔离验证：`tests/core tests/security` **133 passed**（含真实 uvicorn + 原始 RFC6455 socket 升级/鉴权回归）；`verify_wheelhouse.py --lock` 通过（33 pinned verified）；最终三架构包构建号 `1.0.0.20261215034643.nogit`，`offline-all` 28,466,431 B / SHA-256 `a49ee0b545822dfd0001381b67d4816a03528a0fcf16e5d3e7b0e58a400acbd1`；对最终 `offline-all` 包复跑 `verify_deploy.sh` 17 段 **PASS=336 / FAIL=0**（第 16 节 6 条断言全 PASS）。
- 实机升级与验收：在真实 openEuler 24.03 LTS x86_64 主机（192.0.2.138）对既有 `/opt/sulan-ndr` 执行 `install.sh upgrade --offline --yes`，`UPGRADE_RC=0`，升级前自动备份 `pre_upgrade_1.0.0_20261215-035606.tar.gz`，旧 release 保留；`systemctl is-active/is-enabled` 为 active/enabled；`/api/v1/health` 200 且 `websocket.server={available:true,implementation:"websockets",version:"15.0.1"}`；`/ready`、`/version` 200（name=Sulan NDR、build=`1.0.0.20261215034643.nogit`）；HTTPS 登录页标题「溯澜 NDR」与新构建资源 200；原始无效 ticket Upgrade 返回 `HTTP/1.1 101 Switching Protocols` 后 close `4401 unauthorized`。使用临时管理员 `t43_verify`（不触碰 `admin` 行）完成真实 HTTPS 登录 + `ws-ticket` + `wss` 建连、`ping`→`pong`、health 连接计数 1→2→1；Playwright 无头 Chromium 登录后总览页 `[aria-label="实时连接：实时"]` 存在、无重连横幅、`console_errors=[]`、无 WS 关闭/错误（截图 `output/capture/t43-console-1920.png`）。
- 凭据与清理：`admin` 行摘要前后一致（不改口令、不改 `must_change_password` 状态）；临时用户 `t43_verify` 及其 refresh_tokens/ws_tickets 已删除，审计日志保留；主机 `/tmp` 上传包/解包目录/临时脚本/日志与本地临时日志、脚本已清理；`dist/` 三包与 `SHA256SUMS` 保留。
- 未验证边界：真实 Docker 守护进程构建/运行、Docker 模式旧品牌迁移、aarch64 真机、全页面逐页自动化浏览器交互、真实外部联动、真实主机 5514 Syslog 监听；证据详见 `docs/DEPLOYMENT_VERIFICATION.md`。

## 11. T49 文档/契约对齐与运行能力标志补充记录（2026-12-15）

> 本节为 T49 的加性记录：T20/T41/T43 历史数字与结论保留不改写；T47 的采集健康真相/自启恢复/E-10 已由 T47 自身测试与文档记录。

- **E-08 API 文档覆盖**：以运行中的 `app.openapi()` 为单一事实源核对 `docs/API.md`（路径参数按段归一化 `{param}`→`{}`，组合方法单元格如 `GET/PATCH/DELETE` 拆分计数）。覆盖前 309/329（缺失 20），补齐后 **329/329，缺失 0、文档多余 0**；新增端点表行/说明：`GET /detection/engines/{name}`、`GET /signatures/upgrade/summary`、`POST /signatures/upgrade/check`、`POST /signatures/builtin/{kind}/restore`、`POST /logs/import/dir`、`GET /logs/export`、`POST /logs/parse/preview`、`GET /assets/import/template`、`GET/PUT /assets/network-settings`、`GET /search`、`GET /search/facets`、`GET /search/export`、`POST /search/pcap/extract`、`GET /response/vendors`、`GET/PUT /system/settings`、`POST /network/interfaces/{name}/preview`、`POST /network/routes/preview`、`POST /network/dns/preview`。同时修正：`/health` 的 `components.websocket.server`、`/system/info` 能力字段、`/system/settings` 示例 `total=54`、模型表数 58（补 `ws_tickets`）、防火墙厂商预设描述（6 家专用 REST 模板 + 天融信/绿盟/迪普通用 REST 映射 + 启明星辰 webhook + 通用；共 11 预设）。
- **E-09 可选依赖能力标志（加性，不 5xx）**：`GET /api/v1/system/info` 新增 `features.tls_cert_parse`、`features.ssh_cli` 布尔值，以及顶层 `capabilities.tls_cert_parse`、`capabilities.ssh_cli` 对象 `{available,module,reason,detail?,version?}`（`module` 分别为 `cryptography`、`paramiko`；`reason` 为 `missing`、`import_error` 或 `null`；`import_error` 的 detail 只含异常类型，不含原始路径/消息）。缺失时：TLS 证书元数据回退为仅 `sha256`/`der_length`（无 subject/issuer/SAN/有效期）；SSH CLI 防火墙适配器不可用并返回明确错误（`paramiko 不可用，无法使用 SSH CLI 适配器`）。默认发布包不安装这两个可选依赖，因此默认 `available=false`。新增测试 `backend/tests/domains/test_system_capabilities.py`（可用/缺失/导入失败/HTTP 降级 200 分支）。
- **E-06/E-07 文档一致性**：统一 README/OPERATIONS/DEPLOYMENT 的测试计数口径（历史数字标注时点，最新统计指向 T44 最终验收）；删除硬编码的旧包字节数/哈希/构建号断言，改为指向 `dist/SHA256SUMS`、各包 `RELEASE.json`、`/api/v1/version` 与 T44 最终实机记录；修正 OPERATIONS 的升级源路由为 `/api/v1/signatures/upgrade-sources`、容器名 `sulan-ndr-center`、真实 openEuler 已由 T33/T41/T43 验证及未验证边界；明确 `ndr.env` 中的初始口令值不会因改密自动删除（仅删除 `data/initial_admin_password.txt`），需人工轮换/清理；修正防火墙厂商表述与旧品牌遗留证书说明（默认新装生成 `CN=sulan-ndr`，旧主机证书待 T44 重签）。
- **E-05 Syslog 上线说明**：`docs/OPERATIONS.md` 新增 §8.3：默认不预置日志源、5514/udp+tcp 不会自动监听；需通过控制台或 `POST /api/v1/logs/sources` 创建并启用 `syslog_udp`/`syslog_tcp` 源（端口 5514），firewalld 放行 `5514/udp` 与 `5514/tcp`，发送测试日志并用 `/logs/entries?source_id=...`、`/logs/stats`、`/logs/parse/preview` 验证，验证后停止/删除测试源。真实主机上的 Syslog 监听与收包验证留待 T44 记录。
- **T44 回填清单**：最终三架构包构建号/字节数/SHA-256、wheel 数量、最终 `verify_deploy.sh` 段数与 PASS/FAIL、最终实机安装/升级记录、旧品牌证书重签结果、真实主机 Syslog 5514 收包验证、`SECURITY_AUDIT.md`/`CODE_REVIEW.md`/`ENV_AUDIT.md` 的最终关闭状态；本记录不预填未实测数字。
- **本轮验证命令与结果（可复现）**：
  - OpenAPI 覆盖：以 `app.openapi()` 提取 `(method, path)` 并与 `docs/API.md` 表格逐项比对，结果 `OPENAPI_PATHS 241 / OPENAPI_OPS 329 / DOC_OPS 329 / MISSING 0 / EXTRA 0`（覆盖前 309/329，缺失 20）。
  - 文档路径校验：扫描 README 与 docs 中全部 `/api/v1/...` 提及（304 处），246 处匹配或为合法前缀，11 个唯一未匹配项均为可解释例外（历史负向探测/错误路由记录 `ai/chat`、`probes`、`response/devices`、`nope`、`upgrade-sources`，厂商外部端点前缀 `dptech`/`nsfocus`/`topsec`，已关闭的 `openapi.json`，不在 OpenAPI 的 `/api/v1/ws`，以及花括号展开写法 `dashboards/{overview`）；厂商枚举与 `backend/app/domains/response/vendors.py` 的 11 个预设逐项核对一致。
  - 回归测试（工作区外 `--basetemp`，`PYTHONDONTWRITEBYTECODE=1`、`python -B`、`-p no:warnings`，无 skip/xfail）：`tests/domains/test_system_capabilities.py`、`tests/domains/test_system_info_geoip.py`、`tests/domains/test_system_host_metrics.py`、`tests/domains/test_system_services_host_confirm.py`、`tests/integration/test_security_boundaries.py`、`tests/integration/test_full_chain.py`、`tests/core`、`tests/security`，收集 **186** 项、全部通过、退出码 0（0 failed / 0 skipped）。测试后已清理 `backend/` 下并行测试遗留的 162 个 `.pyc` 与 21 个 `__pycache__`（清理后复查为 0）；最终发布前的全仓洁净门禁由 T44 统一执行。
- **未验证边界**：`import_error` 为 monkeypatch 注入验证而非真实损坏安装；默认发布包的 `available=false` 以依赖清单/离线 wheelhouse 核对（不改变 wheelhouse）；真实主机 T44 验收尚未执行。

## 12. T44 最终发布收口、实机升级与验收补充记录（2026-12-15）

> 本节为最终发布窗口的权威补充记录；§9–§11 保留为历史时点记录。

- **最终发布物**：按当前源码重建三架构离线包与 `SHA256SUMS`，构建号 **`1.0.0.20261215053620.nogit`**；x86_64 17,434,955 B / SHA-256 `91e150282f0c5e3a9c5ae8f94b2ce5312f1291fcd1e5317d28d7478032cfb1b8`；aarch64 17,257,226 B / `144e67f1cbe2af93d86fa8f9c215c7483b5b4663927e16dc25e5822acee58d2b`；offline-all 28,513,036 B / `74dbe9bc498299de0313519d563cfddc80c7031ee2aa58bf89d022dca95525d0`；双架构 wheelhouse 各 33 wheel（29 pure + 4 native，含 `websockets 15.0.1` 与 `requests` 传递依赖），`verify_wheelhouse.py --lock` 双向校验 PASS。
- **本地门禁**：后端全量 pytest **861 passed / 0 failed / 0 skipped**（退出码 0，`PYTHONDONTWRITEBYTECODE=1 python -B -m pytest -q --tb=short --no-header -p no:warnings`）；后端冒烟 **88/88 passed, 0 failed（67.8s）**；前端 `tsc --noEmit` 0 错误、Vitest **23 文件 / 223 用例通过**、`npm run build` 成功；最终 `offline-all` 包隔离模拟 `verify_deploy.sh` **17 段（1–16 + 2b）PASS=362 / FAIL=0**（退出码 0）。
- **发布清理与卫生**：`PYTHONDONTWRITEBYTECODE=1` 覆盖 systemd 单元、Windows bat、Docker entrypoint/compose、构建与发布脚本、测试入口；构建前清 `__pycache__` 并在暂存/tar 包断言零 pyc；`install.sh` pip `--no-compile` 并清发布目录 pyc；删除旧品牌 `NDR_LEGACY_*`/自动迁移与旧日志/旧 release/旧备份；`verify_deploy.sh` 第 2/5/15/16 节断言零 pyc/零旧品牌/管理员摘要保留；第 15 节重写为全新品牌干净安装/默认路径/升级保留。
- **实机升级**（192.0.2.138，openEuler 24.03 LTS-SP2 x86_64）：最终离线包 sha256 远端一致，`install.sh upgrade --offline --bundle ... --yes` 退出码 0；新 release `1.0.0-20261215-053931` 生效、自动备份 `pre_upgrade_1.0.0_20261215-053931.tar.gz`（1,246,030 B）；systemd active/enabled，升级后 `/opt/sulan-ndr` 零 pyc；`admin` 行摘要（`[已脱敏]`）、`refresh_tokens`（31 行）、`ws_tickets`（603 行）、`api_tokens`（0 行）与升级前一致，`must_change_password=0` 未被修改。
- **实机验收**：`/api/v1/version` 200（name `Sulan NDR`、build `1.0.0.20261215053620.nogit`）；`/ready` 200；`/health` 200 `capture.ready=true`（任务 #1 旁路实时采集 ens192 running/on_boot，近 60s 收包）、`websocket.server={available:true,implementation:"websockets",version:"15.0.1"}`；HTTPS 标题「溯澜 NDR」、CSP/HSTS 等安全头、`assets` `immutable` 缓存、`/docs` `/docs/` `/redoc` `/redoc/` `/api/v1/openapi.json` 全部 404 JSON；真实原始无效 ticket Upgrade 返回 `101` 后 close `4401`，认证 wss `ping`→`pong`、连接计数 `0→1→0`；**E-05**：UDP/TCP 同时监听 0.0.0.0:5514，UDP RFC3164（critical，`level_raw=2`，src 1.2.3.4→10.0.0.5）与 TCP CEF（high，`level_raw=8`，src 198.51.100.77→10.9.9.9:443，action blocked，log_type ids）解析入库，计数/最近接收正确，删除源后端口释放并清理日志；**T47**：生产任务重启后 `on_boot` 自动恢复，隔离实例验证首次自动创建默认旁路采集（`.capture_auto_created`）、重启恢复、`restart_policy=none`/人工暂停不自动恢复且 health 降级 `no_live_task`；**E-03** 旧品牌默认自签证书备份后重签 `CN=sulan-ndr`（SAN 含当前主机名与 IP，指纹 `F9:04:24...D6:2F`）；**E-04** 升级重写 `ndr.env` 后重新写入失效 `NDR_INITIAL_ADMIN_PASSWORD`，已删除该行并修正首行注释（权限 600），`ndrctl doctor` PASS=22 / WARN=0 / FAIL=0；主机扫描文件名+文本零旧品牌、journal 0 命中、DB 文本扫描 0 命中。
- **Playwright 浏览器验收**：临时管理员 `t44_verify`（不触碰 `admin`）登录后遍历 9 个页面（`/dashboard`、`/system/host`、`/capture`、`/logs`、`/about` 5 个控制台页 + 4 个 `/screen/*` 大屏）：无错误横幅、`console_errors=[]`、`page_errors=[]`；控制台页面 `aria-label="实时连接：实时"`、无「实时连接已断开，正在重连…」横幅/重连文案、WebSocket `wss://192.0.2.138:9443/api/v1/ws` 建立成功；外观页切换 4 套主题（xuanqing/haoyue/liujin/qinglan）生效、刷新保持、中文名在页；2 条路由切换取消的 `net::ERR_ABORTED` 属正常。截图 12 张：`output/capture/t44-console-dashboard-1920.png`、`t44-host-monitor-1920.png`、`t44-capture-1920.png`、`t44-about-1920.png`、`t44-screen-{overview,topology,geo,attack-chain}-1920.png`、`t44-theme-{xuanqing,haoyue,liujin,qinglan}-appearance-1920.png`。
- **清理**：临时用户 `t44_verify` 及其 refresh_tokens 7 行、ws_tickets 32 行、api_tokens 0 行已删除并 VACUUM，审计日志保留，当前 `users` 仅剩 `admin`；主机 `/tmp/t44_*` 全部删除，仅保留系统私有目录；旧品牌备份/旧 release/旧日志/`/root/.cache`/旧日志目录已清，`/etc/passwd` 中 `ndr` home 修正为 `/opt/sulan-ndr`，OS audit/secure/messages 截断，journal vacuum；保留两份已扫描零旧品牌备份：`backups/backup_1.0.0_20261215-053642.tar.gz`（1,218,222 B，1,238 entries）与 `backups/pre_upgrade_1.0.0_20261215-053931.tar.gz`（1,246,030 B）；本地临时日志/测试脚本/临时测试目录清理，保留 `dist/` 三包+`SHA256SUMS` 与 `output/capture/t44-*.png`，仓库零 pyc。
- **未验证边界**：真实 Docker 守护进程构建/运行、真实 aarch64 硬件、真实外部联动（防火墙 live 外呼/通知/AI/公网特征库与 GeoIP 升级源）、全页面逐项 CRUD/表单自动化浏览器交互；旧品牌自动迁移已移除，不再作为支持能力（T41 实机迁移为历史）；`install.sh upgrade` 重写 `ndr.env` 可能再次带回失效 `NDR_INITIAL_ADMIN_PASSWORD`（T44 时点；**T59 已修复源码**：升级保留用户已删除键、不回写、不重置凭据，新增真实登录探针断言；待 T55 重建最终包与实机复验）。证据详见 `docs/DEPLOYMENT_VERIFICATION.md`。


---

## 13. T55 最终发布集成、实机升级与新功能验收补充记录（2026-12-15）

> 本节为最新最终发布窗口的权威补充记录；§1–§12 保留为 T20–T54 历史时点记录。

- **最终发布物**：按当前源码重建五包与 `SHA256SUMS`，构建号 **`1.0.0.20261215112738.nogit`**（VERSION=1.0.0）。中心：`sulan-ndr-1.0.0-linux-x86_64.tar.gz` 22,696,445 B / SHA-256 `3564b721af9da4d3c5d7077e597276bff75d63a65e695e36cf2f371b37ec54cf`；`sulan-ndr-1.0.0-linux-aarch64.tar.gz` 22,496,719 B / `6cbbd850a2f6c1b44da716fbeb97c475fc321543c40d610c24f642a6f17e295d`；`sulan-ndr-1.0.0-offline-all.tar.gz` 81,306,851 B / `a77cdfeea6a8bc4a2d696ca966185dba45611e5106b3dd1d0f85d735a7d34859`。探针：`sulan-probe-1.0.0-linux-x86_64.tar.gz` 21,318,123 B / `cd090a9eabc67a70aeffb8960b71091aa7c1e2378f31177d31ffa97fb0f39af2`；`sulan-probe-1.0.0-linux-aarch64.tar.gz` 21,119,003 B / `6a2fffad4e6932fcd55437f1bfaff30749dc2b22cadec2fcee0c4ab520c6aad9`。双架构 wheelhouse 各 **36 wheel**（30 pure + 6 native；含 `websockets==15.0.1`、`cryptography==51.0.1`/`cffi`/`pycparser` 与 `requests` 传递依赖），`verify_wheelhouse.py --lock` 双向校验 PASS。全链路零 pyc/零旧品牌；`offline-all/probe/` 内嵌双架构探针包。
- **本地门禁**：后端全量 pytest **957 项全部通过 / 0 failed / 0 error / 0 skipped**（退出码 0，`PYTHONDONTWRITEBYTECODE=1 python -B -m pytest -q --tb=short --no-header -p no:warnings`）；后端冒烟 **88/88 passed（36.0s）**；前端 `tsc --noEmit` 0 错误、Vitest **46 文件 / 384 用例通过**、`npm run build` 成功；最终 `offline-all` 包隔离模拟 `verify_deploy.sh` **17 段（1–16 + 2b）PASS=387 / FAIL=0**（退出码 0）；探针安装器 `verify_probe_install.sh` **PASS=121 / FAIL=0**。
- **T55 修复**：探针真机三处修复——`install-probe.sh` 先创建/复用专用用户再 `chown`（原顺序在真实主机失败并回滚；mock `chown` 现校验用户存在）；`sulan-probe.service.in` 使用 `ExecStart=/bin/sh @PROBE_DIR@/deploy/probe/run_probe.sh run`（原 venv Python 执行 shell 脚本崩溃循环）且 `StartLimitIntervalSec`/`StartLimitBurst` 移至 `[Unit]`；`run_probe.sh` 默认 `NDR_DATA_DIR=${NDR_DATA_DIR:-$PROBE_DATA_DIR}` 使 `.secret` 写入探针数据目录。`verify_probe_install.sh` 断言增至 121。
- **实机升级**（192.0.2.138，openEuler 24.03 LTS-SP2 x86_64）：最终离线包 upload+sha256 一致后执行 `install.sh upgrade --offline --bundle ... --yes`，退出码 0；新 release `1.0.0-20261215-112926` 生效、自动备份 `pre_upgrade_1.0.0_20261215-112926.tar.gz`，旧 release `1.0.0-20261215-112424` 保留（其余旧 release/备份清理）；`ndr.env` 不回写已删除的 `NDR_INITIAL_ADMIN_PASSWORD`；systemd active/enabled，`/api/v1/version` 返回 build `1.0.0.20261215112738.nogit`，`/health`、`/ready` 200，证书 `CN=sulan-ndr`，`/opt/sulan-ndr` 全树零 pyc，`ndrctl doctor` PASS=22/WARN=0/FAIL=0；`admin` 行摘要升级前后均为 `[已脱敏]`（`must_change_password=0`、TOTP 未改），`users` 仅 `admin` 与验收临时账号（后清理）。
- **T55 实机功能验收**（临时账号/服务商/洞察/事件/广播/令牌/节点全部清理，审计保留）：① AI 服务商未勾 `allow_private` 时以本机地址创建被 422 SSRF 拒绝；勾选后新增本机 OpenAI 兼容 mock 服务商 201、测试连接 200（`latency_ms=17.3`）、设为默认；告警详情「AI 研判」按钮跳转 `/ai?tab=insights` 预填 `kind=alert_triage, ref_type=alert, ref_id=6`，确认生成真实洞察 `is_fallback=false, provider='T55 Mock 模型', verdict='suspicious', confidence=0.82`；事件 #1 预填 `incident_triage/incident/1`；删除服务商与洞察后 `/ai` 显示配置引导并生成降级洞察 `is_fallback=true, provider='fallback', verdict='likely_true_positive'`；无服务商时模型引导卡展示 DeepSeek/通义千问/Ollama/vLLM 示例。② 静默时段编辑器保存 `{enabled:true,start:'18:06',end:'20:06',timezone:'Asia/Shanghai',allow_priority:'high'}` 刷新后保持；`normal` 广播 201 状态 `suppressed/quiet_hours`，`high` 广播 201 状态 `pending`；恢复原设置后保存刷新保持 `{enabled:false,start:'22:00',end:'07:00',timezone:'Asia/Shanghai',allow_priority:'urgent'}`。路由静默开始/结束字段 `type=time`，时区/优先级控件可用。③ 本地语音面板枚举 3 个音色；选择音色、语速 1.3、音量 0.5 刷新后保持；试听无服务端 TTS 请求；模拟禁用 `speechSynthesis` 时提示「当前浏览器不支持语音合成（speechSynthesis），自动朗读与试听已禁用；播报仍可手动标记已读。」。④ 主机监控显示「部分主机监控指标不可用（降级运行）」并列出温度/风扇传感器提示。⑤ `/distributed` 部署指南 Drawer 读取 `probe-deploy-info`（包名、当前中心、aarch64/x86_64 切换、解包/安装命令、`--ca-cert`/`--insecure`、要求、复制按钮）。⑥ 探针：最终 `sulan-probe-1.0.0-linux-x86_64.tar.gz` 在主机经 `install-probe.sh --ca-cert --name t55-probe --interface ens192` 安装成功，systemd active、enroll 成功、节点 online、心跳刷新、真实 live 上报（中心近 24h 探针入库 82 批/53 条/150.4 KB、积压 2/丢弃 0），验收后 `uninstall --purge` 清理单元/程序/用户/数据，中心节点/令牌清理。
- **Playwright 浏览器验收**：无头 Chromium 登录临时管理员对最终构建 6 个页面 `/dashboard`、`/distributed`、`/system/host`、`/capture`、`/logs`、`/ai?tab=providers` 验证 `has_build=true`、无 console/page 错误、无「实时连接已断开，正在重连…」横幅；交互流程与最终截图位于 `output/capture/t55-*.png`（约 19 张），详见 `docs/UI_QA.md` §12。
- **清理与卫生**：清理临时账号 `t55_verify` 及 refresh_tokens/ws_tickets、临时广播/事件/节点/注册令牌、mock 服务商/洞察、AI mock 进程，AuditLog 保留；主机 `/tmp` 干净、仅 uvicorn 监听 9443；本地 `<临时目录>/t55_*` 与 `deploy/tests/.t55_*` 测试产物全部删除，仓库字节码为 0；保留 `dist/` 五包 + `SHA256SUMS` 与 `output/capture/t55-*.png`。
- **未验证边界**：真实 Docker 守护进程构建/运行；真实 aarch64 硬件；全页面逐项 CRUD/表单自动化浏览器交互；真实远程 AI/防火墙 live/IM/SMTP/公网特征库与 GeoIP 升级源；多探针并发、断网续传及升级命令实机回执。旧品牌自动迁移已移除（T41 历史迁移为记录）；T44 时点上 `install.sh upgrade` 回写失效初始口令的问题已由 T59 修复并在 T55 最终包/实机复验。

---

## 14. T64/T65 源码收口、ZIP 发布与管理/主机监控修复补充记录（2026-12-15）

> 本节为最新最终发布窗口的权威补充记录；§1–§13 保留为 T20–T55 历史时点记录。

- **源码/发布结构收口**：`backend/`、`frontend/`、`deploy/`、`scripts/`、`docs/`、`install.sh`、`VERSION`、`README.md` 等归拢至 `src/`；仓库根仅保留极简 `README.md` 索引、`manuals/`（`产品介绍.md`、`安装部署手册.md`、`操作手册.md`、`API文档.md`）、`releases/` 与 `.agent-teams/`。旧 `dist/` tar.gz 五包被仓库根 `releases/` 的 **五份 ZIP + `SHA256SUMS`** 取代。
- **ZIP 发布与安装**：`scripts/build-release.sh --arch all` 默认输出根 `releases/`，产出中心 x86_64/aarch64/offline-all 与探针 x86_64/aarch64 五个 ZIP（顶层 `sulan-ndr-1.0.0/` 或 `sulan-probe-1.0.0/`；offline-all 内嵌 `probe/` 双架构探针 ZIP）；`install.sh` 与 `install-probe.sh` 支持 `--bundle <zip>`（Linux 用 `python3 -m zipfile` 或内置安全解压，不依赖 unzip），独立探针 ZIP 自带 `install-probe.sh`。新增 `scripts/release_zip.py`（pack/extract/list/has-pyc）与发布敏感扫描（`scan_release_security.py` 支持 ZIP 递归 3 层）；对暂存目录与归档两处扫描，全部 10 个标签 `result=PASS, violations=0, extra_literal_hits=0`，零 pyc、零旧品牌、旧品牌文件名与文本在构建与 verify 双重断言。
- **本地门禁（T64/T65）**：后端全量 pytest **957 项全部通过**（0 failed/0 error/0 skipped，退出码 0）；前端 typecheck 0 错误、Vitest **47 文件 / 390 用例通过**、`npm run build` 成功；`verify_probe_install.sh` **PASS=145 / FAIL=0**（含 ZIP 安全解压、standalone `install-probe.sh --bundle ZIP --dry-run` 与安装/升级后 `app/LICENSE` 校验）。`verify_deploy.sh` 修复一处自有缺陷（ZIP 字节码清单断言条件写反，`release_zip.py has-pyc` 返回 0=干净）并清除 `docs/TLS_DECRYPTION.md` 一处旧品牌文案，之后对最终 `offline-all.zip` 运行 17 段隔离验证，结果见 `docs/DEPLOYMENT_VERIFICATION.md` T64 节。
- **T65 前端修复**：`HostTab.tsx`、`HostMonitorPage.tsx`、`DashboardPage.tsx` KPI 行统一为 `grid grid-cols-2 gap-3 md:grid-cols-3 2xl:grid-cols-6`（1440 宽度不再挤窄）；`hostMonitorCharts.ts` `BASE_GRID` 的 `right: 34`（网络/磁盘 I/O 图表同步），`hostMonitorUtils.test.ts` 新增/保留 3 个 `expect(opt.grid.right).toBeGreaterThanOrEqual(32)` 断言；前端 dist 重建为 `index-bQJB1hld.js`（1,823,266 B）与 `index-CuZ1C53V.css`（94,083 B），旧 bundle 清理。
- **MPL-2.0 开源许可（T64 补充）**：仓库根 `LICENSE` 与 `src/LICENSE` 为 Mozilla 官方 MPL-2.0 原文（16,726 字节、373 行、SHA-256 `fab3dd6bdab226f1c08630b1dd917e11fcb4ec5e1e020e2c16f83a0a13863e85`）；五份 ZIP 顶层均含唯一 `LICENSE`，`RELEASE.json` 写 `license=MPL-2.0`；`install.sh` 的 `copy_release_payload()` 与 `install-probe.sh` 的 staging 复制 `LICENSE` 到 `current/LICENSE` / 探针 `app/LICENSE`（缺失即拒绝安装），`verify_deploy.sh`/`verify_probe_install.sh` 断言存在、哈希、字节数、行数与条款。
- **T64 LICENSE 安装缺口修复与最终重建**：实机升级后发现 `/opt/sulan-ndr/current/LICENSE` 缺失（`install.sh copy_release_payload()` 未复制 LICENSE，且重写 `RELEASE.json` 未带 `license`），已修复两安装器并补见断言；同时修正 `verify_deploy.sh` 中 `MPL2_SHA` 定义在使用之后导致的 `unbound variable`（移至顶部常量区）。重建最终五 ZIP：构建 **`1.0.0.20261215132704.nogit`**，五包大小/SHA-256 以 `releases/SHA256SUMS` 为准（`offline-all` 81,912,650 B / `a1f08ae2...73d1c0`）；发布安全扫描 10 标签全部 PASS、0 违规（files 324/243/850）；`verify_deploy.sh` 17 段 **PASS=418 / FAIL=0（退出码 0）**；`verify_probe_install.sh` **PASS=145 / FAIL=0**。
- **T64 最终实机升级**：192.0.2.138（openEuler 24.03 LTS-SP2 x86_64）以最终 `releases/sulan-ndr-1.0.0-offline-all.zip` 执行远端 `sha256sum -c` → `python3 -m zipfile -e` 解压 → `bash install.sh upgrade --bundle /tmp/t64_release3/sulan-ndr-1.0.0-offline-all.zip --yes`（退出码 0）升级到 release `1.0.0-20261215-132902`（构建 `1.0.0.20261215132704.nogit`，备份 `pre_upgrade_1.0.0_20261215-132902.tar.gz`，旧 release 共 5 个保留）。验收：systemd active/enabled；`current/LICENSE` SHA-256 `fab3dd6b...863e85`（16,726 B/373 行）、`RELEASE.json` 为 `license=MPL-2.0`；`/health` 200（db ok、websocket 15.0.1、capture ready=true/raw_capture=true/simulated=false/receiving=true）、`/ready` 与 `/version` 200；HTTPS 安全头与 `meta ndr-build` 一致；`admin` 行摘要升级前后均为 `[已脱敏]`（与本次 pre-upgrade 备份 DB 计算值一致；`must_change_password=0`、`token_version=3`、users_total=2）；`ndrctl doctor` PASS=22/WARN=0/FAIL=0；`ndr.env` 无初始口令键；零 pyc/零旧品牌；远端 `/tmp/t64_release3` 与临时文件清理。更早的 T64 构建曾在同一主机完成临时用户 API/WS 回归（wss 连接 1→2→1、ping→pong、无效 ticket 101+4401）与 Playwright 复验 `/dashboard`、`/capture`、`/system/host`（1920/1440 无 console/page 错误与横向溢出，截图 `output/capture/t64-final-*.png`）；最终终包仅改 LICENSE 复制与安装器，未重跑临时账号/WS/Playwright。详细构建号、五包大小与 SHA-256 见 `docs/DEPLOYMENT_VERIFICATION.md` T64 节。
- **文档同步**：根 `README.md`、`src/README.md`、四本 `manuals/`、`docs/DEPLOYMENT.md`、`docs/OPERATIONS.md`、`docs/DEPLOYMENT_VERIFICATION.md`、`docs/QA_REPORT.md`、`docs/UI_QA.md`、`docs/RELEASE_SECURITY_CHECK.md`、`docs/CONTRACT_CHANGES.md`（t64 行）与模块文档同步为 ZIP/`releases/`/T64/T65 口径。
- **未验证边界**：真实 Docker 守护进程构建/运行、真实 aarch64 硬件、全页面逐项 CRUD/表单自动化浏览器交互、真实远程 AI/防火墙 live/IM/SMTP/公网升级源联动、多探针并发与断网续传；T65 布局修复由 typecheck/Vitest 与构建门禁覆盖，未在实机浏览器逐页复扫。

---

## 15. T66 在线安装 Python 依赖进度显示与本地重建补充记录（2026-12-15）

> 本节为 T66 发布窗口的历史补充记录（最新窗口为 §16 T75）；§1–§14 保留为 T20–T65 历史时点记录。**旧实验主机 `192.0.2.138` 已由用户取消，T66 未执行任何主机部署/升级，不以旧主机作证据。**

- **需求与实现**：在线安装（`install.sh install` 非 `--offline`）时展示 Python 依赖安装进度。新增 `src/deploy/lib/pip_progress.py`（纯标准库 Python 3.11，随发布包提供并安装到 `current/deploy/lib`，权限 755）：`--log <部署日志> --requirements <requirements.txt> [--lock <requirements.lock>] [--tty auto|on|off] -- <pip 命令>`。开始打印目标计数（requirements.txt 有效依赖 13 个、requirements.lock 固定版本 36 个）并声明不虚报百分比；流式解析 pip 输出，终端显示 `[pip]` 关键行（Collecting/Downloading/Using cached/Installing collected packages/Successfully installed/ERROR 等）与 `[pip 进度]` 阶段/已发现/已下载/已安装/当前/耗时；非 TTY 自动追加 `--progress-bar off`，TTY 追加 `--progress-bar on`，原始进度条块/控制字符不刷终端；pip 原始 stdout+stderr 逐字节**唯一**写入部署日志；失败保留真实 pip 退出码（安装整体退出 1）、终端打印 `[pip] ERROR…`、`[pip 失败] pip 退出码 N`、失败指引与日志末尾 20 行（仅终端、不回写日志避免重复）；成功输出 `[pip 完成]` 摘要；pip 无输出也正常完成；非 UTF-8/超长行不会崩溃。离线分支保持原 `run_step` 行为不变。
- **安装脚本与构建**：`src/install.sh` `prepare_python_env` 在线分支调用 helper，缺 helper 立即报错并 `return 1`；`validate_source` 在 native 在线源中要求 helper 存在；`copy_release_payload`/`install_management_files` 保留 helper 755；`src/scripts/build-release.sh` 为暂存包 `deploy/lib/pip_progress.py` 赋可执行权限；Windows 测试环境下对 shebang 脚本自动经 bash/sh 解释器执行（仅测试适配，Linux 真实 venv 不触发）。`bash -n` 对 `install.sh`、`verify_deploy.sh`、`mockbin/python3`、`scripts/build-release.sh` 全部通过；`py_compile` 通过。
- **测试设施与断言（不弱化既有）**：`deploy/tests/mockbin/python3` 的 mock venv pip 在线模式支持流式输出关键行、失败退出码 `MOCK_PIP_FAIL_CODE`、无输出 `MOCK_PIP_NO_OUTPUT=1`、TTY 条形块 `MOCK_PIP_TTY_BAR=1`、stderr 混流 `MOCK_PIP_STDERR=1`，离线分支行为不变；`verify_deploy.sh` 新增第 17 节共 **75 条断言**（在线安装成功/失败/无输出、TTY 与非 TTY、真实 Python 子进程退出码 7 与异常字节/超长行、终端不回显 WARNING/原始日志唯一、日志不重复 ERROR、helper 存在且可执行、发布/安装目录零 pyc）。
- **发布物**：重建五 ZIP 与 `SHA256SUMS`（`sha256sum -c` 全部 OK），构建 **`1.0.0.20261215142428.nogit`**；大小/SHA-256 见 `docs/DEPLOYMENT_VERIFICATION.md` T66 节与仓库根 `releases/SHA256SUMS`；发布敏感扫描 10 标签全部 PASS（staging/archive x86_64/aarch64 files=325 archives 0/1；探针 files=243 archives 0/1；offline-all files=851 archives 2/3；`violations=0`、`extra_literal_hits=0`），零 pyc、零旧品牌。
- **验证结果**：`verify_deploy.sh` 对最终 `offline-all.zip`（从该 ZIP 解压出的冻结源码树，避免并行任务改写共享 `src` 干扰）运行 18 段（1–17 + 2b）**PASS=493 / FAIL=0，退出码 0**（`VERIFY_RC=0`）；`verify_probe_install.sh` 对最终探针 ZIP **PASS=145 / FAIL=0**；`verify_wheelhouse.py --lock` 双架构各 36 wheel PASS。T66 未改后端/前端/冒烟代码，后端 pytest 957 passed、前端 tsc 0/Vitest 47 文件 390 用例、冒烟 88/88 为 T64/T65 最近全量实测。
- **未验证边界与目标变更**：**旧实验主机 `192.0.2.138` 已由用户取消，T66 未升级任何真实主机**；在线公网 pip 与真实 TTY 进度尚未在真实 Linux 主机验收；真实 Docker、aarch64、全页面逐项 CRUD/表单、真实外部联动与多探针并发/断网续传仍未验证。

---

## 16. T75 系统内离线升级部署侧与本地重建补充记录（2026-12-16）

> 本节为最新发布窗口的权威补充记录；§1–§15 保留为历史时点记录。**旧实验主机 `192.0.2.138` 已由用户取消，T75 未执行任何主机部署/升级；新正式目标主机 `203.0.113.10`（`198.51.100.20`）仅完成 T73 只读预检，尚未部署。**

- **需求与实现（部署侧 T75）**：新增 `src/deploy/offline_upgrade_helper.py`（纯 Python 3.11 标准库 root 助手，从自身路径推导 `<install_home>`）与 `src/deploy/systemd/sulan-ndr-offline-upgrade.path.in`/`service.in`。安装器在 `<install_home>/upgrade/` 下创建 `jobs/queue/files/status/logs`，部署 helper 与 systemd path/service 单元；`ConditionPathExists` 仅在 helper 存在时触发，旧发布包缺失 helper/模板时兼容跳过并告警。systemd path 监控 `upgrade/queue`，作业触发器为 `*.trigger`，由 root 助手校验（ZIP SHA-256、防路径穿越/绝对路径/符号链接/加密条目、`RELEASE.json` 产品/许可证/VERSION/目标版本/架构、LICENSE 哈希、wheelhouse 完整性等），串行锁执行并调用 `install.sh upgrade --bundle <zip> --yes`，对输出脱敏（口令/令牌等）与截断（50 行/8KB），状态写入 jobs（`succeeded/rolled_back/failed` 等状态机依赖日志标记），支持原子回滚。后端队列 API 由 T74 提供（`GET/POST /api/v1/system/upgrade/offline*`，见 `docs/API.md` §17.9 与 `docs/modules/system.md` §18.7）。
- **安装/卸载与兼容**：`src/install.sh` 复制 helper/systemd 模板并 chmod helper 755、创建 `upgrade` 目录与 `NDR_INSTALL_HOME`、chown 记录；卸载清理两个 offline 单元与触发器、停用 path 单元；旧包不含 helper/模板时安装成功且不声称已安装离线升级能力。
- **测试设施与断言（不弱化既有）**：新增 `src/deploy/tests/verify_offline_upgrade.py` 独立自测 harness（标准库，临时目录自动清理），覆盖成功状态机/阶段/清理、脱敏/50 行/8KB、超长行、rc1 回滚、rc5 失败、rc0 清单不一致、SHA/路径穿越/绝对路径/加密/缺 LICENSE/产品/许可证/VERSION/目标版本/架构/坏 wheel/坏 zip/坏文件名/损坏 ZIP/schema/多顶层/符号链接条目（平台允许时）、非法 trigger、并发串行等；自测结果 **PASS=109 / FAIL=0**。`verify_deploy.sh` 新增第 18 节（含 helper 自测 109 项）覆盖安装产物/权限/标准库/语法/systemd 模板内容/mock systemd 启用、卸载、旧包兼容、零 pyc。
- **发布物**：重建五 ZIP 与 `SHA256SUMS`（`sha256sum -c` 全部 OK），构建 **`1.0.0.20261216003137.nogit`**；大小/SHA-256 见 `docs/DEPLOYMENT_VERIFICATION.md` T75 节与仓库根 `releases/SHA256SUMS`；发布敏感扫描 10 标签全部 PASS（staging/archive x86_64/aarch64 files=333 archives 0/1；探针 files=246 archives 0/1；offline-all files=865 archives 2/3；`violations=0`、`extra_literal_hits=0`），零 pyc、零旧品牌。
- **验证结果**：`verify_deploy.sh` 对最终 `offline-all.zip`（从该 ZIP 解压出的冻结源码树）运行 19 段（1–18 + 2b）**PASS=661 / FAIL=0，退出码 0**（`VERIFY_RC=0`）；`verify_probe_install.sh` 对最终探针 ZIP **PASS=145 / FAIL=0**；`verify_wheelhouse.py --lock` 双架构各 36 wheel PASS；T75 定向回归 core + system 离线升级 + intel **136 passed（收集 136、退出码 0）**；后端全量 957 / 前端 tsc 0 / Vitest 47 文件 390 用例 / 冒烟 88 为历史最近全量实测。
- **未验证边界**：**旧实验主机 `192.0.2.138` 已取消，T75 未升级任何真实主机**；新正式主机仅 T73 只读预检；真实 Linux systemd path 单元触发、真实主机经 `upgrade/queue` 离线升级、aarch64、Windows 符号链接条目未实机验证；真实 Docker、aarch64、全页面逐项 CRUD/表单、真实外部联动与多探针并发/断网续传仍未验证。


---

## 17. T67–T80 新功能与 T72 最终发布、新主机实机验收记录（2026-12-16）

> 本节为当前最新发布窗口的权威补充记录；§1–§16 保留为 T20–T75 历史时点记录。旧实验主机 `192.0.2.138` 已由用户取消，不再作为任何当前证据。

- **源码与发布结构**：本窗口包含 release edition 全链路（构建剥离演示种子/演示 PCAP/演示脚本、`RELEASE.json`/`ndr.env`/探针 edition=release、release 隐藏演示入口与拒绝演示任务）、环境门控（`response.live_enabled` / `host.ops_enabled` 的环境变量+设置双门控、设置页锁定引导、API 409 带 details）、内置特征库升级源（ET Open/URLhaus 不可删除与核心字段锁定、真实下载转换激活/回滚）、内置 IOC 订阅源（3 源、不可删除、许可证/归属、测试/同步）、系统内离线整机升级（T74 后端队列 + T75 root helper/systemd 单元 + T76 升级页上传 ZIP/SHA、428 确认、进度/重启恢复/失败回滚/历史）。
- **T72 实机发现并修复**：① `offline_upgrade.py` 与 `deploy/offline_upgrade_helper.py` 的 `ALLOWED_EDITIONS` 均缺 `release`，正式包在控制台提交 422 `EDITION_INVALID`；两处加入 `release`，新增后端 release 合法包测试与 helper 自测（bogus 拒绝 + release 成功，自测 115 项）。② root helper 以 UMask 0027 新建 release 权限 750/640 root:root，运行用户 `ndr` 访问触发 `CHDIR Permission denied`；`install.sh` `prepare_release` 归一化 releases/release 755 并 `chmod -R u+rwX,go+rX`，单元 `UMask=0022`，`verify_deploy.sh` 新增 18.1 UMask 断言与 18.5（`umask 077`）安装回归及 mock `chmod` 记录。③ `probe-deploy-info` 仍返回 tar.gz/`tar -xzf`，统一为 `.zip`/`python3 -m zipfile -e` 并同步测试、API/部署/前端部署指南文案。
- **本地门禁（最终业务代码）**：`verify_deploy.sh` 对最终 `offline-all.zip` 解压冻结树 **19 段 PASS=680 / FAIL=0**；`verify_probe_install.sh` **PASS=150 / FAIL=0**；wheelhouse `--lock` PASS（双架构各 36 wheel）；后端全量 pytest **1023 passed、31 deselected（重复 wrapper 收集去重）、0 failed/error/skipped、3 warnings**；`smoke_backend.py --no-markdown` **88/88**（32.8s）；前端 tsc 0、Vitest **63 文件/497 用例**、build 成功（`index-CUAAQQPE.js` / `index-Dnmq5ZNP.css`）；发布扫描 10 标签 0 违规（中心 319、探针 233、offline-all 825），零 pyc/零旧品牌；OpenAPI/API 文档对账（T67/T68/T69/T74/T79 端点与字段）。
- **新主机 203.0.113.10 部署与升级**：按 T73 预检（openEuler 24.03 LTS-SP4 x86_64、6C/30Gi、Python 3.11.6、SELinux Enforcing、管理口 `enp2s0f0`、采集口 `enp2s0f1`）从既有 `/opt/sulan-ndr` release `1.0.0-20261215140854` 升级；上传最终 offline-all ZIP，远端 `sha256sum -c` 与解压后 `sudo install.sh upgrade --bundle <zip> --yes` 退出码 0；systemd active/enabled、`/version`（build `1.0.0.20261216033959.nogit`、name `Sulan NDR`、edition `release`）、`/health` capture live `enp2s0f1` receiving、WebSocket `websockets 15.0.1`、`/ready` 200、文档路由 404；HTTPS 证书 CN=sulan-ndr（SAN 含 203.0.113.10、127.0.0.1、localhost、localhost.localdomain）与 CSP/HSTS/X-Frame-Options/nosniff/Referrer-Policy、HTML no-cache、assets immutable；启用并配置 firewalld（public zone 放通 9443/tcp、5514/udp、5514/tcp）；`ndrctl doctor` PASS=22/WARN=0/FAIL=0；`ndr.env` 600 ndr:ndr、`NDR_EDITION=release`、无失效初始口令键；`current/LICENSE` 与 MPL-2.0 一致；安装目录零 pyc/零旧品牌；既有 `admin`（id=1，`must_change_password=0`）密码散列摘要升级前后不变（仅内存摘要比对）；临时管理员 `t72_verify`（id=2）验收用。
- **系统内离线升级真实流程**：管理员浏览器打开 `/system/upgrade`，上传最终 `sulan-ndr-1.0.0-offline-all.zip` 并匹配 `SHA256SUMS`；提交 428 自动申请确认令牌、确认弹窗（标题“确认执行离线整机升级？”、文件名/短 SHA/影响说明/确认令牌有效期）；点击确认后作业进入队列并经历 queued→validating→upgrading→restarting→succeeded；服务重启期间页面显示“服务正在重启，等待恢复后继续…”并自动恢复轮询，成功后显示“升级成功，系统已切换到新版本”与刷新入口；升级生成自动备份 `pre_upgrade_*`、旧 release 保留、写入 `system.offline_upgrade.*` 审计、临时上传 ZIP 清理；升级后 `install.json`/`current/RELEASE.json`/`/version` 一致。具体最终构建证据与清理结果见 `docs/DEPLOYMENT_VERIFICATION.md` §5.2 与 `docs/UI_QA.md` §19。
- **新功能实机验收**：环境门控设置页锁定与引导、`PUT /system/settings` 开启受门控键返回 409 `LIVE_MODE_DISABLED` / `HOST_OPS_DISABLED`（details 含 env_enabled/setting_key/required_for/how_to_enable）；内置升级源 2 条带内置标签、无删除、核心字段锁定、UI 测试 URLhaus 正常，ET Open 真实公网升级（`download` success、激活 `etopen-*`）并回滚回 `1.0.0-builtin`；IOC 订阅源 3 个内置卡片无删除、Emerging Threats 真实测试 HTTP 200 解析 1787 条；release edition 下采集弹窗无 demo 选项、`/system/info` demo_mode=false；AI 本地降级、2FA、静默时段、语音、探针部署指南 ZIP、实时大屏、4 主题持久化与顶栏 WebSocket 连接正常；Playwright 全量 **38 项检查通过、42 张最终 `t72-*.png`（升级流程 12 + UI 31 次/30 个唯一文件）**，1366/1440/1920 无横向溢出、无 console/page error、无重连横幅（详见 `UI_QA.md` §19）。
- **清理**：主机临时管理员 `t72_verify` 及 refresh_tokens/ws_tickets/api_tokens 已删除（审计保留）、最终仅 `admin` 用户；`/tmp/t72_*` 临时包/解压目录/脚本日志清理；试运行作业/备份清理，保留最终升级证据/升级前备份/旧 release；本地 `Temp/t72_*` 与旧试验截图前缀清理，仅保留最终 `output/capture/t72-*.png`；仓库 `src` 零 pyc；临时 SSH/SFTP helper 已删除；`releases/` 五 ZIP+SHA256SUMS 保留。
- **未验证边界**：真实 Docker 守护进程；真实 aarch64 硬件；多探针并发/断网续传/长时间采集稳定性；真实第三方 IM/邮件/SMTP、防火墙 live 外呼与设备联调、远程 AI（仅本地降级与历史 mock）、公网 GeoIP 下载与在线公网 pip（安装机 pypi 超时，使用离线包/镜像）；ET Open 以外其余 IOC 源逐条真实同步入库（Emerging Threats 仅测试探测、未同步入库）；全页面逐项 CRUD/表单自动化；systemd path 不经控制台直接触发与跨大版本升级；公网安全组/上游网络策略非主机内可验证项；生产 CA 证书替换（当前自签 CN=sulan-ndr）。
