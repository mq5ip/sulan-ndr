# 溯澜 NDR 全系统静态代码安全审计与质量审查（T31）

- 审计任务：t31（全系统静态代码安全审计与质量审查），产出本报告供 T32 修复与复测使用。
- 审计日期：2026-12-15
- 审计方式：只读源码审查（人工阅读 + 只读 grep/glob + 本地只读扫描）；**未修改任何应用代码、测试或部署脚本，未执行任何写操作类测试或网络扫描**。
- 本报告是**静态审计结论**：标记为「需动态验证」的条目需要在隔离环境用测试或运行验证后再定论。

## 1. 结论摘要

| 严重级别 | 数量 | 说明 |
| --- | --- | --- |
| Critical | 0 | 未发现无需认证即可 RCE/提权/直接泄露核心凭据的问题 |
| High | 1 | S-01 WebSocket 鉴权绕过 API Token scope/role 限制并默认订阅全部事件主题 |
| Medium | 6 | S-02 ~ S-07（下表；S-06/S-07 视运营假设可为 Low/Medium） |
| Low | 11 | S-08 ~ S-11、Q-01 ~ Q-06、Q-09 |
| Info/卫生 | 4 | S-12、Q-07、Q-08、Q-10 |
| 合计 | 22 | 安全缺陷 S-01~S-12（12 条）+ 质量/卫生 Q-01~Q-10（10 条） |

High 发现 S-01 已在审计过程中先行口头报告给 captain；其余发现随本报告提交。

**总体评价**：后端整体安全基线较好——所有业务路由均经 JWT/API Token + RBAC 依赖保护，密码使用 PBKDF2-HMAC-SHA256，API Token 仅存哈希且按资源 scope 限制，SQL 访问全部参数化，无 shell=True/eval/exec/pickle，文件读取有路径遍历防护，响应处置具备 simulated/live 多重门控与审批确认，通知/AI 出站具备 SSRF 校验。主要风险集中在**认证边界一致性（WS 与 HTTP 不一致）**、**代理头信任**、**导出/外部系统交互的注入面**以及若干加固项。

## 2. 审计范围

| 范围 | 规模（约） | 审计深度 |
| --- | --- | --- |
| backend/app/core（21 模块） | 3,301 行 | 逐文件阅读：config/security/db/deps/errors/pagination/time/audit/events/ws/scheduler/confirm/version/bootstrap/alerts/stats/routing/schemas/settings_service/logging_config/__init__/main.py |
| backend/app/domains（17 个已加载域） | 64,884 行（含 core） | 路由依赖 AST 扫描 + 模式扫描（SQL 拼接、命令执行、反序列化、路径、网络、密钥、CSV 等）+ 重点域精读：auth、detection、signatures、response、intel、ai、notifications、capture、logs、system、distributed、probe、network、search、assets、incidents、analytics |
| backend/app/models + seeds | 3,357 行 | 关键模型字段/枚举核对 |
| backend/probe | 1,452 行 | client/queue/collector 重点阅读 + 模式扫描 |
| backend/tests（77 文件） | 25,638 行 | 测试卫生扫描（skip/xfail、临时目录、真实网络、EICAR）与 conftest 审阅 |
| frontend/src（208 文件） | 43,869 行 | 危险 DOM sink、路由守卫、token 存储、下载文件名、401 刷新与 WS 重连、安全相关组件抽查 |
| deploy/、install.sh、scripts/ | 约 3,000+ 行 | 逐段阅读 install.sh 关键函数（解包、备份恢复、凭据处理）、systemd unit、Dockerfile、nginx.conf、backup.py、探针部署脚本 |
| docs/ | 契约文档 | API.md、ARCHITECTURE.md、DEPLOYMENT.md 与代码一致性抽查 |

### 2.1 覆盖清单（主要文件）

- 认证与授权：`backend/app/core/security.py`、`backend/app/core/deps.py`、`backend/app/domains/auth/{router,service,schemas}.py`、`backend/app/core/ws.py`、`backend/app/core/confirm.py`
- 数据与事务：`backend/app/core/{db,alerts,events,scheduler,settings_service,pagination,time,audit}.py`、`backend/app/models/*.py`
- 检测与特征库：`backend/app/domains/detection/*`、`backend/app/domains/signatures/*`、`backend/app/domains/signatures/data/{ips_builtin,av_builtin}.json`
- 响应处置：`backend/app/domains/response/{service,adapters,router,schemas}.py`、`backend/app/domains/system/hostops.py`
- 情报/网络/通知/AI：`backend/app/domains/intel/{providers,lookup,router,ioc_service}.py`、`backend/app/domains/network/{executor,service,router}.py`、`backend/app/domains/notifications/{channels,service,router}.py`、`backend/app/domains/ai/{providers,service,router,context}.py`
- 采集与文件：`backend/app/domains/capture/{storage,file_carver,service,analyzer,http_parser,bpf,interfaces}.py`、`backend/probe/*`
- 日志/搜索/资产/系统：`backend/app/domains/logs/{service,parser,router}.py`、`search/service.py`、`assets/service.py`、`system/{geoip,hostops,router}.py`
- 事件与情报关联：`backend/app/domains/incidents/rules.py`、`analytics/detectors.py`、`backend/app/core/alerts.py`
- 前端：`src/lib/search.ts`、`src/app/guards.tsx`、`src/pages/login/LoginPage.tsx`、`src/api/ops/download.ts`、`src/api/session.ts`、`src/api/http.ts`、`src/pages/detection/AvSignaturesTab.tsx` 及对所有 src 的危险模式扫描
- 部署：`install.sh`、`deploy/systemd/sulan-ndr.service.in`、`deploy/Dockerfile`、`deploy/docker-compose*.yml`、`deploy/docker-entrypoint.sh`、`deploy/backup.py`、`deploy/probe/{run_probe.sh,demo_dual_probe.py,probe.env.example}`、`frontend/nginx.conf`、`scripts/{start-windows.bat,smoke_backend.py,ndrctl}`

## 3. 审计方法与限制

已执行（均为只读）：
1. 关键文件逐行阅读（core 全部、auth、response、intel、notifications、ai、detection、signatures、capture 存储/解析、probe、install.sh/部署脚本、前端核心库）。
2. 模式扫描：`shell=True`/`os.system`/`os.popen`/`eval(`/`exec(`/`pickle`/`yaml`/`marshal`、`subprocess`、`zipfile`/`tarfile`、`chmod`、`debug=True`、`traceback`、`TODO/FIXME`、`verify=False`、`re.compile`、CSV 导出、DB 文本 SQL 拼接（仅 main.py 的 PRAGMA/SELECT 1）、前端 `innerHTML`/`dangerouslySetInnerHTML`/`eval`/`new Function`/`srcdoc`、`skip`/`xfail`、`EICAR` 残留。
3. 路由依赖分析：对 `backend/app/domains/*/router.py` 做 AST 遍历（统计并列出公开端点/探针认证端点），确认 305 个路由中仅 `/auth/login`、`/auth/refresh`、`/system/version` 为公开端点（/health、/ready、/version 位于 core main.py）；`/probe/*` 使用 `X-Probe-Id`/`X-Probe-Secret` 与 `hmac.compare_digest` 校验，`/probe/enroll` 使用一次性哈希令牌。
4. 对可疑点做二次阅读确认（例如 CSV 导出、WS 鉴权、SSH 适配器、模板渲染、SSRF 校验、tar 解包）。

**未执行/限制**：
- 未运行应用、未执行任何动态渗透/越权请求、未对真实设备或外部网络发包（只读审计）；因此部分结论标注「需动态验证」。
- `pip-audit` 未安装，未能对 Python 依赖做漏洞库比对（**依赖供应链审计未验证**）；`npm audit` 未能离线完成（无可用结果），同样未验证。`requirements.txt` 仅声明下界（如 `fastapi>=0.115`、`sqlalchemy>=2.0`），无锁文件与哈希校验。
- 前端 208 个文件、后端 64k 行代码未逐行精读，采用重点精读 + 全量模式扫描 + 路由依赖扫描；业务逻辑正确性（如状态机、计算口径）不在本次安全审计深度内。
- 审计过程中未修改任何应用代码、测试、部署脚本，也未创建临时文件；仅新增本报告 `docs/CODE_REVIEW.md`。

## 4. 发现汇总

### 4.1 安全缺陷

| ID | 级别 | 区域 | 位置 | 问题 | 修复优先级 |
| --- | --- | --- | --- | --- | --- |
| S-01 | High | core/ws、鉴权 | backend/app/core/ws.py:129,177,211,223-230,231-242,263-271 | WebSocket 绕过 API Token scope/role 限制且默认订阅全部主题 | P0 |
| S-02 | Medium | core/audit、auth | backend/app/core/audit.py:42-58；backend/app/domains/auth/service.py:155,198-200 | 无条件信任 X-Forwarded-For：登录限流绕过 + 审计 IP 伪造 | P1 |
| S-03 | Medium | auth 登录限流 | backend/app/domains/auth/service.py:67-97,200 | 限流字典无清理/无上限，key 含用户名，未认证请求可耗尽内存；多 worker 各自计数 | P1 |
| S-04 | Medium | 多域 CSV 导出 | backend/app/domains/logs/service.py:1354-1359；auth/service.py:820-830；assets/service.py:1215-1216,1249-1250；system/geoip.py:537-538；intel/ioc_service.py:815-816 | CSV 公式注入未中和（仅 search 域做了中和） | P1 |
| S-05 | Medium | response SSH 适配器 | backend/app/domains/response/adapters.py:501-502 | `paramiko.AutoAddPolicy()` 不校验设备主机密钥，live 模式可被 MITM | P1 |
| S-06 | Medium | response 模板渲染 | backend/app/domains/response/adapters.py:80-94,107-132,545；response/service.py:774-803 | 模板参数未按 shell 上下文转义，目标值校验过宽，admin 模板可被注入命令到防火墙 CLI | P1 |
| S-07 | Medium | intel 提供方 | backend/app/domains/intel/providers.py:53-79,627-635,638-650 | admin 可配任意 http(s) base_url/url_template，无内网/元数据地址限制，且 `follow_redirects=True`；analyst 触发查询时可 SSRF | P1 |
| S-08 | Low | 通知/出站 SSRF | backend/app/domains/notifications/channels.py:110-136,263-289 | 仅校验 URL 字面量与主机名，未解析域名校验实际 IP（DNS rebinding / 域名指向 127.0.0.1 可绕过），且允许 http（凭据明文/SSRF 面） | P2 |
| S-09 | Low | 默认凭据 | backend/app/core/config.py:64-69；install.sh:640,925；scripts/start-windows.bat:68；scripts/smoke_backend.py:47 | 默认管理员口令硬编码；安装脚本明文写入 env 并注入进程环境；改密/初始化后未清理 | P2 |
| S-10 | Low | 安全响应头/令牌存储 | backend/app/main.py:200-206,269-271；frontend/nginx.conf:28-31；frontend/src/api/session.ts:38 | 应用层缺 CSP/HSTS/X-Frame-Options；/docs 与 OpenAPI 生产暴露；长期 refresh token 存 localStorage | P2 |
| S-11 | Low | 会话失效 | backend/app/core/deps.py:172-221；backend/app/domains/auth/service.py:320,352,460,492-494,638 | 登出/改密/用户重置密码/降级不吊销 API Token 与已签发 access JWT；WS 建立后不复核 | P2 |
| S-12 | Info | 部署/代理 | deploy/systemd/sulan-ndr.service.in:10,13 | `--proxy-headers --forwarded-allow-ips 127.0.0.1` 而服务绑定 0.0.0.0:9443，代理头信任策略与应用层需一致 | — |

### 4.2 质量 / 正确性问题

| ID | 级别 | 区域 | 位置 | 问题 | 修复优先级 |
| --- | --- | --- | --- | --- | --- |
| Q-01 | Low | 审计事务 | backend/app/core/audit.py:60-128 | `write_audit` 用 savepoint 随主事务提交，主事务回滚则审计丢失；写入失败被吞；操作失败但审计已写 success 的风险需核对 | P2 |
| Q-02 | Low | scope 默认放行 | backend/app/core/deps.py:82-93 | 未列入 `_SCOPE_RESOURCE_MAP` 的路径直接跳过 scope 校验，新增路由易漏；建议默认拒绝或启动时校验 | P2 |
| Q-03 | Low | require_role 语义 | backend/app/core/deps.py:244-262 | 多角色参数取最小阈值（`min`），与直觉的「满足任一所列角色」不同；当前调用均为单角色，属潜在陷阱 | P3 |
| Q-04 | Low | API Token 与改密限制 | backend/app/core/deps.py:172-221；backend/app/domains/auth/service.py:638 | API Token 不检查 `must_change_password`，被强制改密的账号可用旧 API Token 继续访问 | P2 |
| Q-05 | Low | 前端下载文件名 | frontend/src/api/ops/download.ts:9-18,90-106 | `Content-Disposition` 解析的文件名未清洗控制字符/路径分隔符即赋给 `a.download` | P3 |
| Q-06 | Low | 自定义正则 ReDoS | backend/app/domains/detection/ids_engine.py:647；backend/app/domains/signatures/validation.py:330 | 用户/导入的 IDS 规则与特征库 regex 仅校验可编译，无长度/复杂度/超时限制，在事件热路径执行；analyst 可配置灾难性回溯使事件消费卡死 | P2 |
| Q-07 | Info | 探针通信 | backend/probe/client.py:29-30 | 中心地址缺 scheme 时自动补 `http://`，凭据可能明文传输；enroll 令牌经命令行参数传入（进程列表可见） | P3 |
| Q-08 | Info | 依赖供应链 | backend/requirements.txt；frontend/package.json | 仅下界版本、无锁文件/哈希；pip-audit 未安装、npm audit 未完成，依赖漏洞审计未验证 | P2 |
| Q-09 | Low | 工作区卫生 | 根目录 `_probe_out.txt`、`_pytest_run_tmp/`、`backend/.pytest_tmp/`、`backend/.pytest_cache/`、`backend/__pycache__/`、`deploy/probe/demo_evidence.log` | 遗留调试/测试产物（`_probe_out.txt` 含旧 pytest 失败日志与默认口令提示行）；仓库无根 `.gitignore` | P3 |
| Q-10 | Info | 测试卫生 | backend/tests/* | 未发现 `skip`/`xfail`；EICAR 字样仅出现在 `backend/tests/core/test_eicar_hygiene.py`（断言不存在，不含完整特征串）；app 域/内置库/前端/部署/脚本均无 EICAR 命中 | — |

## 5. 详细发现

### S-01【High】WebSocket 绕过 API Token scope/role 限制并默认订阅全部主题

- **位置**：`backend/app/core/ws.py:129`、`:177`、`:211`、`:223-230`、`:231-242`、`:263-271`。
- **问题**：
  - HTTP 侧 API Token 在 `get_current_user` 中按 `min(token.role, user.role)` 取有效角色，并通过 `_SCOPE_RESOURCE_MAP` 校验资源 scope；但 WS 的 `_resolve_ws_auth` 对 `tj_` 前缀 token 仅调用 `authenticate_api_token`，返回 `WSAuth(role=user.role, ...)`，**既未取 min(token.role, user.role)，也未携带/校验 token scopes**（`ws.py:223-230`）。
  - `connect()` 对所有连接默认 `topics=set(ALL_WS_TOPICS)`（`ws.py:129`），`broadcast()` 仅判断 `topic in conn.topics`（`ws.py:177`），不区分角色或 scope；客户端还可通过 `subscribe` 帧订阅任意 `ALL_WS_TOPICS` 中的主题（`ws.py:263-271`）。
  - token 可经 URL 查询参数 `?token=` 传递（`ws.py:211`）。
  - JWT 分支（`ws.py:231-242`）不检查 `must_change_password`，也不检查用户角色变化/停用后的存量连接。
- **影响**：任何有效 API Token（例如只授 `alerts:read` 的自动化令牌，或角色为 viewer 的令牌）都能连接 `/api/v1/ws` 并默认接收全部事件流：`alerts`、`incidents`、`broadcasts`、`probes`、`capture`、`responses`、`notifications`、`ai`、`stats`、`signatures`、`logs`。事件载荷含敏感业务数据（例如 `log.ingested` 载荷含 `src_ips/dst_ips/hosts/users`，见 `backend/app/domains/logs/service.py:912-926`）。这使受限 API Token 的 scope 隔离失效（凭据泄漏时影响扩大）。
- **触发条件**：持有任一有效 `tj_` API Token（或 JWT）；WebSocket 握手携带该 token 即默认订阅所有主题。
- **修复建议**：
  1. `_resolve_ws_auth` 对 API Token 复用 `get_current_user` 的角色/scope 计算：`effective_role = min(token_row.role, user.role)`，把 `scopes` 放入 `WSAuth`；对 JWT 检查 `must_change_password`，并在连接生命周期内复查用户停用/改密。
  2. 为 `ALL_WS_TOPICS` 建立 topic → 所需资源 scope/角色映射；`connect()` 默认只订阅该连接有权访问的主题，`subscribe` 帧逐主题校验，`broadcast` 前再次校验。
  3. 优先从 `Authorization`/`X-API-Key` 头读取凭证；若保留 query 参数，nginx 对该 `location` 关闭 access_log 或脱敏 `$request`。
  4. 在 token 过期/吊销、用户改密或停用时主动关闭相应 WS 连接（当前仅在 `access_exp` 到点时关闭）。
- **建议测试**：仅含 `alerts:read` scope 的 token 连接 WS 后订阅 `logs` 被拒且收不到事件；viewer 角色的 API Token 无法获得管理员范围事件；`must_change_password=True` 的 JWT 握手被 4401 拒绝；API Token 过期/吊销后的存量连接被关闭。

### S-02【Medium】无条件信任 X-Forwarded-For 导致登录限流绕过与审计 IP 伪造

- **位置**：`backend/app/core/audit.py:42-58`（`client_ip` 取 XFF 首跳）；`backend/app/domains/auth/service.py:155,198-200`（登录限流键 `f"{ip}|{username.lower()}"`）。
- **问题**：`client_ip()` 在任意请求中优先取 `X-Forwarded-For` 第一个值，不校验该请求是否来自可信代理、也不校验值的格式。登录限流与审计日志都使用它。直接访问后端（systemd 绑定 0.0.0.0:9443，见 `deploy/systemd/sulan-ndr.service.in:10,13`；nginx 示例中 `X-Forwarded-For $proxy_add_x_forwarded_for` 也只是追加）时，攻击者每次请求换一个 XFF 值即可绕过每 IP 每分钟 10 次的限流；也可伪造审计日志中的来源 IP。
- **影响**：在线暴力破解防护可被绕过（仅剩按 `ip|username` 维度的限流，换 IP 头即换桶）；审计溯源数据可被伪造。
- **修复建议**：仅在 `request.client.host` 属于配置的可信代理列表（新增设置如 `NDR_TRUSTED_PROXIES` / `security.trusted_proxies`，默认空）时才解析 XFF，并从右往左取第一个不可信地址；或依赖 uvicorn 的 `--forwarded-allow-ips` 且由配置显式约束。对 XFF 值做 IP 解析校验（非法则忽略）。
- **建议测试**：伪造 `X-Forwarded-For: 1.2.3.4` 的连续登录失败在第 11 次仍返回 429，且审计 IP 记录为真实对端地址；可信代理配置下能正确取到客户端 IP。

### S-03【Medium】登录限流内存状态无清理、无上限，多 worker 不共享

- **位置**：`backend/app/domains/auth/service.py:67-97`（`LoginRateLimiter`），`:200`（key 由请求中的 username 与 IP 组成）。
- **问题**：`_hits: dict[str, deque[float]]` 只在 `check()` 时清理当前 key 的过期时间戳，从不删除空 key；每个新出现的 `ip|username` 组合都会创建一个字典条目并永久保留。未认证攻击者用随机用户名请求 `/auth/login` 即可让该字典无界增长（同时每个用户名还可能在数据库中触发登录失败逻辑/审计写入）。此外计数为进程内状态，多 worker / 分布式部署下实际限额成倍放大。
- **影响**：内存缓慢耗尽（DoS）；多进程部署下限流不准确。
- **修复建议**：使用有界 LRU + TTL（定期清扫过期 key 或采用滑动窗口带全局上限）；对用户名做长度/字符校验；多 worker 场景改用共享存储（如数据库/Redis）。
- **建议测试**：连续提交大量随机用户名后，限流器字典大小不超过设定上限；过期 key 被清除；同一 IP 不同用户名的限流语义符合预期。

### S-04【Medium】多入口 CSV 导出未做电子表格公式注入中和

- **位置**：`backend/app/domains/logs/service.py:1354-1359`（日志导出）；`backend/app/domains/auth/service.py:820-830`（审计日志导出）；`backend/app/domains/assets/service.py:1215-1216,1249-1250`；`backend/app/domains/system/geoip.py:537-538`；`backend/app/domains/intel/ioc_service.py:815-816`。对照：`backend/app/domains/search/service.py:966-970,1006` 已实现 `_safe_csv_cell` 并在导出时使用，说明团队已有防护先例，但只用于搜索导出。
- **问题**：上述导出直接 `csv.writer.writerow(...)` 写入用户/流量可控字段（日志 message、user_agent、path、username、IOC、资产字段等），未对以 `=`、`+`、`-`、`@`、Tab、CR 开头的文本单元格加前缀。
- **影响**：攻击者可在日志/UA/IOC 等字段植入 `=cmd|' /C calc'!A0`、`=HYPERLINK(...)` 等公式，管理员导出 CSV 并用 Excel/WPS 打开时触发公式执行或数据外泄（CSV Injection）。
- **修复建议**：抽取公共 `safe_csv_cell()`（对 `= + - @ \t \r` 前缀加 `'`）放入 core 工具模块，所有 CSV 导出统一使用；或导出时对文本单元格统一加前缀。
- **建议测试**：构造含 `=2+5` 的日志/审计/资产/IOC 字段后导出 CSV，断言单元格以 `'=` 开头或等价中和；正常数字列不受影响。

### S-05【Medium】防火墙 SSH 适配器不校验主机密钥（AutoAddPolicy）

- **位置**：`backend/app/domains/response/adapters.py:501-502`（`ParamikoSSHClient` 中 `set_missing_host_key_policy(paramiko.AutoAddPolicy())`）。
- **问题**：live SSH 通道连接防火墙/网络设备时自动接受任意主机密钥，不校验设备身份。
- **影响**：中间人可劫持 SSH 连接，获取设备凭据（用户名/口令或私钥）并以合法管理身份注入/篡改下发的封禁命令。虽然 live 模式具备环境变量/设置/审批/确认令牌等多重门控，但一旦开启即暴露该风险。
- **修复建议**：设备配置支持 `host_key`/`ssh_fingerprint`（或 known_hosts 持久化），使用 `RejectPolicy` + 校验；未配置时默认拒绝 live 连接或要求显式 `allow_unknown_host_key` 并审计告警。
- **建议测试**：单元测试断言 live 适配器默认策略不是 AutoAddPolicy；配置指纹不匹配时连接失败且不发送命令；匹配时成功。

### S-06【Medium】响应模板参数未 shell 转义，目标值校验过宽可注入设备 CLI

- **位置**：`backend/app/domains/response/adapters.py:80-94`（模板变量 `{{name}}` 正则替换）、`:107-132`（`build_context`）、`:545`（渲染）；`backend/app/domains/response/service.py:774-803`（目标/URL/会话校验）。
- **问题**：动作模板采用字符串替换把 `{{ip}}`、`{{url}}`、`{{session}}` 等值直接拼入设备 CLI 命令；`_validate_target` 对 url 仅要求 http/https + 合法 hostname + 无空白，对 session 仅要求「1-1024 个非空白字符」，未禁止 shell 元字符（如 `$()`、反引号、`;`、`|`、`&`、引号）。管理员模板若未给变量加引号，或 URL/会话值本身含 shell 元字符，最终命令串即含注入内容。
- **影响**：具备 live 处置权限（或可构造被封禁 URL/会话值的流量）的一方可通过设备 CLI 执行额外命令（取决于设备 CLI 解析）。属 defense-in-depth 缺陷：需要 admin 模板配合或目标值直接进入未引用上下文。
- **修复建议**：
  1. 按 shell/CLI 上下文对每个变量做严格字符白名单校验或转义（单引号包裹 + 内部 `'` → `'\''`；至少拒绝控制字符与 `$`、反引号、`;`、`|`、`&`、`<`、`>`、换行）；
  2. 目标值校验收紧：session 仅允许 `[A-Za-z0-9_.:@/-]`，URL 拒绝 shell 元字符与控制字符；
  3. 模板保存时提示/检查未加引号的危险变量用法，并在设备侧启用命令白名单/只读校验。
- **建议测试**：目标 session 含 `;id` 或 URL 含 `$(id)` 被 422 拒绝；模板渲染结果对所有变量执行 shell-quote 断言。

### S-07【Medium】情报提供方 base_url/url_template 缺少 SSRF 校验且跟随重定向

- **位置**：`backend/app/domains/intel/providers.py:53-79`（`http_request`，`follow_redirects=True`）、`:627-635`（`_validate_base_url` 仅检查 http/https 前缀与长度）、`:638-650`（`config.url_template` 仅检查非空字符串）。
- **问题**：`/intel/providers` 允许 admin 配置任意 http(s) `base_url`（及 generic 的 `url_template`、CVE 源地址等），未禁止环回、链路本地（169.254.169.254）、私网地址；请求时跟随重定向且不逐跳校验。虽然配置需要 admin 权限、触发查询需要 analyst 权限，但一旦配置错误或被滥用，服务器可被用于访问内网/云元数据（并可能将响应内容通过查询结果回显）。
- **影响**：受限 SSRF（需 admin 配置）；内网探测与元数据访问风险。
- **修复建议**：复用 `backend/app/domains/notifications/channels.py:110-136` 或 `backend/app/domains/ai/providers.py` 的 `validate_outbound_url()` 逻辑，统一校验 URL 并解析主机名后拒绝私网/环回/链路本地/保留地址；`follow_redirects=False` 或手动逐跳校验；升级源同理（升级源当前仅要求 https）。
- **建议测试**：创建 `base_url=http://127.0.0.1:8000` 或 `http://169.254.169.254/` 被 422 拒绝；重定向到内网地址的响应被拦截。

### S-08【Low】通知 Webhook SSRF 校验未覆盖 DNS 解析结果与明文 HTTP

- **位置**：`backend/app/domains/notifications/channels.py:110-136`（`validate_outbound_url`）、`:263-289`（出站请求）。
- **问题**：`validate_outbound_url` 已禁止 localhost/私网字面量，但未在建立连接前对域名解析后的 IP 做校验（攻击者可控域名解析到 127.0.0.1 可绕过），且允许 `http`（webhook token/内容明文传输）。
- **影响**：具备配置 Webhook 权限的管理员可打内网；传输明文。
- **修复建议**：连接前解析全部 A/AAAA 并校验后绑定 IP（或使用禁止私网 IP 的 opener），默认仅 https 并对 http 给出显式风险确认。
- **建议测试**：解析到 127.0.0.1 的测试域名（可用 monkeypatch resolver）被拒绝。

### S-09【Low】默认管理员口令硬编码与安装期明文口令暴露

- **位置**：`backend/app/core/config.py:64-69`（默认 `<旧默认口令>`）；`install.sh:640,925`（生成 `.env` 写入明文初始口令并 echo 到终端）；`scripts/start-windows.bat:68`、`scripts/smoke_backend.py:47`（打印默认口令提示）。
- **问题**：所有未设置环境变量的部署都使用同一公开默认口令（虽然首次登录强制改密并在 bootstrap 阶段写审计）；安装脚本把初始管理员口令长期写入环境文件并注入进程环境，修改密码后不清理。
- **影响**：若管理员未及时改密（或系统对外暴露时间窗口），默认口令可被利用；env 文件与进程环境长期保留明文口令。
- **修复建议**：生产模式（`NDR_ENV=production` 且 Linux）在未显式提供 `NDR_INITIAL_ADMIN_PASSWORD` 时随机生成强口令并仅打印一次（或要求必须由安装脚本随机生成），bootstrap 完成后清除环境变量中的初始口令；文档强调首登改密。
- **建议测试**：production 模式未提供初始口令时启动生成随机口令或拒绝启动；首次改密后 env 不再含初始口令。

### S-10【Low】安全响应头/生产文档暴露与令牌存储

- **位置**：`backend/app/main.py:200-206`（中间件仅设置 `X-Content-Type-Options`、`Referrer-Policy`；`X-Frame-Options` 仅在 nginx.conf 中有）、`:269-271`（`docs_url='/docs'`、`openapi_url='/api/v1/openapi.json'` 无环境门禁）；`frontend/src/api/session.ts:38`（token 持久化在 localStorage）。
- **问题**：直连后端 9443 时无 CSP、`frame-ancestors`/HSTS 等响应头；Swagger UI 与 OpenAPI 在 production 默认开放；长期 refresh token 存在 localStorage，一旦存在 XSS 即可被窃取。
- **修复建议**：应用层统一输出 CSP（至少 `default-src 'self'`、`frame-ancestors 'none'`、`object-src 'none'`；Swagger 所需域单独放宽）、HSTS（仅 TLS）；生产环境可配置关闭/鉴权 `/docs` 与 openapi；refresh token 改存 httpOnly+Secure+SameSite Cookie 或缩短有效期/轮换绑定。
- **建议测试**：响应头断言；production 下 `/docs` 不可达（若配置关闭）。

### S-11【Low】登出/改密/角色变更不吊销存量凭据

- **位置**：`backend/app/domains/auth/service.py:320`（logout 仅吊销 refresh）、`:352,373`（change_password 吊销 refresh）、`:460,492-494`（update_user 重置密码/停用）、`:638`（create_api_token）；JWT 无服务端黑名单（stateless）；`backend/app/core/ws.py` 建立连接后仅在 access_exp 到点关闭。
- **问题**：管理员重置用户口令、停用用户或用户自行登出后，已签发的 access JWT（默认 15 分钟）与 API Token 仍可使用（activate_api_token 只在下次请求查 user.is_active，token 本身不吊销；若用户只是改密，旧 token 仍有效）。WS 连接建立后不复查用户状态。
- **改进建议**（按风险取舍）：在用户表记录 `tokens_invalid_before` 并在 `authenticate_jwt` 校验 `iat`；重置密码/停用时吊销该用户全部 API Token（或要求其重新激活）；WS 心跳时抽查用户状态。

### Q-01【Low】审计事务语义

- **位置**：`backend/app/core/audit.py:60-128`（`write_audit` 用 `with db.begin_nested()` 写 `AuditLog` 并 flush，不提交；异常只 `logger.exception` 不抛出）。
- **问题**：审计行随主事务一起提交/回滚。路由若「先写 success 审计、后 commit 失败」，则审计随事务一起消失（还好）；但若路由在业务操作前写审计（如部分导入/处置流程）、随后操作失败但未改 outcome，则可能留下与实际不符的审计；且审计写入失败被静默吞掉。
- **需动态验证**：抽查各路由 `write_audit` 与 `db.commit()` 的调用顺序，确认失败路径审计 outcome 正确、成功路径审计确实落库。登录失败等安全关键审计建议使用独立事务确保落库。

### Q-02【Low】unknown scope 路径默认放行

- **位置**：`backend/app/core/deps.py:82-93`（`required_scope_for_request` 对未映射路径返回 None）。
- **问题**：如 `/ws`、`/auth/*`、`/health` 等白名单以及任何未列入 `_SCOPE_RESOURCE_MAP` 的路径都会跳过 API Token scope 校验。当前路由前缀均已映射，但未来新增域若忘加映射，API Token 将获得不受 scope 限制的访问。
- **建议**：启动时校验所有已注册路由均落在映射表或显式免检白名单内（找不到即启动失败）；或默认拒绝 API Token 访问未映射路径。

### Q-03【Low】require_role 多角色取最小阈值

- **位置**：`backend/app/core/deps.py:244-262`。
- **问题**：`require_role("admin","analyst")` 会取两者中较低等级作为阈值（analyst 即可通过），与「满足任一角色」的常见语义不同。当前所有调用点均为单角色，不构成现网缺陷，但易被后续代码误用。
- **建议**：补齐文档或改为 `role in roles`（或显式 `require_any_role`）语义并更新调用。

### Q-04【Low】API Token 绕过首登强制改密

- **位置**：`backend/app/core/deps.py:172-221`（仅 JWT 分支检查 `must_change_password`）。
- **问题**：管理员新建/重置用户后令牌若为 API Token（例如系统预置或用户在被重置前创建的 API Token 仍然有效），该账号可绕过 `must_change_password` 限制继续调用 API。
- **建议**：重置密码/强制改密时吊销该用户全部 API Token；或在 API Token 鉴权路径同样检查 `user.must_change_password`（仅放行改密端点）。

### Q-05【Low】前端下载文件名未清洗

- **位置**：`frontend/src/api/ops/download.ts:9-18,90-106`。
- **问题**：从 `Content-Disposition` 解析出的文件名直接用于 `a.download`，未剥离控制字符或路径分隔符（`../`、`/`、`\`）。现代浏览器通常只取最后一段，风险低，但建议文件名白名单化。
- **建议**：`filename.replace(/[\r\n"\\/:*?<>|]/g, '_')` 且限制长度。

### Q-06【Low】自定义 IDS/特征库正则无 ReDoS 限制

- **位置**：`backend/app/domains/detection/ids_engine.py:647`（`re.compile(pattern, 0 or re.IGNORECASE)` 对每条规则原始 pattern 编译，无长度/超时限制）；`backend/app/domains/signatures/validation.py:330`（仅校验可编译）。IDS 引擎在 `flow.created`/`dns.created`/`tls.created` 事件热路径上对每个 4KB 文本片段执行全部启用规则。
- **问题**：analyst 可创建或导入含灾难性回溯的 regex 规则（如 `(a+)+$`），使事件消费线程在特定流量文本上长时间阻塞，拖慢整个事件总线/告警编排。
- **建议**：限制用户 regex 长度与数量；对 regex 做静态安全性检查或改用 RE2/支持超时的引擎（如第三方 `regex` 的 timeout）；匹配放入可控线程/子进程并记录慢规则。
- **建议测试**：已知 ReDoS 模式在超时阈值内被中断并记告警；合法规则不受影响。

### Q-07【Info】探针到中心通信安全性

- **位置**：`backend/probe/client.py:29-30`（未带 scheme 时补 `http://`）；`backend/probe/__main__.py:27`（`--center` 示例为 http）。
- **问题**：探针到中心默认可能走明文 HTTP（probe id/secret 经请求头传输），enroll/command 凭据存在链路被旁路窃听风险；enroll 令牌经命令行参数传入，进程列表可见。生产文档应要求 https（可配校验证书），并支持通过环境变量/文件读取令牌。

### Q-08【Info】依赖供应链审计未验证

- `backend/requirements.txt` 只有下界版本（`fastapi>=0.115`、`uvicorn>=0.30`、`sqlalchemy>=2.0`、`pydantic>=2.7`、`pydantic-settings>=2.3`、`python-multipart>=0.0.9`、`PyJWT>=2.8`、`httpx>=0.27`、`psutil>=5.9`、`pytest>=8.0`），无锁文件/哈希；`pip-audit` 未安装（`python -m pip_audit` 返回 No module named pip_audit），未能离线比对已知 CVE；`frontend/package.json` 同样使用 `^` 范围。建议在构建流水线中加 `pip-audit -r`/`npm audit --omit=dev` 并锁定构建依赖。

### Q-09【Low】工作区遗留调试/临时产物

- 发现（只读清点，非本次创建，未删除）：
  - 根目录 `_probe_out.txt`（旧 pytest 失败输出，含默认管理员口令提示行）；
  - 根目录 `_pytest_run_tmp/`；`backend/.pytest_tmp/`、`backend/.pytest_cache/`、`backend/__pycache__/`；
  - `deploy/probe/demo_evidence.log`（演示日志，可决定是否保留）；
  - 仓库根目录无 `.gitignore`（仅 `frontend/.gitignore`）。
- 建议：发布前清理以上产物，增加根 `.gitignore` 忽略 `__pycache__/`、`.pytest_cache/`、`.pytest_tmp/`、`_pytest_run_tmp/`、`_probe_*`、`data/`、`dist/` 等；避免测试/日志中打印默认口令。

### Q-10【Info】测试卫生与 EICAR 残留（只读扫描）

- `backend/tests` 中 `pytest.mark.skip/skipif/xfail` 命中数为 0；未发现跳过或屏蔽测试。
- `EICAR` 只读 grep：仅 `backend/tests/core/test_eicar_hygiene.py` 命中（该测试仅断言仓库中不存在 EICAR 特征/样本，不含完整特征串）；`backend/app`、`frontend/src`、`deploy`、`scripts`、`docs`（仅 CONTRACT_CHANGES 一行说明）均无 EICAR 残留。

## 6. 已核验的安全控制（未发现问题）

- **认证与口令**：PBKDF2-HMAC-SHA256 210000 迭代（`core/security.py`）；口令策略最小 8 位且至少三类字符；JWT 仅 HS256、15 分钟 access / 7 天 refresh 并轮换；API Token `tj_<prefix>_<secret>` 仅存 SHA-256，`hmac.compare_digest` 比较，HTTP 侧按资源 scope 与有效角色（min）鉴权；首登强制改密对 HTTP JWT 生效。
- **路由鉴权**：AST 扫描全部 305 个端点，除 `/auth/login`、`/auth/refresh`、`/system/version` 外均带 `get_current_user` / `require_role` 依赖；`/probe/*` 使用 `X-Probe-Id`/`X-Probe-Secret` 与 `hmac.compare_digest`，enroll 使用一次性 hashed token；公开健康端点仅返回状态/版本信息。
- **注入面**：未发现用户输入拼接 SQL（`text()` 仅用于 `PRAGMA`/`SELECT 1` 常量）；无 `shell=True`/`os.system`/`os.popen`/`eval`/`exec`/`pickle`/`yaml.load`；系统主机操作 `domains/system/hostops.py` 仅 `subprocess.run(argv, shell=False)` 且参数白名单校验 `_BAD_ARG_CHARS`；网络接口名校验白名单正则（`network/executor.py:12`）；`confirm` 令牌以哈希存储。
- **文件与路径**：`capture/storage.py` 的 `resolve_data_path` 做 resolve + 前缀校验防目录遍历；上传文件用 `mkstemp` + `chmod 0o640`；`install.sh` 解包离线包前用 `tar -tzf | grep` 拒绝绝对路径与 `..`（`install.sh:425-428`）；备份恢复仅提取指定 `data/ndr.db` 成员；前端 `spa_fallback` 做 `resolve()+relative_to` 防遍历。
- **危险操作门控**：`domains/response` 的防火墙/阻断动作默认 `simulated`，live 需 `NDR_RESPONSE_LIVE_ENABLED` + 设置开关 + 审批 + 确认令牌 + 受保护目标校验，均写审计；模拟结果明确标注 `simulated`/`executed:false`；域名校验用 `DOMAIN_RE`/`HOSTNAME_RE`（`response/service.py:78-80`）；模板注入点见 S-06。
- **SSRF/出站**：AI provider（`ai/providers.py`）与通知 Webhook（`notifications/channels.py`）已有出站 URL 校验（阻止环回/私网/链路本地/元数据，要求 https/www）；升级源要求 https 或显式 `upgrade.allow_http`/demo 模式；仅情报 provider 缺失（S-07/S-08）。
- **数据保护**：设置项 secret 字段掩码；`write_audit` 对 password/token/secret/authorization/cookie 等键及字符串/列表长度做脱敏截断；附件不暴露 `storage_path`/`file_path`；升级源 `auth_token` 永不回显（仅 `has_auth_token`）。
- **前端**：全量扫描无 `dangerouslySetInnerHTML`/`innerHTML`/`outerHTML`/`eval`/`new Function`/`document.write`/`srcdoc` 命中；`sanitizeNext` 防开放重定向（含 `//evil`、`javascript:`、`/\evil`）；登录/路由守卫集中在 `guards.tsx`；无硬编码凭据；`fetchBlob` 用 Bearer token 并解析 Content-Disposition。
- **事件/去重/审计**：`upsert_alert` 做去重窗口合并与引用字段更新，`publish_after_commit` 避免未提交数据外泄；`event_bus` 有界队列（20000）与后台派发；错误处理器对未捕获异常返回通用 500 不泄露堆栈。
- **前端/部署配置**：`frontend/nginx.conf` 含 `X-Content-Type-Options`、`X-Frame-Options SAMEORIGIN`、`Referrer-Policy`，隐藏文件 deny，WebSocket 代理配置正确；`deploy/Dockerfile` 固定基础镜像版本、非 root 说明与卷声明见文件；`docker-compose` 端口仅暴露 9443/5514。

## 7. 误报 / 需动态验证项

1. **S-01（High）**：静态确认了 WS 鉴权不校验 scope/role 且默认全主题；实际可读取的字段敏感度取决于各域发布到事件总线时的 payload（已确认 `log.ingested` 含 IP/host/用户名，`alert.*` 含 ip/title）。建议 T32 修复后用黑盒 WS 客户端验证。
2. **S-02**：是否可绕过限流取决于部署拓扑（nginx 是否覆盖而非追加 XFF、后端是否直接暴露 9443）。直连 9443 场景确定可绕过；nginx 前置时 `$proxy_add_x_forwarded_for` 仍保留客户端伪造的首跳，同样可绕过。建议动态验证第 11 次登录是否仍 429。
3. **S-06**：是否可利用取决于管理员配置的动作模板是否对变量加引号、设备 CLI 行为；静态确认的是变量未转义且校验过宽。
4. **Q-01**：审计事务是否导致不一致需逐路由动态核对（失败场景审计 outcome、回滚后审计留存）。
5. **EICAR/测试残留**：只读匹配未发现完整 EICAR 串（完整串仅可能出现于 `test_eicar_hygiene.py` 的断言文本外；该文件命中行均不含样本字节）；如需最终确认可在动态测试阶段全盘扫描（本次未写任何文件）。
6. **依赖供应链**：`pip-audit`/`npm audit` 未执行成功，不能据此判断依赖无漏洞。

## 8. T32 修复建议顺序（供参考）

1. **P0**：S-01（WS 鉴权对齐 HTTP 的 role/scope/must_change_password，topic 访问控制，凭证改走 header）。
2. **P1**：S-02（可信代理配置 + XFF 解析）、S-03（限流器有界+清理+共享）、S-04（统一 CSV 中和）、S-05（SSH 主机密钥校验）、S-06（模板参数转义 + 目标值收紧）、S-07（intel URL SSRF 校验）。
3. **P2**：S-08 ~ S-11、Q-01、Q-02、Q-04、Q-06、Q-08。
4. **P3/卫生**：Q-03、Q-05、Q-07、Q-09、Q-10。

每个安全修复应附回归测试（上述各条「建议测试」），并确保 `backend/tests` 全量、前端 `vitest`/`tsc --noEmit` 通过。

## 9. 附：本次只读验证命令与结果摘要

（均为只读；仅列出关键项，失败/无结果已如实说明）

| 检查 | 方式 | 结果 |
| --- | --- | --- |
| 路由依赖扫描 | Python AST 遍历 `app/domains/*/router.py` | 305 端点，公开 3 个（login/refresh/system version）；probe 端点带 X-Probe-Id/Secret 校验 |
| 危险调用扫描 | grep `shell=True\|os.system\|eval(\|exec(\|pickle\|yaml` | 无命中（subprocess 仅 hostops.py:145） |
| 测试 skip/xfail | grep `pytest.mark.skip\|xfail` | 0 命中 |
| EICAR 残留 | grep `eicar`（忽略大小写）限 `backend/app`、`frontend/src`、`deploy`、`scripts`、`docs`、`backend/tests` | 仅 `backend/tests/core/test_eicar_hygiene.py` 与 docs 1 条说明 |
| `pip-audit` | `python -m pip_audit --version` | No module named pip_audit（未安装，未执行） |
| `npm audit` | `npm audit --omit=dev --json`（12s 超时） | 无有效输出（离线环境未完成），依赖漏洞审计未验证 |
| 前端危险 sink | grep `dangerouslySetInnerHTML\|innerHTML\|outerHTML\|eval(\|new Function\|document.write\|srcdoc` | 0 命中 |
| 工作区只读清点 | `ls` 根目录/backend/deploy | 见 Q-09 遗留产物 |

---

报告结束。审计人：detection-engineer（T31）；本报告仅新增 `docs/CODE_REVIEW.md`，未改动任何应用代码/测试/部署脚本，未创建临时文件。
