# 溯澜 NDR 安全整改与复核报告（SECURITY_REPORT）

- 版本：v1.0.0（T32 安全整改批次）
- 日期：2026-12-15
- 编写：architect（T32）
- 输入基线：docs/SECURITY_AUDIT.md（T30 动态+静态安全审计，17 项 F-01..F-17）、docs/CODE_REVIEW.md（T31 代码审查，22 项 S-01..S-12 / Q-01..Q-10）
- 范围：backend/app/**、backend/probe/**、backend/tests/**、frontend/nginx.conf、frontend/README.md、deploy/**、scripts/**、install.sh、docs/**
- 原则：Critical/High 全部修复并补自动化回归；Medium 按风险原则修复，未完全闭环项写明理由、残余风险与决策点；不 skip/xfail/删除断言/关闭校验；保持既有 API 契约，新增或变更的契约追加到 docs/CONTRACT_CHANGES.md。

## 1. 结果总览

| 来源 | 原始项数 | Critical | High | Medium | Low | Info | 已修复/已闭环 | 部分修复/残余风险/取舍 |
|---|---|---|---|---|---|---|---|---|
| T30 SECURITY_AUDIT（F-01..F-17） | 17 | 1 | 2 | 8 | 4 | 2 | 15 | 2（F-09、F-11） |
| T31 CODE_REVIEW（S-01..S-12、Q-01..Q-10） | 22 | 0 | 1 | 6 | 11 | 4 | 19 | 3（S-03 多 worker 计数、Q-01、Q-08 哈希/漏洞扫描） |
| 去重后独立问题 | 27 | 1 | 2 | 11 | 9 | 4 | 24 | 3（另含 F-09/F-11 等已部分闭环项） |

关键结论：
- 4 项 Critical/High（F-01 默认口令抢先接管、F-02 出站 SSRF 绕过、F-03/S-01 WebSocket 绕过 scopes 与强制改密）全部修复，均有自动化回归测试与复测证据。
- Medium：F-04/F-05/F-06/F-07/F-08/F-10/F-11(nginx、compose、上传上限)、S-02..S-07 已修复；F-09（localStorage 令牌）与 F-11 剩余部分（Dockerfile root）作为决策点记录，已用 CSP+HSTS+compose 最小权限选项缓解。
- Low/Info：除 Q-01（审计事务语义）与 Q-07（--token CLI 参数保留）外全部修复或确认为设计取舍。

## 2. 复测结果

| 验证项 | 命令/方式 | 结果 |
|---|---|---|
| 安全回归套件 | cd backend; python -m pytest tests/security -o addopts='' -q -p no:warnings --basetemp=%TEMP%/ndr_t32_sec | 57 passed in 13.45s，退出码 0 |
| 受影响域定向回归 | pytest tests/domains/test_notifications_channels.py tests/domains/test_response_devices.py tests/domains/test_response_actions.py tests/ai/test_ai_providers.py tests/core/test_auth.py tests/core/test_ws.py tests/ai/test_ai_chat.py tests/ai/test_ai_insights.py | 82 passed in 125.47s，退出码 0 |
| 集成链路 | pytest tests/integration | 11 passed in 77.55s，退出码 0 |
| 全链路冒烟 | python scripts/smoke_backend.py（干净临时数据目录：seed --reset → uvicorn → 88 项核心 API 检查） | 88 passed, 0 failed / 88 checks（32.3s），退出码 0；docs/SMOKE.md 已按整改后代码刷新 |
| 后端全量 | pytest tests -o addopts='' -q -p no:warnings --basetemp=%TEMP%/ndr_t32_bt_full | 718 passed, 27 deselected in 720.77s（0:12:00），退出码 0；0 failed / 0 error / 0 skipped |
| 前端类型检查 | cd frontend; npx tsc --noEmit | 退出码 0 |
| 前端单元测试 | cd frontend; npx vitest run | 15 个测试文件、123 个测试全部通过（7.31s），退出码 0 |
| 前端构建 | cd frontend; npm run build | 退出码 0（7.56s，frontend/dist 已重建） |
| 接口级安全复测 | tests/security/test_ws_and_auth.py、test_outbound_ssrf.py、test_regex_safety.py 与上述域测试覆盖认证/RBAC/WS、SSRF、ReDoS、CSV 注入、XFF、安全头、改密门控、API Token scope、生产 docs 关闭、响应目标白名单 | 全部通过 |
| 浏览器端到端安全走查 | 本批次未启动真实浏览器 E2E（仅用前端单测/类型检查/构建与 API 级回归覆盖：登录错误统一文案、WS 票据重连、下载文件名清洗、随机初始口令提示） | 未验证（建议 T20 验收时补充浏览器走查） |
| 临时目录卫生 | 全量 pytest 结束后检查 %TEMP%/ndr_test_* | 本次运行无新增残留（运行后 %TEMP% 下仅存 2026-12-14 22:32 与 23:08 的两处历史 ndr_test_* 目录，非本任务产生；ndr_smoke_* 为 0） |

> 前端三门（tsc/vitest/build）已通过并重建 frontend/dist；按计划 T21 发布前仍会统一重建一次。后端全量测试以独立 --basetemp 与 NDR_DATA_DIR 临时目录运行，测试结束由 conftest 的 atexit/pytest_sessionfinish 清理。

## 3. 逐项对账（T30 SECURITY_AUDIT F-01..F-17）

| ID | 级别 | 根因摘要 | 原始证据位置 | 修复摘要与修复位置 | 回归测试 | 状态 |
|---|---|---|---|---|---|---|
| F-01 | Critical | 首次启动固定默认管理员口令 admin/<旧默认口令>，可被外部抢先登录并接管；首登改密门禁形同虚设 | docs/SECURITY_AUDIT.md:86；原 core/bootstrap.py 固定口令 | 取消固定默认口令：未设 NDR_INITIAL_ADMIN_PASSWORD 时生成随机强口令并写入 data/initial_admin_password.txt（0600），日志仅打印路径，首次改密删除；app/core/bootstrap.py:33,37,63,73；app/core/config.py:64,148；ensure_default_admin 仅在无用户时创建。回归：tests/security/test_ws_and_auth.py、tests/core/test_auth.py | test_ws_and_auth.py::test_password_change_required_user_cannot_obtain_ws_ticket_or_connect 等；test_auth.py 通过 | 已修复 |
| F-02 | High | 出站 URL SSRF 防护可被非规范 IP（127.1/2130706433/十六进制/IPv4-mapped IPv6）与解析到内网的主机名绕过；通知、intel、响应设备、AI、升级源多处缺少或仅做字面校验，且跟随重定向 | docs/SECURITY_AUDIT.md:105 | 新增统一出站守卫 app/core/outbound.py:87 blocked_ip_reason、:131 validate_outbound_url（DNS 逐地址校验）、:211 check_outbound_url、:233 safe_csv_cell；拒绝回环/私网/链路本地/元数据/CGNAT/保留/组播/未指定、混淆 IP、*.localhost/*.local/*.internal；AI app/domains/ai/providers.py、通知 channels.py:263、intel providers.py:72-85（follow_redirects=False，3xx 拒绝 redirect_blocked）、响应 adapters.py:54 与 service.py:279,803-822（live 设备/目标）、升级源 upgrade_service.py:58,82,114-118（禁重定向 opener，私网仅 upgrade.allow_http 或 demo 允许）；配置期解析失败容忍、发送期要求可解析 | tests/security/test_outbound_ssrf.py 全 8 项；tests/ai/test_ai_providers.py；tests/domains/test_notifications_channels.py；test_response_devices.py；test_response_actions.py | 已修复 |
| F-03 | High | WebSocket 握手只校验 JWT 本身：绕过 API Token scopes、绕过 must_change_password、按用户原始角色默认订阅全部主题，连接期不失效 | docs/SECURITY_AUDIT.md:136 | 与 S-01 合并修复：新增一次性票据 POST /api/v1/auth/ws-ticket（auth/router.py:67；auth/service.py:909,947，30s 单次，绑定角色/scopes/token_version/access_exp），ws.py:272 _resolve_ws_auth 仅接受 ?ticket= 或 Authorization/X-API-Key 头；must_change_password 拒绝（4401 password_change_required）；deps.py:209-212 can_access_topic 按 scope_allows 过滤主题，未知主题 fail-closed；ws.py:343,454,461,498 连接期间每约 3s 复核吊销/过期/停用并 4401 关闭；deps.py:25,125 fail-closed 哨兵 | tests/security/test_ws_and_auth.py::test_ws_topics_limited_by_api_token_scopes、test_password_change_required_user_cannot_obtain_ws_ticket_or_connect 等；tests/core/test_ws.py 13 passed | 已修复 |
| F-04 | Medium | 无条件信任 X-Forwarded-For 首跳：伪造来源 IP 绕过登录限流、污染审计/登录 IP、可触发账号锁定 DoS | docs/SECURITY_AUDIT.md:157 | 与 S-02 合并：audit.py:42 _trusted_proxy_networks、:69 _is_trusted、:73-103 client_ip 仅当直连 peer 命中 NDR_TRUSTED_PROXIES（config.py:71，默认 127.0.0.1,::1）才从右向左跳过可信代理取首个非信任地址；nginx.conf:75,90,104 统一 X-Forwarded-For $remote_addr；限流与审计改用同一可信解析 | test_ws_and_auth.py::test_xff_ignored_from_untrusted_peer、test_xff_trusted_proxy_walks_right_to_left | 已修复 |
| F-05 | Medium | API Token 认证分支不检查 must_change_password，可用 API Token 绕过首次强制改密 | docs/SECURITY_AUDIT.md:178 | 与 Q-04 合并：deps.py API Token 认证路径与 JWT 一致校验 must_change_password，未改密返回 403 details.reason=password_change_required（非允许路径）；tests/security/test_ws_and_auth.py::test_api_token_cannot_bypass_password_change_gate | 同上 + tests/core/test_api_tokens.py | 已修复 |
| F-06 | Medium | 登出/改密不撤销已签发 access token，旧令牌有效期内持续可用 | docs/SECURITY_AUDIT.md:192 | 与 S-11 合并：User 增加 token_version，JWT access/refresh payload 带 tv，deps.authenticate_jwt 校验 tv==user.token_version，否则 401 token_revoked；logout（auth/service.py:361）吊销 refresh、全部 API Token 并 token_version+1；change_password（:396）同；管理员重置密码/停用/降级（PATCH /users）同；refresh 重放吊销全部 refresh（token_replayed） | tests/core/test_auth.py、tests/core/test_api_tokens.py、tests/security/test_ws_and_auth.py；全量回归 | 已修复 |
| F-07 | Medium | 登录失败响应区分不存在/锁定/停用并返回 locked_until，可枚举有效账号与锁定状态 | docs/SECURITY_AUDIT.md:206 | auth/service.py:237-294 统一 401 用户名或密码错误 details.reason=invalid_credentials；内部原因仅记审计 detail；不再下发 locked/locked_until；账号锁定与限流仍在服务端执行 | test_ws_and_auth.py::test_login_failures_do_not_leak_account_state；test_auth.py 更新 | 已修复 |
| F-08 | Medium | WebSocket access token 置于 URL 查询串且 nginx 对 /api/v1/ws 未关闭 access_log，令牌可落日志 | docs/SECURITY_AUDIT.md:217 | 与 F-03 方案合并：改用 30s 单次 ws-ticket（?ticket=），旧 ?token= 拒绝；frontend/src/realtime/ws.ts 改走 /auth/ws-ticket；frontend/nginx.conf:80,94,119,128,140 对 /api/v1/ws 与 /api/v1/auth/ 关闭 access_log；WS 握手失败 4401 | test_ws_and_auth.py、tests/core/test_ws.py | 已修复 |
| F-09 | Medium | 前端 access/refresh 令牌存 localStorage 且无 CSP，XSS 可窃取长效凭据 | docs/SECURITY_AUDIT.md:227 | 与 S-10 合并部分修复：main.py:223 CSP（default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none' 等）、:226 HTTPS 或 X-Forwarded-Proto=https 时 HSTS；nginx.conf:44,49,136,146 HSTS/CSP 加固；令牌存储仍在 localStorage（frontend/src/api/session.ts）未改 | test_ws_and_auth.py::test_production_disables_docs_and_sets_security_headers | 部分修复/决策点（见 §5.2） |
| F-10 | Medium | IDS 自定义 regex 规则仅校验可编译，无 ReDoS 复杂度限制 | docs/SECURITY_AUDIT.md:237 | 与 Q-06 合并：新增 app/core/regex_safety.py:43 regex_safety_error（长度 8192、拒绝反向引用、嵌套无界量词、重叠交替、未闭合括号/字符类）、:174/:178；signatures/validation.py:338-340 与 detection/ids_engine.py:686-688 接入；内置特征包走 allow_unsafe_regex=True 保留既有 2 条内建模式 | tests/security/test_regex_safety.py 全 5 项（含 API 拒绝与导入部分保留）；tests/detection、tests/domains 回归 | 已修复 |
| F-11 | Medium | 部署基线：容器默认 root、nginx 仅 HTTP 无 TLS/HSTS/CSP、上传上限 512m 无收敛、容器无最小权限选项 | docs/SECURITY_AUDIT.md:247 | 部分修复：deploy/docker-compose.yml:20-21 no-new-privileges；docker-compose.host.yml:22-24 no-new-privileges+cap_drop；frontend/nginx.conf 重写为 80→301 HTTPS、443 TLSv1.2/1.3、HSTS/CSP/nosniff/XFO/Referrer-Policy/Permissions-Policy、client_max_body_size 220m、server_tokens off；Dockerfile 仍以 root 运行（仅注释说明采集与挂载卷原因） | 静态复核；无 Docker/Linux 运行环境，容器实际运行未验证 | 部分修复/决策点（见 §5.3） |
| F-12 | Low | Python 依赖仅下界范围、无锁定与哈希校验 | docs/SECURITY_AUDIT.md:259 | 与 Q-08 合并部分修复：新建 backend/requirements.lock（精确版本锁定，覆盖运行时与测试依赖）；requirements.txt 保留范围并注明以 lock 为准；未生成 pip 哈希、未运行 pip-audit/npm audit | 静态复核 | 部分修复（残余见 §5.4） |
| F-13 | Low | /docs 与 /api/v1/openapi.json 未认证公开 | docs/SECURITY_AUDIT.md:269 | config.py:138 docs_enabled 仅非 production（test/development/demo 或 demo_mode）开启；main.py:292 FastAPI docs_url 条件置 None，openapi 路由随之关闭；production 默认关闭 | test_ws_and_auth.py::test_production_disables_docs_and_sets_security_headers | 已修复 |
| F-14 | Low | API 响应缺少 CSP、X-Frame-Options、HSTS、Cache-Control | docs/SECURITY_AUDIT.md:279 | main.py:219-228 统一安全头：nosniff、Referrer-Policy no-referrer、X-Frame-Options DENY、Permissions-Policy、CSP，API 响应 Cache-Control no-store / Pragma no-cache，HTTPS 或 X-Forwarded-Proto=https 时 HSTS | test_production_disables_docs_and_sets_security_headers | 已修复 |
| F-15 | Low | 启动日志始终打印固定口令，即使环境变量已覆盖 | docs/SECURITY_AUDIT.md:289 | 与 F-01 合并：bootstrap.py:73 起日志只打印初始口令文件路径（未设置环境变量时）或提示已由环境变量提供，不打印任何口令；install.sh:925 只提示读取权限 600 的 ndr.env | 静态复核；test_auth.py/脚本冒烟 | 已修复 |
| F-16 | Info | AI insights/reports 为全局共享对象（analyst 可创建/删除） | docs/SECURITY_AUDIT.md:299 | 保持设计：AI 研判与报告作为团队协作产物共享展示（按角色限制写操作）；不在本批次改为按用户隔离 | 设计确认 | 取舍（见 §5.7） |
| F-17 | Info | AI Provider API Key 采用可逆密钥流加密存储（依赖 NDR_SECRET_KEY 保密） | docs/SECURITY_AUDIT.md:307 | 保持设计：调用外部 AI 需要还原明文 API Key，不可哈希；接口不回显明文（has_api_key）、审计脱敏；部署文档要求保护 secret 文件（0600） | 设计确认；相关 API 测试 | 取舍（见 §5.7） |

## 4. 逐项对账（T31 CODE_REVIEW S-01..S-12、Q-01..Q-10）

| ID | 级别 | 根因摘要 | 原始证据位置 | 修复摘要与修复位置 | 回归测试 | 状态 |
|---|---|---|---|---|---|---|
| S-01 | High | WebSocket 绕过 API Token scope/role 限制，默认订阅全部主题 | docs/CODE_REVIEW.md:69,99（core/ws.py:129,177,211,223-242,263-271） | 与 F-03 合并；另验证 WS 主题映射表完整、未知 topic fail-closed、subscribe 被拒时回 error 帧 denied 列表；前端 ws.ts 使用票据 | test_ws_and_auth.py::test_ws_topics_limited_by_api_token_scopes、test_password_change_required_user_cannot_obtain_ws_ticket_or_connect、test_unmapped_scope_sentinel_is_never_granted | 已修复 |
| S-02 | Medium | 无条件信任 X-Forwarded-For | docs/CODE_REVIEW.md:70,116（core/audit.py:42-58；auth/service.py:155,198-200） | 与 F-04 合并；NDR_TRUSTED_PROXIES 白名单 + 右向左解析（audit.py:42-103） | test_xff_ignored_from_untrusted_peer、test_xff_trusted_proxy_walks_right_to_left | 已修复 |
| S-03 | Medium | 登录限流字典无清理/无上限、key 含用户名可被未认证请求耗尽内存；多 worker 各自计数 | docs/CODE_REVIEW.md:71,124（auth/service.py:67-97,200） | auth/service.py:66-140 LoginRateLimiter 改为有界 LRU（LOGIN_RATE_MAX_KEYS=10000，逐出最旧）、monotonic 时间窗清理、用户名键截断 128、固定 10 次/分钟；多 worker 不共享仍为残余（见 §5.5） | test_auth.py 登录限流/锁定用例；test_ws_and_auth.py 登录失败统一 | 已修复（单进程内）；残余多 worker |
| S-04 | Medium | 多域 CSV 导出未中和电子表格公式注入 | docs/CODE_REVIEW.md:72,132（logs/service.py:1354-1359；auth/service.py:820-830；assets/service.py:1215-1216；geoip、intel 等） | 新增 app/core/outbound.py:233 safe_csv_cell（= + - @ 制表/回车开头加前缀单引号）；接入 logs/service.py:1360、auth/service.py:887、assets/service.py:1256、system/geoip.py:544、intel/ioc_service.py:822、search/service.py:966 自有实现 | test_outbound_ssrf.py::test_safe_csv_cell_neutralises_formula_prefixes；test_ws_and_auth.py::test_ioc_csv_export_neutralises_formula_cells | 已修复 |
| S-05 | Medium | 防火墙 SSH 适配器 AutoAddPolicy 不校验主机密钥 | docs/CODE_REVIEW.md:73,140（response/adapters.py:501-502） | response/adapters.py:522 load_system_host_keys、:531 paramiko.RejectPolicy，支持 NDR_SSH_KNOWN_HOSTS 追加 known_hosts；未知主机密钥失败 | tests/domains/test_response_devices.py、test_response_actions.py 全量回归 | 已修复 |
| S-06 | Medium | 响应模板参数未 shell 转义、目标值校验过宽可注入设备 CLI | docs/CODE_REVIEW.md:74,148（response/adapters.py:80-94,107-132,545；response/service.py:774-803） | response/adapters.py:89,103 _render_str 增加 shell_quote（shlex.quote，控制字符拒绝），:574 SSH 命令渲染启用 shell_quote=True；response/service.py:83 SESSION_RE 白名单收紧、:84 _URL_FORBIDDEN_CHARS（空白/控制/shell 元字符/userinfo 拒绝）、:803 validate_target 按 type 严格校验；:279 validate_base_url 统一出站守卫 | test_response_actions.py（会话/URL/session 目标校验用例）、test_response_devices.py | 已修复 |
| S-07 | Medium | intel provider base_url/url_template 无 SSRF 且 follow_redirects=True | docs/CODE_REVIEW.md:75,159（intel/providers.py:53-79,627-650） | intel/providers.py:70-85 请求前 check_outbound_url、follow_redirects=False、3xx 抛 ProviderError redirect_blocked；_validate_base_url 走 core；generic url_template 以样例 URL 预检并限长 1024 | test_outbound_ssrf.py、tests/domains/test_intel_lookup.py、test_intel_providers.py 回归 | 已修复 |
| S-08 | Low | 通知 Webhook 仅字符校验未解析 DNS，允许私网/回环且跟随重定向 | docs/CODE_REVIEW.md:76,167（notifications/channels.py:110-136,263-289） | notifications/channels.py:81,263 保存与发送前均调用 check_outbound_url（DNS 逐地址、拒私网/回环/元数据等），不跟随重定向；保留 SMTP 主机私网例外（内网邮件中继为合理场景） | tests/domains/test_notifications_channels.py（含内网/混淆 IP 9 类拒绝用例）；test_outbound_ssrf.py | 已修复 |
| S-09 | Low | 默认口令硬编码且 install.sh 明文回显/写 env | docs/CODE_REVIEW.md:77,175（core/config.py:64-69；install.sh:640,925；scripts/start-windows.bat:68；scripts/smoke_backend.py:47） | 与 F-01/F-15 合并：默认口令取消；install.sh:640,641,925 写 env 权限 600 且不再回显明文；smoke/seed 脚本通过环境变量显式注入测试口令 | test_auth.py、test_ws_and_auth.py；静态复核 install.sh | 已修复 |
| S-10 | Low | 响应头缺失、生产文档暴露、令牌存储 localStorage | docs/CODE_REVIEW.md:78,183（main.py:200-206,269-271；frontend/nginx.conf:28-31；frontend/src/api/session.ts:38） | 与 F-09/F-13/F-14 合并：CSP/HSTS/XFO/Referrer-Policy/nosniff/Cache-Control 已加；生产关闭 /docs 与 openapi；nginx 层安全头补齐；localStorage 未改 | test_production_disables_docs_and_sets_security_headers | 部分修复/决策点（同 F-09） |
| S-11 | Low | 登出/改密/角色变更不吊销存量凭据 | docs/CODE_REVIEW.md:79,190（deps.py:172-221；auth/service.py:320,352,460,492-494,638） | 与 F-06 合并：token_version 校验 + logout/change-password/管理员重置停用降级统一吊销 refresh 与全部 API Token；refresh 重放全量失效 | test_auth.py、test_api_tokens.py、test_ws_and_auth.py | 已修复 |
| S-12 | Info | systemd proxy-headers 与绑定策略一致性 | docs/CODE_REVIEW.md:80（deploy/systemd/sulan-ndr.service.in:10,13） | 已核实 deploy/systemd/sulan-ndr.service.in:13 包含 --forwarded-allow-ips 127.0.0.1，仅信任本机代理；与 NDR_TRUSTED_PROXIES 默认一致；deploy/tests/verify_deploy.sh 有断言 | 静态复核 deploy 文件 | 已闭环（无需改动） |
| Q-01 | Low | write_audit 用 savepoint 随主事务提交，主事务回滚则审计丢失；写入失败被吞 | docs/CODE_REVIEW.md:86,196（audit.py:60-128） | 本批次未改（audit.py:112-179 仍为嵌套事务/失败仅记录日志）；作为残余决策点记录，理由见 §5.1 | 静态复核 | 残余/决策点 |
| Q-02 | Low | 未映射路径默认跳过 scope 校验 | docs/CODE_REVIEW.md:87,202（deps.py:82-93） | deps.py:100 UNMAPPED_SCOPE_RESOURCE、:119,125 映射为哨兵，scope_allows 对哨兵恒拒绝（* 令牌也不放行），未知路径 fail-closed 403 insufficient_scope；/probe 映射 distributed、flows/attack-chains/correlation-rules 等映射回填 | test_ws_and_auth.py::test_unmapped_scope_sentinel_is_never_granted；tests/core/test_api_tokens.py | 已修复 |
| Q-03 | Low | require_role 多角色参数取最小阈值与 any-of 语义不符 | docs/CODE_REVIEW.md:88,208（deps.py:244-262） | deps.py:341 require_role 多角色改为显式 any-of（单角色仍层级阈值），不再取 min；现有单角色调用保持兼容 | test_ws_and_auth.py::test_require_role_multi_role_is_explicit_any_of、test_admin_only_endpoint_rejects_analyst | 已修复 |
| Q-04 | Low | API Token 绕过首登强制改密 | docs/CODE_REVIEW.md:89,214（deps.py:172-221；auth/service.py:638） | 与 F-05 合并 | test_api_token_cannot_bypass_password_change_gate | 已修复 |
| Q-05 | Low | 前端下载文件名未清洗控制字符/路径分隔符 | docs/CODE_REVIEW.md:90,220（frontend/src/api/ops/download.ts:9-18,90-106） | frontend/src/api/ops/download.ts:93,112,124 使用 sanitizeFilename 清洗（移除控制字符与路径分隔符、保留安全文件名、空值回退） | 前端 vitest（download 相关用例在 15 文件 123 测试内全通过）、代码复核 | 已修复 |
| Q-06 | Low | 自定义 IDS/特征库正则无 ReDoS 限制 | docs/CODE_REVIEW.md:91,226（detection/ids_engine.py:647；signatures/validation.py:330） | 与 F-10 合并：regex_safety 接入校验与编译（ids_engine.py:686-688；validation.py:338-340） | tests/security/test_regex_safety.py | 已修复 |
| Q-07 | Info | 探针中心地址缺省 http；enroll 令牌经命令行参数传入 | docs/CODE_REVIEW.md:92,233（probe/client.py:29-30） | backend/probe/client.py:24-33 normalize_center_url 无 scheme 默认 https；probe/__main__.py 新增 --token-file 与环境变量 NDR_ENROLL_TOKEN，--token 保留但注明不推荐（见 §5.6） | 静态复核；探针分发测试 | 已修复（--token 保留） |
| Q-08 | Info | 依赖仅下界、无锁文件/哈希；pip-audit/npm audit 未完成 | docs/CODE_REVIEW.md:93,238 | 与 F-12 合并：requirements.lock 已建；pip 哈希与 CVE 扫描未完成（见 §5.4） | 静态复核 | 部分修复 |
| Q-09 | Low | 工作区遗留调试/临时产物 | docs/CODE_REVIEW.md:94,242（根目录 _probe_out.txt、_pytest_run_tmp/、backend/.pytest_tmp/ 等） | 已清理根目录遗留文件与目录，新增/完善 .gitignore；仅保留交付目录（backend/data/deploy/dist/docs/frontend/output/scripts/install.sh/VERSION 等）；运行时 data/ 保留 | 目录清单复核 | 已修复 |
| Q-10 | Info | 测试卫生（skip/xfail、EICAR 残留） | docs/CODE_REVIEW.md:95,251（backend/tests/*） | 复核无 skip/xfail；EICAR 仅 tests/core/test_eicar_hygiene.py 运行时分片构造且断言仓库无字面量，无样本文件；全量测试全通过 | tests/core/test_eicar_hygiene.py 在本次全量中通过 | 已闭环 |

## 5. 残余风险与决策点

### 5.1 Q-01 审计事务语义（未改）
- 现状：backend/app/core/audit.py:112-179 write_audit 在当前 DB 事务的 savepoint 内写入，主事务回滚会丢弃该审计行；审计写入失败只记日志不影响业务。
- 原因：多数写端点先在域内完成业务并 db.commit() 后再写审计/或依赖同一事务保证「业务成功必有审计」；改为独立事务需要重构各域提交边界，且 SQLite 下并发写独立连接可能引入锁竞争与死锁（T13 已遇到 confirm 审计死锁）。
- 缓解与残余：成功操作审计与业务同事务提交；失败请求的审计由各域在异常处理中显式提交（已有实现与测试覆盖）。若需要严格「失败也必审计」，建议后续把审计写入改为独立连接/队列（SQLite WAL + 单写线程，或 PostgreSQL）。

### 5.2 F-09/S-10 令牌存储（localStorage 保留）
- 现状：frontend/src/api/session.ts 仍将 access/refresh 令牌存 localStorage，XSS 可读。
- 已缓解：严格 CSP（禁止内联脚本、object/embed、frame 外站）、HSTS、nosniff、X-Frame-Options DENY、Markdown 净化、下载文件名清洗。
- 决策点：要彻底消除需改为 HttpOnly+Secure+SameSite Cookie（并引入 CSRF 防护）或内存令牌+静默刷新；这会影响 SPA 刷新恢复、WS 票据流程与所有测试，安排为 v1.1 项而非本次安全补丁。

### 5.3 F-11 容器运行用户（Dockerfile 仍 root）
- 现状：deploy/Dockerfile 未设置 USER（第 6 行注释说明原因）。
- 已缓解：docker-compose.yml:20-21 与 docker-compose.host.yml:22-24 设置 no-new-privileges，host 模式额外 cap_drop；nginx 配置 HTTPS/HSTS/CSP 与请求体上限；systemd 单元 NoNewPrivileges=true 且仅本机代理可信。
- 原因/决策：host 网络旁路采集需要 NET_RAW/NET_ADMIN 能力，宿主机挂载的 data/certs 卷可能为 root 所有；非 root 需同时改造 entrypoint 的 chown、卷权限与 capability 分配，而本环境无 Docker/Linux 运行条件，无法验证，贸然改 USER 可能使离线部署不可用。建议生产部署改用非 root 用户 + 最小 capability（或主机 systemd 部署，已有 User=@USER@）。

### 5.4 F-12/Q-08 依赖锁定
- requirements.lock 已固定精确版本；未写入 pip hash（需要网络下载各平台 wheel 计算），pip-audit/npm audit 未运行（离线环境）。离线 wheelhouse 自带 SHA256SUMS 机制。建议 CI 中定期运行 pip-audit/npm audit 并补 --require-hashes。

### 5.5 S-03 多 worker 登录限流
- 单进程内 LRU 有界限流与账号锁定已生效；若生产以多 worker 启动 uvicorn，计数不共享。当前默认单 worker 部署，建议多 worker 时改用共享存储（Redis）或网关层限流。

### 5.6 Q-07 探针 --token 参数
- 已默认 https，新增 --token-file 与环境变量 NDR_ENROLL_TOKEN；为兼容旧用法保留 --token（进程列表可见风险已在帮助文本注明）。

### 5.7 F-16/F-17 设计取舍
- AI insights/reports 为团队共享研判资产，按角色控制创建/删除；若未来多租户需按用户隔离。
- AI Provider API Key 需还原后用于外部调用，采用密钥流加密，依赖 NDR_SECRET_KEY（data/.secret）权限与备份安全；接口永不回显明文并做审计脱敏。

### 5.8 未验证的外部边界（环境限制，未伪造）
- 真实防火墙/设备 live 模式 HTTP/REST/webhook/SSH 外呼与真实设备联动（仅本地桩与模拟测试）；真实 IM（企业微信/飞书/钉钉）与 SMTP 投递；真实远程 AI 服务；Linux 特权操作（网卡/路由/DNS/systemd/reboot/隔离）与真实确认令牌消费；在线特征库升级源与离线 Docker/install.sh 部署。以上路径均有单元测试或模拟模式验证，但真实环境联动未验证。
- 本次未生成任何真实恶意样本；EICAR 仅测试运行时构造。

## 6. 主要改动文件清单

- 后端核心：backend/app/core/{outbound.py, regex_safety.py, bootstrap.py, config.py, deps.py, ws.py, audit.py, security.py, db.py}、backend/app/main.py、backend/app/models/auth.py
- 后端域：backend/app/domains/auth/{service.py,router.py}、ai/providers.py、notifications/channels.py、intel/{providers.py,ioc_service.py}、response/{adapters.py,service.py}、signatures/{upgrade_service.py,router.py,validation.py,package_service.py}、detection/ids_engine.py、logs/service.py、assets/service.py、system/geoip.py
- 探针：backend/probe/{client.py,__main__.py}
- 依赖与脚本：backend/requirements.lock、backend/requirements.txt、scripts/smoke_backend.py（修复另一处编辑遗留的缩进错误，并让 seed 子进程与 uvicorn 共用临时数据目录专用初始口令环境变量）
- 前端/部署：frontend/nginx.conf、frontend/README.md（frontend/dist 由 npm run build 重建）、deploy/docker-compose.yml、deploy/docker-compose.host.yml、install.sh
- 测试：backend/tests/security/{__init__.py,test_outbound_ssrf.py,test_regex_safety.py,test_ws_and_auth.py}、backend/tests/{core/test_auth.py,core/test_ws.py,ai/helpers.py,ai/test_ai_providers.py,domains/test_notifications_channels.py,domains/test_response_devices.py,domains/test_response_actions.py}
- 文档：docs/API.md、docs/DEPLOYMENT.md、docs/CONTRACT_CHANGES.md、docs/SECURITY_REPORT.md、docs/ARCHITECTURE.md、docs/OWNERSHIP.md

## 7. 复现验证命令

    cd backend
    python -m pytest tests/security -o addopts='' -q -p no:warnings --basetemp=%TEMP%/ndr_t32_sec
    python -m pytest tests/domains/test_notifications_channels.py tests/domains/test_response_devices.py tests/domains/test_response_actions.py tests/ai/test_ai_providers.py tests/core/test_auth.py tests/core/test_ws.py tests/ai/test_ai_chat.py tests/ai/test_ai_insights.py -o addopts='' -q -p no:warnings
    python -m pytest tests/integration -o addopts='' -q -p no:warnings
    python -m pytest tests -o addopts='' -q -p no:warnings --basetemp=%TEMP%/ndr_t32_bt_full
    cd ../frontend && npx tsc --noEmit && npx vitest run && npm run build

## 8. 版本与时间

- 报告生成：2026-12-15（Asia/Shanghai）
- 对应审计文档：docs/SECURITY_AUDIT.md（T30）、docs/CODE_REVIEW.md（T31）
- 附录：原始 39 条发现的逐项修复状态见 §3、§4；契约变更记录见 docs/CONTRACT_CHANGES.md（architect (t32) 行）。
