# 溯澜 NDR 安全审计报告（T30 全系统动态安全检测与渗透风险评估）

| 项目 | 内容 |
| --- | --- |
| 任务 | T30 全系统动态安全检测与渗透风险评估（授权本地测试） |
| 执行成员 | analytics-engineer（agent-5），attempt_id dea6aa01-9763-43c0-ab8d-74bb7182d885 |
| 审计时间 | 2026-12-14 23:00 至 2026-12-15 00:30（Asia/Shanghai） |
| 审计对象 | 工作区 D:/流量分析追踪威胁检测系统开发 当前源码快照：backend/app（core + 全部 domains）、deploy/、frontend 关键配置与 API 封装、requirements |
| 审计方法 | ① 源码静态审计（路由/权限/输入校验/外部请求/文件/部署配置）；② 隔离环境动态验证（FastAPI TestClient + 独立临时 SQLite 与临时 data 目录，版本库之外运行）；③ 与 docs/API.md、docs/ARCHITECTURE.md 契约核对；④ 路由全集与 scope 映射遍历脚本 |
| 授权边界 | 仅本机隔离环境；未向任何真实外部主机/防火墙/探针发送请求；未做破坏性 DoS、未生成恶意文件或 EICAR；未修改任何应用代码或测试；临时脚本、数据库与临时 data 目录在审计结束后已删除 |
| 结论状态口径 | 「已确认（动态）」= 隔离环境实跑复现；「已确认（静态）」= 源码证据充分、未动态触发；「待复核」= 静态推断需后续动态确认；「未验证」= 审计边界内未覆盖，列入残余风险 |

---

## 1. 结论摘要

共记录发现 17 项：**Critical 1 项、High 2 项、Medium 8 项、Low 4 项、Info 2 项**。另有「已验证通过的控制」与「残余风险/未验证边界」。

| ID | 严重级别 | 标题 | 状态 |
| --- | --- | --- | --- |
| F-01 | Critical | 首次启动默认管理员口令 <旧默认口令> 可被抢先登录并完成账号接管 | 已确认（静态+动态） |
| F-02 | High | 出站 URL SSRF 防护可用非规范 IP/DNS 主机名绕过，且多处出站配置完全无 SSRF 校验 | 已确认（动态创建已复现；出站请求未实发） |
| F-03 | High | WebSocket 通道绕过 API Token scopes 与强制改密门禁，且按用户原始角色放行 | 已确认（动态） |
| F-04 | Medium | 信任 X-Forwarded-For 首跳导致 IP 限流绕过、审计/登录 IP 伪造与账号锁定 DoS | 已确认（动态） |
| F-05 | Medium | API Token 分支不检查 must_change_password，可绕过首次登录强制改密 | 已确认（动态） |
| F-06 | Medium | 登出/修改密码不撤销已签发 access token，旧令牌在有效期内持续可用 | 已确认（动态） |
| F-07 | Medium | 登录失败响应可枚举有效/锁定账号并泄露 locked_until | 已确认（动态） |
| F-08 | Medium | WebSocket access token 置于 URL 查询串且 nginx access_log 未关闭，令牌可落日志 | 已确认（静态） |
| F-09 | Medium | 前端将 access/refresh 令牌存入 localStorage 且无 CSP，XSS 可窃取长效凭据 | 已确认（静态） |
| F-10 | Medium | IDS 自定义 regex 规则仅校验可编译、无复杂度/超时限制，存在 ReDoS 风险 | 待复核（静态推断） |
| F-11 | Medium | 部署基线加固不足：容器默认 root、nginx 仅 HTTP 80 无 TLS/HSTS/CSP、512m 上传上限、容器无最小权限选项 | 已确认（静态） |
| F-12 | Low | Python 依赖仅下限范围、无锁定与哈希校验（离线 wheelhouse 另有 SHA256SUMS） | 已确认（静态） |
| F-13 | Low | /docs 与 /api/v1/openapi.json 未认证公开 | 已确认（动态） |
| F-14 | Low | API 响应缺少 CSP、X-Frame-Options、HSTS、Cache-Control（已有 nosniff、Referrer-Policy） | 已确认（动态） |
| F-15 | Low | 启动日志始终打印 <旧默认口令>，即使通过 NDR_INITIAL_ADMIN_PASSWORD 覆盖口令 | 已确认（静态） |
| F-16 | Info | AI insights/reports 为全局共享对象（analyst 可创建/删除），属设计取舍需知悉 | 已确认（静态+动态） |
| F-17 | Info | AI Provider API Key 为可逆密钥流加密存储（非哈希），依赖 secret_key 保密 | 已确认（静态） |

> 说明：编号 F-16/F-17 为 Info 级说明；上表 17 行即全部发现（Critical 1、High 2、Medium 8、Low 4、Info 2 = 17）。

### 1.1 最高优先级建议（给 T32 整改）

1. **立即**：取消内置固定默认口令或首次启动强制随机生成并一次性输出到受控通道；未完成初始化（无管理员改密）前绑定仅本机/拒绝远程登录；修正启动日志不打印固定口令（F-01、F-15）。
2. **立即**：统一出站 URL 安全解析器——对主机名做 DNS 解析并校验所有解析地址（回环/私网/链路本地/元数据/保留段），拒绝非规范数字主机形式，请求时固定解析结果并禁止/逐跳复检重定向；补齐 intel provider 与响应设备 live 模式校验（F-02）。
3. **立即**：WebSocket 握手复用 REST 的 scopes 校验与改密门禁，使用 Token 生效角色，按 topic 映射资源 scope，连接期校验令牌过期/吊销（F-03）；API Token 分支补充 must_change_password 检查（F-05）。
4. **尽快**：仅信任受控代理写入的 XFF（使用 nginx 设置的 X-Real-IP 或配置可信代理白名单并取最后一跳），限流键与审计 IP 改用可信来源（F-04）。
5. **尽快**：访问令牌增加 jti/版本号或用户 token_version，登出/改密时吊销（F-06）；登录错误统一文案并避免返回 locked_until（F-07）；WS 改为 Authorization 头/短期一次性 ticket 并关闭 WS access_log（F-08）；补 CSP 并评估令牌存储方式（F-09）。

---

## 2. 审计范围、环境与复现说明

### 2.1 动态验证环境

- 方式：在版本库之外的临时目录（<临时目录>/ndr_audit_t30）下，将 backend 加入 sys.path，使用 FastAPI TestClient 启动完整应用 lifespan（与 tests/conftest.py 相同的隔离方式），每个探测使用独立临时 SQLite 与临时 NDR_DATA_DIR。
- 环境变量：NDR_DATA_DIR 指向临时目录；DATABASE_URL=sqlite:///<tmp>/audit*.db；NDR_SECRET_KEY 为仅用于审计的临时值；NDR_ENV=test；NDR_DEMO_MODE=false；NDR_SEED_DEMO=false；NDR_LOG_LEVEL=CRITICAL；未设置 NDR_RESPONSE_LIVE_ENABLED / NDR_HOST_OPS_ENABLED（默认 false）；未设置 NDR_INITIAL_ADMIN_PASSWORD（验证默认口令路径）。
- 测试账号：脚本直接在隔离 DB 写入 t_admin/t_analyst/t_viewer/viewer2 等合成账号（密码为测试口令）并签发 JWT；API Token 通过管理员接口创建。均为隔离 DB 内的临时账号，已随临时目录删除。
- 网络：未发起任何真实外部网络请求。涉及外部适配器的探测仅提交配置或使用进程内桩替身，不访问真实 URL。
- 清理：临时目录（脚本、结果 JSON、SQLite、data）已整体删除；未修改仓库内任何源码/测试/文档（本文件为唯一新增交付物）。

### 2.2 契约与源码基线

- 认证/依赖核心：backend/app/core/deps.py、backend/app/core/security.py、backend/app/core/ws.py、backend/app/core/confirm.py、backend/app/core/audit.py。
- 认证域：backend/app/domains/auth/{router,service,schemas}.py。
- 出站请求相关：backend/app/domains/ai/{providers,provider_service}.py、backend/app/domains/notifications/channels.py、backend/app/domains/intel/providers.py、backend/app/domains/response/service.py。
- 前端/部署：frontend/nginx.conf、frontend/src/api/session.ts、frontend/index.html、deploy/Dockerfile、deploy/docker-compose.yml、backend/requirements.txt。
- 说明：当前工作区不是 git 仓库，无法记录提交哈希；审计以审计时间内的工作区文件内容为准。

---

## 3. 覆盖矩阵

| 类别 | 检查项 | 方法 | 结果 |
| --- | --- | --- | --- |
| 1 认证/JWT/Token/RBAC/IDOR | 未认证访问拒绝；JWT 签名/alg 混淆/令牌类型混用；登录限流/锁定；API Token 前缀/哈希/角色降级/scope；RBAC 矩阵；越权对象访问（AI 会话、保存查询、告警）；强制改密门禁；登出/改密吊销；WS 认证 | 动态 + 静态 | 未认证 401 通过；JWT 篡改/alg none 拒绝通过；Token 角色降级通过；IDOR 隔离通过；发现 F-01、F-03、F-04、F-05、F-06、F-07 |
| 2 注入/XSS/路径遍历/SSRF/资源边界 | SQL 注入（ORM 参数化）；XSS（前端渲染方式/导出 CSV 公式注入）；路径遍历（文件存储、下载、沙箱样本解析）；SSRF（AI/通知/情报/响应设备出站）；正则 ReDoS；上传体积/资源限制 | 静态 + 动态（SSRF 校验、CSV 出口、路径函数审阅） | 未见字符串拼接 SQL；前端无 dangerouslySetInnerHTML；CSV 导出有公式注入转义；resolve_data_path 拒绝绝对路径/.. 并做目录包含校验；发现 F-02、F-10；上传与资源耗尽未做压力验证 |
| 3 协议传输与安全头 | CORS 默认策略；错误体不泄敏；安全响应头；HTTPS 配置；WebSocket 令牌传输；probe 认证；审计脱敏 | 动态 + 静态 | CORS 默认拒绝跨域；错误体标准且无堆栈；发现 F-08、F-11、F-14；probe 无凭证/错误凭证 401 通过；审计 detail 掩码存在 |
| 4 敏感信息与门控 | 默认凭据与初始化；设置与 Provider 密钥脱敏；live 开关/确认令牌/受保护目标；AI 提示注入隔离与建议需确认；设置读写可见性 | 动态 + 静态 | 设置/Provider 掩码通过；确认令牌单次消费/绑定/过期语义通过；live 默认关闭且确认令牌门控存在；发现 F-01、F-15、F-16、F-17 |
| 5 部署运行时 | Dockerfile 运行用户/健康检查/启动命令；compose 暴露端口与安全选项；nginx 配置；systemd 单元；离线安装脚本权限模型（粗审） | 静态 | 发现 F-11；实际容器/主机运行未演练（未验证） |
| 6 依赖供应链 | requirements.txt 版本约束；离线 wheelhouse 清单与哈希；已知漏洞扫描 | 静态 | 发现 F-12；未联网做 CVE 扫描，wheelhouse 哈希未逐一比对（未验证） |

---

## 4. 发现详情

### F-01 [Critical] 首次启动默认管理员口令可被抢先登录并完成账号接管

- 状态：已确认（静态+动态）
- 区域：认证 / 初始化引导 / 部署
- 文件位置：backend/app/core/config.py:64-69；backend/app/core/bootstrap.py:16-17、25、35-44；deploy/docker-compose.yml:36；docs 与安装文档存在默认口令说明
- 问题描述：初始管理员 admin 的口令在未设置 NDR_INITIAL_ADMIN_PASSWORD 时回退为公开默认值 <旧默认口令>；容器 compose 中该变量默认空字符串，因此默认部署即使用固定口令。must_change_password=true 只是限制登录后的其他 API，登录与 /auth/change-password 本身对默认口令放行，因此任何能在管理员首次登录前访问服务的人都可以用默认口令登录并改密，完成接管。
- 影响：默认部署且管理员尚未完成首登时，远程未认证攻击者可直接获得管理员会话，读取/修改全部配置、用户、告警与响应策略（最小影响证明见下）。若管理员已改密则不受影响。缓解因素：强制改密门禁存在，但无法阻止攻击者自己完成改密。
- 复现步骤与证据（隔离环境，全新 DB，未设置 NDR_INITIAL_ADMIN_PASSWORD）：
  1. 启动后日志输出：初始管理员账号: admin；默认密码: <旧默认口令>（首次登录必须修改密码）。
  2. POST /api/v1/auth/login，body {"username":"admin","password":"<旧默认口令>"} → 200，must_change_password=true，role=admin，返回 access/refresh token。
  3. 以该 JWT GET /api/v1/alerts → 403，error.details.reason=password_change_required（门禁仅拦截非改密接口）。
  4. POST /api/v1/auth/change-password，body {"current_password":"<旧默认口令>","new_password":"<新口令>"} → 200 {"ok":true}。
  5. 同一 JWT GET /api/v1/users → 200（1 个用户）、GET /api/v1/alerts → 200、GET /api/v1/system/settings → 200。接管完成。
- 修复建议：
  - 默认部署不生成固定口令：首次启动随机生成高强度口令并仅写入受控文件（0600）或一次性控制台输出（不落常规日志）；或强制安装流程通过 NDR_INITIAL_ADMIN_PASSWORD 注入。
  - 设置 NDR_INITIAL_ADMIN_PASSWORD 后禁用默认值回退；未完成初始化（管理员仍为初始口令/must_change_password 未清除）时，仅允许来自本机或安装令牌的首次改密；可选在首登前仅绑定 127.0.0.1 提供改密入口。
  - 文档与部署脚本显式提示修改默认口令，并把首次改密作为安装验收步骤。
- 回归测试建议：新增断言——默认配置下不得以固定口令登录成功（除非显式配置初始口令）；设置自定义初始口令后旧默认口令登录 401；首登改密后 must_change_password 清除；初始口令仅在受控通道出现。

### F-02 [High] 出站 URL SSRF 防护可用非规范 IP/DNS 主机名绕过，且多处出站配置完全无 SSRF 校验

- 状态：已确认（动态：创建/校验层绕过；静态：实际出站路径）；真实外部回连未发起
- 区域：AI Provider、通知渠道、威胁情报 Provider、响应防火墙设备
- 文件位置：
  - backend/app/domains/ai/providers.py:84-146（仅字面 ipaddress.ip_address 与固定主机名黑名单，不解析 DNS，不拒绝 127.1/2130706433 等非规范形式）；ai/provider_service.py:124-140 调用；ai/providers.py:236-244 使用 requests 且 allow_redirects=False
  - backend/app/domains/notifications/channels.py:110-136（validate_outbound_url 同样仅字面 IP/黑名单，不做 DNS 解析）
  - backend/app/domains/intel/providers.py:66（httpx.Client(follow_redirects=True)，generic base_url/url_template 由管理员输入，创建时无任何 SSRF 校验；查询时随请求携带 apikey）
  - backend/app/domains/response/service.py:250-299（validate_base_url 仅在 live=True 校验，且仅字面回环/元数据/固定主机名，不解析 DNS；simulated 不校验；live 实际启用需 NDR_RESPONSE_LIVE_ENABLED）
- 问题描述：出站 URL 校验把主机名直接按字面处理，不进行 DNS 解析；短格式/十进制 IPv4（127.1、2130706433）在 url 解析后不是标准点分形式，ipaddress.ip_address 解析失败被当作普通主机名放行，操作系统/HTTP 客户端却会连接到 127.0.0.1；指向回环的公网通配 DNS 名（如 127.0.0.1.nip.io）同样通过。情报 Provider 与响应设备（simulated，live 校验也不解析 DNS）无校验或可被同类绕过；情报适配器开启重定向跟随。
- 影响：具备管理员权限的攻击者（或可诱导管理员配置外部服务的场景）可让 NDR 后端向本机/内网/云元数据地址发起请求，构成 SSRF。AI Provider 出站请求会携带所配置的 API Key 至 base_url（可被重定向/恶意端点窃取），情报 Provider 携带 apikey 查询参数，通知渠道会发送告警内容，响应设备适配器发送处置指令。可利用面受限于 admin 角色（通知、AI Provider、情报 Provider、设备配置均需 admin）。纵深防御控制被直接绕过，故定级 High。
- 复现步骤与证据（隔离环境，admin 账号）：
  1. AI Provider（POST /api/v1/ai/providers，provider_type=openai_compatible，model=m）：
     - base_url=http://127.0.0.1:9/v1 → 422 VALIDATION_ERROR，details.reason=ssrf_blocked，host=127.0.0.1（字面回环被拦，符合预期）。
     - base_url=http://169.254.169.254/latest → 422 ssrf_blocked（云元数据字面被拦）。
     - base_url=http://127.1:9/v1 → 201，id=1（绕过）。
     - base_url=http://2130706433:9/v1 → 201，id=2（绕过）。
     - base_url=http://127.0.0.1.nip.io:9/v1 → 201，id=3（绕过）。
  2. 通知渠道 webhook（POST /api/v1/notifications/channels，type=webhook，config.url）：
     - http://127.0.0.1:9/hook → 422 ssrf_blocked。
     - http://127.1:9/hook、http://2130706433:9/hook、http://127.0.0.1.nip.io:9/hook → 全部 201（绕过）。
  3. 情报 Provider（POST /api/v1/intel/providers，provider=generic，base_url=http://127.0.0.1:9，enabled 缺省）→ 201（无 SSRF 校验）。
  4. 响应防火墙（POST /api/v1/response/firewalls，mode=simulated，base_url=http://127.0.0.1:9/hook）→ 201（simulated 不校验）；live 模式校验函数与 AI/通知同类，同属字面判断。
  5. 未发起的部分说明：上述仅验证配置被接受，未向 127.1:9 等真实发起请求以免产生出站流量；实际服务端请求路径见 ai/providers.py:236-244、notifications/channels.py:263-269、intel/providers.py:66、response 适配器。
- 修复建议：
  - 实现统一 outbound URL 校验器：主机名先做严格语法与 IDNA 规范化，拒绝可被解析为数字地址的非规范形式（如 127.1、2130706433、0x7f000001）或使用 socket.getaddrinfo 解析后对全部 A/AAAA 地址做 ipaddress 判定（is_loopback/is_private/is_link_local/is_multicast/is_reserved/is_unspecified，含 IPv4-mapped IPv6、CGNAT 100.64/10、云元数据地址）；公网域名解析到内网/回环同样拒绝。
  - 修复 DNS rebinding：出站时对已校验地址直接连接（固定解析结果/自定义 resolver），或在连接层复检；情报适配器 follow_redirects=False 或逐跳重校验目标主机并限制协议/端口。
  - intel generic base_url/url_template、响应设备 live base_url 纳入同一校验；simulated 可为兼容放行但明确提示。例外白名单仅允许通过环境变量/配置显式声明并记录审计。
  - 出站请求统一禁止携带敏感头到非白名单域；重定向限制为同域或关闭。
- 回归测试建议：对校验函数覆盖 [127.0.0.1, 127.1, 2130706433, 0x7f000001, ::1, ::ffff:127.0.0.1, 169.254.169.254, 127.0.0.1.nip.io(解析为回环), 10.0.0.1, 100.64.0.1] 均应拒绝；对解析到公网地址的主机应通过；创建各配置接口返回 422 且不落库；重定向到内网的桩测试应被拒。

### F-03 [High] WebSocket 通道绕过 API Token scopes 与强制改密门禁

- 状态：已确认（动态）
- 区域：WebSocket 实时推送 / 认证依赖
- 文件位置：backend/app/core/ws.py:129（默认 topics=ALL_WS_TOPICS）、ws.py:210-244（_resolve_ws_auth：API Token 使用 user.role，未做 scope 检查、未检查 must_change_password）、ws.py:247-286（订阅仅校验 topic 名在 ALL_WS_TOPICS 内，无角色/scope 过滤）、ws.py 端点握手处（匿名连接被关闭 4401）。
- 问题描述：REST 接口对 API Token 做 scope 校验（deps.py:195-205）、对 JWT 做 must_change_password 门禁（deps.py:208-215），但 WebSocket 握手只验证凭证有效，随后默认订阅全部主题（告警、事件、拓扑、统计等），订阅切换也不按 scope 过滤；API Token 在 WS 中按用户原始角色而非令牌角色/范围生效。结果：仅有 intel:read 范围的只读集成令牌、或处于强制改密状态的用户令牌，都能通过 WS 持续收到本应无权访问的告警等事件。
- 影响：越权信息泄露（实时告警/事件/统计等），弱化令牌最小权限与密码重置/首登门禁；需要有效凭证，且不能直接写数据。
- 复现步骤与证据（隔离环境）：
  1. 匿名连接 /api/v1/ws（无 token）：连接建立后立即被服务端以 4401 关闭（未认证拒绝生效）。
  2. 用 viewer 账号创建 scopes=["intel:read"] 的 API Token：
     - REST GET /api/v1/alerts（Bearer/ X-API-Key 使用该 token）→ 403，error.details.reason=insufficient_scope，required=alerts:read。
     - REST GET /api/v1/intel/iocs → 200（scope 允许）。
     - 同 token 连接 /api/v1/ws?token=<token> → 连接成功；由 analyst 触发产生新告警后，WS 收到事件 alert.created（data.title=ws_scoped_viewer_token）。
  3. 创建 must_change_password=true 的用户并登录：REST GET /api/v1/alerts → 403 password_change_required；同 JWT 连接 WS → 连接成功并收到 stats.tick 与 alert.created。
  4. 为上述 must_change_password 用户创建 scopes=["intel:read"] 的 API Token：REST GET /alerts → 403 insufficient_scope；WS 仍收到 alert.created。
- 修复建议：
  - 握手阶段复用与 REST 相同的授权判断：API Token 检查 must_change_password 用户是否允许、使用令牌生效角色（受限不得超过用户角色）、按主题映射资源 scope（alerts→alerts、incidents/attack-chains→incidents、system/audit→admin/system 等）；JWT 在 must_change_password 时拒绝 WS 或仅允许必要主题。
  - 默认主题改为最小集合（如仅连接/心跳），subscribe 时逐主题做授权检查，未授权返回错误而非静默；管理类主题（system、audit 等）要求 admin。
  - 连接存活期间对令牌过期/吊销/用户停用进行周期检查并关闭连接。
- 回归测试建议：覆盖受限 scope token 连接 WS 后 subscribe alerts 被拒或收不到事件、must_change_password 用户 WS 被拒、匿名 4401、过期/吊销 token 连接被拒、admin 主题仅 admin 可订阅。

### F-04 [Medium] 信任 X-Forwarded-For 首跳导致 IP 限流绕过、审计/登录 IP 伪造与账号锁定 DoS

- 状态：已确认（动态）
- 区域：认证限流、审计日志、登录记录、反向代理配置
- 文件位置：backend/app/core/audit.py:42-58（client_ip 取 X-Forwarded-For 第一个逗号前值）；backend/app/domains/auth/service.py:197-200（限流键 f"{ip}|{username}"）、198-199、211-243（锁定与响应）、253（last_login_ip）；frontend/nginx.conf:55-56、71-72、85-86（$proxy_add_x_forwarded_for 将真实 IP 追加在客户端首跳之后）；deploy/Dockerfile:84 uvicorn --proxy-headers --forwarded-allow-ips 127.0.0.1。
- 问题描述：服务端无条件信任请求头 X-Forwarded-For 的第一跳作为客户端 IP；nginx 使用 $proxy_add_x_forwarded_for 会保留客户端自带的 XFF 并把真实 IP 追加在后，因此经 nginx 到达时攻击者的伪造值仍是第一跳。该 IP 被用于登录限流键、last_login_ip 与审计日志 ip 字段，可被任意客户端控制。
- 影响：
  - 每 IP|用户名 的登录限流可被变换 XFF 绕过（IP 维度的暴力尝试/喷洒不受限；账号级 5 次锁定仍生效，但攻击者可变换源持续锁定任意有效账号，造成账号锁定 DoS）。
  - 审计日志与实际来源 IP 可被伪造，影响溯源与合规证据可信度；告警/封禁类基于 IP 的处置亦可能被误导。
  - 对不存在的用户名，同 IP 10 次后 429；换 XFF 后可持续探测，不受 IP 限速。
- 复现步骤与证据（隔离环境）：
  1. 正常 login 携带 X-Forwarded-For: 203.0.113.77 → 登录响应的 user.last_login_ip=203.0.113.77；随后 GET /api/v1/audit-logs 中 auth.login 记录 ip=203.0.113.77。带 X-Forwarded-For: "1.1.1.1, 10.0.0.1" → last_login_ip=1.1.1.1（取首跳）。
  2. 固定同一 XFF，对有效用户连续错误密码：第 1-4 次 401 reason=invalid_credentials；第 5-10 次 401 reason=locked（含 locked_until）；第 11-13 次 429 RATE_LIMITED（IP|用户名 限流生效）。
  3. 每次请求更换 XFF（198.51.100.60、.61 … .66）对另一有效用户连续错误密码：第 1-4 次 invalid_credentials，第 5-7 次 locked，全程无 429（限流键随伪造 IP 变化被绕过；账号仍被锁定，证明可被用于锁定 DoS）。
  4. 对不存在用户 no_such_user_xyz，同一 XFF 前 10 次 401 invalid_credentials，第 11-13 次 429（换 XFF 可继续，仅按 IP 限流）。
- 修复建议：
  - 仅信任受控代理：配置可信代理 IP 白名单（TRUSTED_PROXIES），解析 XFF 时取从右向左第一个非可信代理地址；或前端代理统一用 X-Real-IP 覆盖并让后端只取该头；直连部署时不信任任何转发头。
  - nginx 侧清理客户端传入的转发头（proxy_set_header X-Forwarded-For $remote_addr 或使用 realip 模块并仅信任已知代理）。
  - 限流增加账号维度（按用户名/IP 组合仍可，但需真实 IP + 独立用户名打击）与全局失败阈值/验证码/延迟；审计与 last_login_ip 使用可信解析结果。
- 回归测试建议：伪造 XFF 不得改变审计 IP/last_login_ip/限流键；经 nginx 配置模拟（带伪造头+真实客户端 IP）验证取可信跳；更换 XFF 仍触发同一账号或全局限流；可信代理白名单可配。

### F-05 [Medium] API Token 分支不检查 must_change_password

- 状态：已确认（动态）
- 区域：认证 / API Token 门禁
- 文件位置：backend/app/core/deps.py:183-206（API Token 分支 set request.state 后直接 return，未检查 user.must_change_password）；对比 deps.py:208-215（JWT 分支有 _PASSWORD_CHANGE_ALLOWED 白名单与 403）；auth/service.py:186-191、352-379（用户自助改密仅撤销 refresh 不撤销 API Token；管理员重置撤销 API Token 见 503/547）。
- 问题描述：must_change_password 用户通过 API Token 访问 REST 接口时完全不经过强制改密门禁，可直接调用任意角色允许的接口。Token 由管理员签发（包括为用户预留的集成令牌）；用户被重置密码/首次登录未改密期间，旧 API Token 若未被吊销仍可使用。自助改密不会吊销 API Token。
- 影响：绕过首次登录/密码重置后的强制改密控制，延长凭据被滥用窗口；需要管理员已为该用户签发有效 API Token 或重置前已存在令牌（重置流程管理员重置会撤销 API Token）。
- 复现步骤与证据（隔离环境）：
  1. 创建 must_change_password=true 的 viewer 用户 audit_reset；管理员 POST /api/v1/api-tokens 为其创建 scopes=["alerts:read"] 的 Token → 201。
  2. 使用该 Token GET /api/v1/alerts → 200（成功读取原本被门禁保护的接口）；GET /api/v1/auth/me → 200。
  3. 同用户用默认口令 JWT 登录 → must_change_password=true；该 JWT GET /api/v1/alerts → 403，reason=password_change_required（JWT 门禁正常）。
- 修复建议：在 authenticate_api_token 分支增加与 JWT 相同的 must_change_password 检查（/auth/me、改密等白名单除外），并考虑 must_change_password 时暂停用户名下 API Token；用户自助改密时也调用 _revoke_all_api_tokens（或改密后要求重新签发）；管理端用户响应中返回 must_change_password 状态时提示未改密令牌数量。
- 回归测试建议：must_change_password 用户的 API Token 访问业务接口 403 password_change_required、访问白名单正常；改密后旧 Token 失效；管理员重置后旧 Token 失效（已有）。

### F-06 [Medium] 登出/修改密码不撤销已签发 access token

- 状态：已确认（动态）
- 区域：JWT 会话生命周期
- 文件位置：backend/app/domains/auth/service.py:320-349（logout 仅撤销 refresh token）、352-379（change_password 仅撤销 refresh，且第 373 行仅 _revoke_all_refresh，未撤销 API Token 与 access）、_revoke_all_api_tokens 仅在管理员重置/停用处调用（503、547）。
- 问题描述：access token 为无状态 JWT，没有服务端吊销列表/版本号。登出或修改密码只撤销 refresh token 与（管理员重置时的）API Token；已签发的 access token 在过期前仍可通过 get_current_user 的 JWT 校验并访问接口。
- 影响：用户登出后或密码泄露后改密，已窃取的 access token 在剩余有效期（默认 access TTL，通常数十分钟量级）内仍可继续使用；对共享设备/被入侵终端场景构成中等风险。
- 复现步骤与证据（隔离环境）：
  1. 用户登录得到 access、refresh；携带 refresh POST /api/v1/auth/logout → 204。
  2. 用旧 access GET /api/v1/alerts → 200（仍可用）；用旧 refresh POST /api/v1/auth/refresh → 401 reason=token_replayed（refresh 已撤销）。
  3. 另一用户登录后 POST /api/v1/auth/change-password（旧密码→新密码）→ 200；旧密码登录 → 401，新密码登录 → 200；旧 access GET /alerts → 200（仍可用）；旧 refresh → 401 token_replayed。
- 修复建议：在用户表增加 token_version（或 JWT 黑名单/jti 表），登出、改密、重置、停用时自增版本/记录 jti；access 校验比对版本，改密/登出后旧 access 立即失效。若保留无状态 access，缩短 access TTL（如 10-15 分钟）并文档化残余窗口。
- 回归测试建议：登出后旧 access 401；改密后旧 access 401、旧 refresh 401；其他会话是否一并失效按策略断言；正常未过期会话保持 200。

### F-07 [Medium] 登录失败响应可枚举有效/锁定账号并泄露 locked_until

- 状态：已确认（动态）
- 区域：认证响应
- 文件位置：backend/app/domains/auth/service.py:211-220（锁定响应 details.reason=locked、locked_until）、221-243（密码错误达阈值后立即返回 locked + locked_until）、203-210（不存在用户统一 invalid_credentials）。
- 问题描述：用户名不存在时始终返回「用户名或密码错误」(invalid_credentials)；已存在且触发锁定时返回「账号已锁定」及 locked_until，且第 5 次错误即返回锁定状态。响应差异可被用于确认有效用户名并推断其锁定截止时间；配合 F-04 可轮换源不断触发锁定。
- 影响：用户名枚举（为后续密码喷洒/钓鱼提供目标列表）；可精确获知账号何时解锁以安排重试；结合锁定机制可对管理员账号实施定向拒绝服务。
- 复现步骤与证据：同一 XFF 对有效用户错误密码 5 次：前 4 次 401 details={"reason":"invalid_credentials"}，第 5 次起 401 details={"reason":"locked","locked_until":"<ISO 时间>"}；对不存在用户连续 10 次均 details.reason=invalid_credentials（之后 429）。无凭证登录 /auth/login 无论用户是否存在均无其他差异，但锁定路径差异明确。
- 修复建议：对外统一错误文案与错误码（如均返回 401 invalid_credentials），将锁定状态仅记录在审计与服务端日志/管理端接口；避免向未认证请求返回 locked_until；对同账号失败实施渐进延迟/验证码；管理端解锁接口保留管理员可见性。
- 回归测试建议：有效用户锁定与不存在用户在第 5 次错误后响应 body 完全一致；locked_until 不出现在未认证响应；正确密码在锁定期内仍拒绝且不泄露细节。

### F-08 [Medium] WebSocket access token 置于 URL 查询串且 nginx access_log 未关闭

- 状态：已确认（静态）
- 区域：实时推送认证 / 反向代理日志
- 文件位置：frontend/nginx.conf:48-62（location = /api/v1/ws，注释写明 /api/v1/ws?token=<access_token>，未设置 access_log off）、65-77（兼容 /ws 同样问题）；backend/app/core/ws.py:210-217（支持 query token）；前端 WebSocket 连接构造（由前端使用 token 查询参数）。
- 问题描述：浏览器 WS 无法设置 Authorization 头，当前实现把长期有效 access token 放在查询字符串。nginx 默认 access_log 会把完整请求 URI（含查询串）写入访问日志；健康检查与静态资源已关闭日志但 WS 未关闭。反代日志、上游访问日志、浏览器历史/调试记录可能留存 token 明文。
- 影响：可读取日志的本机用户/日志采集系统/运维人员可重放 access token 接管会话（结合 F-06，即便用户登出仍可能有效）；日志常被转发到第三方 SIEM，扩大暴露面。
- 修复建议：改用短期、一次性 WS ticket（REST 接口用 Bearer 签发 30-60 秒有效、单次消费、绑定用户与 purpose），或依赖 SameSite Cookie（需 CSRF 防护）；短期 access 搭配 F-06 的版本吊销。nginx 对 WS location 设置 access_log off 或对查询串脱敏；后端日志过滤 token 查询参数；禁止在 URL 中承载长期凭据。
- 回归测试建议：构造 WS 请求断言日志不含 token；ticket 单次使用/过期被拒；旧 access token 不能直接用于 WS（若切换 ticket）。

### F-09 [Medium] 前端将 access/refresh 令牌存入 localStorage 且无 CSP，XSS 可窃取长效凭据

- 状态：已确认（静态）
- 区域：前端会话存储 / 浏览器安全
- 文件位置：frontend/src/api/session.ts:35-43（localStorage.setItem(STORAGE_KEY, JSON.stringify(tokens)) 保存 accessToken 与 refreshToken）；frontend/nginx.conf:29-31（仅有 nosniff/X-Frame-Options/Referrer-Policy，无 Content-Security-Policy）；前端代码未发现 dangerouslySetInnerHTML。
- 问题描述：会话令牌（含刷新令牌）持久化在 localStorage，任何同源 XSS 均可通过脚本读取并外带；当前部署未设置 CSP 作为纵深缓解，且后端 API 的 JSON 响应也缺少 CSP（如被直接打开/嵌入）。刷新令牌寿命通常长于 access token，泄露后可长期续期。
- 影响：一旦出现 XSS（例如第三方依赖、导出内容/日志渲染缺陷或未来功能回归），攻击者可窃取长效凭据；但当前静态检查未见直接注入点，属于风险较高的凭据存储设计。
- 修复建议：refresh token 改为 HttpOnly、Secure、SameSite=Strict/Lax 的 Cookie 并配套 CSRF 防护，或至少把 refresh token 与 access token 分离且缩短寿命；前端不持久化 refresh；nginx 与后端增加严格 CSP（default-src 'self'；script-src 'self' 等，按构建产物调整）、frame-ancestors 等；令牌变更时使用内存态（已有部分实现）+ 重新登录。
- 回归测试建议：前端单测验证刷新流程；响应头断言包含 CSP；安全验收脚本确认 localStorage 不含 refresh token（若采用 Cookie 方案）。

### F-10 [Medium] IDS 自定义 regex 规则仅校验可编译、无复杂度/超时限制，存在 ReDoS 风险

- 状态：待复核（静态推断，未动态触发）
- 区域：检测规则 / IDS 引擎
- 文件位置：backend/app/domains/signatures/validation.py:321-332（pattern 仅长度 ≤8192 与 re.compile 校验）；backend/app/domains/signatures/ids_engine.py:641-653、682-689（正则匹配调用处）；规则写入权限为 analyst。
- 问题描述：IDS 规则支持 regex 类型，创建/导入时只校验可编译与长度，不拒绝嵌套量词/回溯型模式，也不限制单个匹配耗时；引擎在流量载荷/字符串上直接执行 Python re。analyst 权限用户可写入如 (a+)+$ 类模式，对特定流量或大载荷引发灾难性回溯，拖慢/阻塞检测流水线。
- 影响：拥有 analyst 权限的用户可造成检测引擎性能退化或拒绝服务（CPU 占用、处理后积压）；若无外部流量触发，也可通过重放/流量回放接口触发匹配。
- 修复建议：规则保存时使用安全正则校验（如 re 模块模糊测试 timeout 模式或第三方模块）、限制嵌套量词/回溯引用/超大重复；执行时设置超时（regex 模块 timeout 或子进程）并统计慢规则；对 analyst 自定义规则默认禁用 regex 或需管理员审批；限制单规则匹配载荷长度与频率。
- 回归测试建议：提交典型 ReDoS 模式被拒或在限定时间内返回；长文本匹配耗时断言；合法 regex 规则仍可命中。

### F-11 [Medium] 部署基线加固不足

- 状态：已确认（静态；实际容器运行时未演练）
- 区域：部署 / 运行时
- 文件位置：deploy/Dockerfile:6（注释默认 root）、9-38（无 USER 指令，无降权）、77-84（EXPOSE 9443/5514，CMD uvicorn HTTPS 9443 --proxy-headers --forwarded-allow-ips 127.0.0.1）；deploy/docker-compose.yml:20-23（发布 9443、5514）、24-42（无 read_only/cap_drop/security_opt/no-new-privileges，挂载 data/certs 可写）；frontend/nginx.conf:19（listen 80 明文，无 TLS 证书/跳转/HSTS）、26（client_max_body_size 512m）、29-31（缺 CSP）；backend/app/main.py:205-206（API 响应仅 nosniff、Referrer-Policy）。
- 问题描述/影响：
  - 容器以 root 运行，且 compose 未设置最小权限选项（no-new-privileges、cap_drop、read_only），一旦应用被 RCE 易横向/提权；采集场景确需 NET_RAW 时应最小化 capability 并单独配置。
  - 附带 nginx 示例仅监听 HTTP 80 明文，无 TLS/HSTS/强制跳转；若按此示例对外暴露，凭据与令牌明文传输（Docker 镜像自身在 9443 提供 HTTPS，但前端 nginx 示例为明文）。nginx 仅配置了 nosniff、X-Frame-Options SAMEORIGIN、Referrer-Policy，缺 CSP。
  - client_max_body_size 512m 与后端大文件上传配合，缺少限速/并发限制说明，可能被用于资源耗尽（本次未做压力验证）。
- 修复建议：Dockerfile 创建非 root 用户并在需要时授予 CAP_NET_RAW（或分离采集进程/容器）；compose 添加 read_only（除 data/certs/tmp 挂载）、cap_drop ALL、no-new-privileges、security_opt；nginx 示例改为 HTTPS 443（或明确仅作为回环内部使用并文档化），补 HSTS（HTTPS 时）、CSP、限流（limit_req/limit_conn）、对上传接口单独限制体积；统一安全头部于 nginx 与后端。
- 回归测试建议：镜像/配置静态检查（非 root、健康检查、安全选项）；响应头断言；上传超限返回 413；未授权大请求限流。

### F-12 [Low] Python 依赖仅下限范围、无锁定与哈希校验

- 状态：已确认（静态）
- 区域：供应链 / 依赖管理
- 文件位置：backend/requirements.txt:2-11（fastapi>=0.115、uvicorn>=0.30、sqlalchemy>=2.0、pydantic>=2.7、pydantic-settings>=2.3、python-multipart>=0.0.9、PyJWT>=2.8、httpx>=0.27、psutil>=5.9、pytest>=8.0，无上界/哈希）。
- 问题描述：在线安装或重新构建镜像时可能解析到未经测试的新版本（上游破坏性变更或供应链投毒），构建不可复现；离线 wheelhouse 已提供 SHA256SUMS/MANIFEST 缓解离线路径，但在线构建未校验哈希。
- 影响：依赖混淆/投毒与升级回归风险；需要构建环境或镜像源被入侵的前提，风险较低至中。
- 修复建议：对生产依赖使用锁定文件（== 精确版本 + --require-hashes 的哈希清单），构建时强制校验；定期依赖漏洞扫描与 SBOM；离线包安装时校验 SHA256SUMS（当前已有清单，确保安装流程强制校验）。
- 回归测试建议：CI 校验锁定文件与哈希；重放离线安装并校验哈希；依赖审计报告归档。

### F-13 [Low] /docs 与 /api/v1/openapi.json 未认证公开

- 状态：已确认（动态）
- 区域：API 文档暴露
- 文件位置：backend/app/main.py（FastAPI docs/openapi 默认启用）；动态访问 /docs、/api/v1/openapi.json 未带凭证返回 200。
- 问题描述：Swagger UI 与 OpenAPI 规范对未认证用户公开，暴露全部接口、参数与内部字段结构，便于攻击者枚举攻击面。
- 影响：信息泄露（低）；减少攻击者学习成本，不直接导致数据访问。
- 修复建议：生产环境默认关闭 docs/redoc/openapi 或仅管理员/内网可访问（环境变量开关，如 NDR_ENABLE_DOCS=false 默认）；如确需开放，限制来源 IP 并去除内部字段说明。
- 回归测试建议：默认配置下未认证访问 /docs 与 /api/v1/openapi.json 返回 404/403；开启开关后授权角色可访问。

### F-14 [Low] API 响应缺少 CSP、X-Frame-Options、HSTS、Cache-Control

- 状态：已确认（动态）
- 区域：HTTP 安全响应头
- 文件位置：backend/app/main.py:205-206；frontend/nginx.conf:29-31。
- 问题描述：动态检查 /api/v1/health、/api/v1/version、/docs 响应头含 X-Content-Type-Options: nosniff、Referrer-Policy: no-referrer、X-Request-Id，但无 X-Frame-Options、Content-Security-Policy、Strict-Transport-Security（HTTP 测试环境不适用，HTTPS 部署应补）、Cache-Control（API 响应可能被中间缓存/浏览器缓存）。
- 影响：点击劫持（前端 nginx 已有 SAMEORIGIN，但 API/直连部署缺少）、敏感 API 响应缓存、缺少 XSS 纵深防御。低。
- 修复建议：统一中间件或 nginx 添加 X-Frame-Options: DENY/SAMEORIGIN、CSP（前端）、HTTPS 下 HSTS、API 响应 Cache-Control: no-store；按环境启用。
- 回归测试建议：对代表性 API 与前端页面断言安全头部存在。

### F-15 [Low] 启动日志始终打印默认口令，即使环境变量已覆盖

- 状态：已确认（静态）
- 区域：初始化引导日志
- 文件位置：backend/app/core/bootstrap.py:25 读取 settings.initial_admin_password，但 41-44 行固定打印「默认密码: <旧默认口令>」，不反映实际口令。
- 问题描述：当通过 NDR_INITIAL_ADMIN_PASSWORD 配置了自定义口令时，控制台仍打印固定默认口令，运维可能误以为默认口令有效或泄露「存在默认口令」的误导信息；同时也让默认口令值长期出现在日志中。logger.warning 行（35-39）未打印口令，但 print 行打印了固定值。
- 影响：运维误导/信息暴露（低）；若管理员按日志尝试失败不影响安全，但错误提示可能促使运维回退到默认值。
- 修复建议：仅打印账号名与「密码由 NDR_INITIAL_ADMIN_PASSWORD 或受控文件提供」，绝不打印任何口令值；如需显示随机生成口令，只在一次性受控通道（控制台 TTY/权限 600 文件）输出并在首次改密后失效。
- 回归测试建议：启动日志不包含固定默认口令字符串；自定义口令/随机口令模式下日志不含明文口令。

### F-16 [Info] AI insights/reports 为全局共享对象

- 状态：已确认（静态+动态观察）
- 区域：AI 域对象权限
- 文件位置：backend/app/domains/ai（chat_service.get_conversation 对 conversation 有 owner/allow_admin 隔离；insight/report 接口按全局资源设计）。
- 说明：AI 对话会话已做 owner 隔离（viewer2/analyst 访问他人会话返回 404，已验证通过）；但 AI insights/reports 属全局共享：analyst 可创建/删除，viewer 可读（按产品设计）。若未来把敏感研判上下文或用户私有数据放入全局报告，需评估可见性；建议 UI/文档明确标注全局共享，并视需要增加 owner/共享标记。
- 建议：保留设计但补充文档与对象级权限开关评估；不要把未脱敏隐私数据写入全局报告。

### F-17 [Info] AI Provider API Key 为可逆密钥流加密存储

- 状态：已确认（静态）
- 区域：AI 域密钥存储
- 文件位置：backend/app/domains/ai/providers.py:149-170 附近（enc:v1: 前缀、由 _secret_key 派生的密钥流 XOR）。
- 说明：Provider API Key 以可逆加密形式存储（目的为界面掩码与调用时解密），并非单向哈希；安全性依赖 NDR_SECRET_KEY 或 data_dir/.secret 的保密与文件权限（.secret 方式生成 600）。这属于常见可逆存储模式，但若密钥文件与数据库同时泄露则可解密全部 API Key。建议生产强制通过环境变量/外部 KMS 提供 secret_key、轮换与访问审计；文档明确 data/.secret 的保护要求。

---

## 5. 已验证通过的安全控制（含证据）

| 序号 | 控制 | 证据 |
| --- | --- | --- |
| P-01 | 未认证请求拒绝 | /api/v1/alerts、/api/v1/analytics/detectors、/api/v1/intel/iocs、/api/v1/system/settings、/api/v1/auth/me、/api/v1/audit-logs、/api/v1/users、/api/v1/ai/status、/api/v1/search/saved 全部 401 UNAUTHENTICATED |
| P-02 | RBAC：viewer/analyst 写与管理员接口隔离 | viewer 调用 POST /alerts、PATCH/run detectors、POST /intel/iocs、/intel/lookup、/system/confirmations、/ai/providers、/response/firewalls 均 403；viewer GET /users、/audit-logs 403（admin required）；analyst GET /system/settings 200 但 GET /audit-logs、POST /system/confirmations、/intel/providers、/ai/providers、/response/firewalls、/users、/api-tokens 均 403；viewer 只读接口（alerts/analytics/intel/system settings）200 符合读开放设计 |
| P-03 | API Token 角色上限与 REST scope | 给 viewer 用户创建 role=admin 的 Token 后调用 GET /users → 403（actual_role=viewer，角色降级生效）；intel:read Token 访问 /alerts 403 insufficient_scope、访问 /intel/iocs 200、POST /intel/lookup 403 required intel:write；认证 Token 使用 hmac.compare_digest 校验哈希、支持吊销/过期/最后使用信息（deps.py:123-151） |
| P-04 | 路由 scope 覆盖枚举 | 遍历 app.routes 中所有 /api/v1 路由并套用 required_scope_for_request：仅 /api/v1/openapi.json 未在映射内（按设计 /auth/*、/ws、/health、/ready、/version 豁免），无业务路由遗漏 scope 映射（WS 豁免导致的绕过见 F-03） |
| P-05 | JWT 算法与类型混淆 | alg=none 伪造 → 401 invalid_token；篡改 payload 提权 admin → 401 invalid_token；refresh token 当作 access 使用 → 401 invalid_token；空/错误凭证 401 |
| P-06 | 对象级授权（IDOR） | AI 会话：viewer 创建会话 id=1，viewer2 GET/DELETE → 404，analyst GET → 404（owner 隔离）；保存查询：viewer 创建私有查询，viewer2 GET/PATCH/DELETE → 404，owner 设 is_shared=true 后 viewer2 GET 200、PATCH/DELETE 403，analyst GET 200（符合共享只读） |
| P-07 | 二次确认令牌语义 | 进程内动态：签发令牌长度 46，明文不落库（仅存 token_hash）；action/target 不匹配 → 422 reason=mismatch；首次使用成功并置 used；复用 → 428 reason=used；其他用户使用 → 422 mismatch；缺失 → 428 reason=missing；过期同理拒绝（代码审阅 confirm.py:163-176） |
| P-08 | 危险动作默认门控 | NDR_RESPONSE_LIVE_ENABLED 默认 false、NDR_HOST_OPS_ENABLED 默认 false；服务重启在未托管/模拟服务上直接返回 simulated:true executed:false 不执行主机命令（system/services.py:240-260），托管服务重启前 require_confirm_token（system/services.py:261-268）；hostops 命令白名单与确认令牌见 system/host.py:76；响应设备 live 模式受开关与审批/确认令牌约束（本次未执行 live 路径） |
| P-09 | 密钥与敏感数据脱敏 | GET /system/settings 对 viewer 返回的 49 项设置中敏感字段按 is_secret 掩码（core/settings_service.py:105 逻辑；当前无 is_secret 项）；AI/情报 Provider 响应中 api_key 掩码为 *** 且提供 has_api_key，未回显明文；审计 detail 经 mask_sensitive 处理（core/audit.py:1-39） |
| P-10 | 输入校验/注入防护 | 数据访问全部使用 SQLAlchemy select/参数绑定，未发现字符串拼接 SQL；前端未见 dangerouslySetInnerHTML；搜索导出 CSV 使用 _safe_csv_cell 对以 = + - @ 开头的单元格做防公式注入处理（search/service.py:1006）；AI 上下文用 wrap_untrusted 标注不可信内容，本地兜底建议 requires_confirmation=True（ai/chat_service.py:350-352、local_engine.py） |
| P-11 | 路径安全（文件读取/下载） | capture/storage.py:31-54 resolve_data_path 拒绝绝对路径/盘符/~、拒绝 .. 与空片段、resolve 后要求位于 data 目录内；pcap 与恢复文件下载均经此解析（capture/router.py:416-431、879-896）；RecoveredFile 响应不暴露 storage_path（capture/schemas.py:250 注释与序列化）；导出响应带 Content-Disposition attachment 与 X-Content-Type-Options nosniff（intel/router.py、capture 下载） |
| P-12 | CORS 默认策略 | 携带 Origin: https://evil.example 的 OPTIONS /api/v1/alerts 返回 404，无 Access-Control-Allow-Origin / Allow-Credentials（默认不允许跨域） |
| P-13 | 探针接口认证 | POST /api/v1/probe/enroll（错误 enrollment_token）→ 401；POST /api/v1/probe/heartbeat 无凭证 → 401；X-Probe-Id=1 + X-Probe-Secret=x → 401 |
| P-14 | WebSocket 匿名拒绝 | 无 token 连接 /api/v1/ws 后服务端立即以 4401 关闭连接 |
| P-15 | 错误体规范与信息节制 | 统一 {error:{code,message,details,request_id}} 结构；JWT/认证错误未返回堆栈或内部路径；鉴权错误细节仅暴露必要字段（账号枚举见 F-07） |

---

## 6. 未验证边界与残余风险

1. **真实出站 SSRF 回连**：F-02 只完成了配置校验层绕过与创建接口接受的动态验证；未对任何 127.1/内网地址实际发出 HTTP 请求以观察回连流量。出站链路依据源码（requests/httpx）判定，需在隔离实验网络（黑洞或用监听桩）中对 AI 对话/通知测试/情报查询/响应 live 做端到端回连复现。
2. **firewall live 执行路径**：NDR_RESPONSE_LIVE_ENABLED 默认关闭，未在 live 模式下验证设备适配器请求的 URL 校验绕过、命令注入（command_template 适配器参数是否转义需专项审阅）、审批/防重放与受保护目标完整性；static 仅确认了校验函数仅做字面判断。
3. **主机操作与确认令牌在真实接口的消费**：确认令牌语义通过进程内函数动态验证；服务重启/主机重启/网络变更等端点的令牌消费在测试环境因服务未托管/开关关闭走了模拟分支，未在真实 Linux 托管主机上验证「令牌消费前执行」「不存在绕过确认的调用路径」。建议 T32 针对这些 service 函数做单元/集成级回归。
4. **探针安全**：仅验证缺失/错误凭证被拒 401；未审阅/验证注册令牌有效期、一次性、重放防护、探针与中心 TLS 校验（探针 server 指纹/证书校验）以及探针上报数据的去重与边界。建议补充专项审阅。
5. **资源耗尽与 DoS**：按审计约束未做压力/破坏性测试。intel IOC 导入 2MB、导出 50000 行、检测运行 20s 截断、搜索导出 50000 行、上传 512m 上限等边界值的 CPU/内存/磁盘消耗未实测；大文件上传、并发导出、正则 ReDoS（F-10）、PDF/PCAP 解析器等未见 fuzz/性能测试。
6. **路径遍历与符号链接**：已确认路径解析函数拒绝 .. 与越界；未动态验证所有上传/恢复文件名、归档解压（特征库/离线包导入）是否可能通过符号链接或编码绕过；ZIP/PCAP 解析器对畸形文件健壮性未测。
7. **反序列化/模板/命令注入**：未发现 eval/exec 直接处理用户输入（需后续用静态扫描器复核）；响应 command_template 适配器的参数化与 shell 转义、搜索查询语法注入、日志 syslog 解析器内存安全未做专项动态测试。
8. **前端运行时 XSS**：未在真实浏览器对全部页面做 XSS/点击劫持探测（本次只做源码检查：无 dangerouslySetInnerHTML，导出有 CSV 公式转义）；依赖组件的已知漏洞未扫描。
9. **依赖漏洞扫描**：未联网查询 CVE/OSV；wheelhouse 的 SHA256SUMS 未逐项实算比对；构建镜像实际运行（root、健康检查、TLS 证书生成脚本）未在 Docker 内演练。
10. **安装/升级脚本**：install.sh / ndrctl / 升级包验签（特征库离线包签名/哈希）与文件权限仅粗查，未做完整发布链路审计；升级包若未强制验签将存在供应链风险。
11. **审计日志完整性**：审计详情已做敏感键掩码，但未验证所有写入路径（尤其异常/第三方回调）均无凭据落入日志；F-08 的 nginx 访问日志属于已确认泄露面。
12. **多租户/分布式部署边界**：探针与管理端多节点通信的认证、时间同步、重放防护未在真实多机环境验证；默认没有多租户隔离模型（单组织部署）。

---

## 7. 复现材料说明

- 本次未向仓库提交任何审计脚本或测试数据；所有动态请求通过版本库外临时目录中的 Python 脚本（TestClient）执行，使用独立临时 SQLite/NDR_DATA_DIR，临时目录在审计结束后删除。
- 动态探测分为三组：核心认证/RBAC/SSRF/WS 等（probe_dynamic、probe_dynamic2），默认管理员接管流程（probe_dynamic3）。
- 静态结论均给出文件与行号，便于 T32 直接定位整改；行号基于审计时源码快照。

## 8. 整改验收建议（供 T32 与复测）

1. 对 Critical/High：F-01、F-02、F-03 修复后必须补充自动化回归测试（见各条「回归测试建议」），并在隔离环境复跑本报告复现步骤确认原路径被阻断。
2. 对 Medium：至少覆盖 F-04（可信代理 IP）、F-05（令牌门禁一致）、F-06（令牌吊销）、F-07（统一错误响应）、F-08（WS 认证与日志）、F-09（CSP/令牌存储）、F-10（regex 超时/限制）、F-11（部署加固项）的代码/配置整改与回归。
3. 复测时请重新运行本报告第 4 节的关键请求序列（默认口令登录应失败、SSRF 绕过地址应 422、受限 WS 令牌应拒绝订阅或收不到事件、旧 access 登出后应 401、XFF 伪造不应改变审计 IP）。
4. 残余风险项（第 6 节）建议在发布前明确责任人并在文档中标注接受/后续计划。

---
报告结束。
