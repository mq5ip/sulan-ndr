# 溯澜 NDR 目录与共享契约归属（OWNERSHIP）

> 版本 v1.0 ｜ 维护：architect（t1）；变更依据 `docs/API.md` §21.4。本文档规定**谁可以改哪些文件**、**后端域模块如何自注册**、**core 对外契约**、**命名规范**与**完成定义**。任务执行中如遇本文档未覆盖的文件，遵循"谁的任务、谁的目录；跨域只读，改动先协商"。

## 1. 目录结构与归属总览

`@
流量分析追踪威胁检测系统开发/
├── docs/                         # 文档（architect 统筹；各域可补自己域的说明，但不改本文件与 API 契约正文）
├── README.md                     # 交付说明（t21 architect）
├── install.sh                    # Linux 一键部署入口（t14 platform）
├── VERSION                       # 版本号（t14/t21）
├── backend/
│   ├── requirements.txt          # 运行依赖（t2 architect 初始化，t14 可补部署期依赖）
│   ├── requirements-dev.txt      # 开发/测试依赖（t2）
│   ├── pytest.ini                # pytest 配置（t2）
│   ├── app/
│   │   ├── __init__.py           # __version__（t1 已建）
│   │   ├── main.py               # FastAPI app 工厂、中间件、异常处理、/health /version、自动装载 domains/*/router.py、启动钩子（t2）
│   │   ├── core/                 # 共享内核（t2 architect 唯一维护；其他域只读调用）
│   │   ├── models/               # 共享 SQLAlchemy 模型与枚举（t1 architect，冻结）
│   │   ├── domains/              # 域模块（见 §2 自注册约定）
│   │   │   ├── auth/ capture/ detection/ signatures/ analytics/ intel/ logs/
│   │   │   ├── distributed/ assets/ search/ incidents/ dashboards/ response/
│   │   │   └── notifications/ ai/ network/ system/
│   │   └── seeds/                # 演示种子与内置数据（t18 architect；各域可提供 seed_*.py 由 t18 调用）
│   └── tests/
│       ├── conftest.py           # 公共 fixture（t2）
│       ├── core/                 # core 测试（t2）
│       ├── domains/              # 各域测试 test_<module>_*.py（域负责人）
│       └── integration/          # 集成/全链路冒烟（t18 architect）
├── frontend/                     # React+TS+Vite+Tailwind+ECharts（t3 搭建；t15/t16/t17 页面；t19 走查）
│   ├── package.json / vite.config.ts / tailwind.config.* / index.html / tsconfig*.json
│   └── src/  app/ layouts/ pages/ components/ charts/ api/ realtime/ stores/ hooks/ styles/ utils/ types/
├── deploy/                       # t14 platform
│   ├── docker-compose.yml        # 服务 ndr-center（9443、卷 data/ 与 deploy/certs/、健康检查 /api/v1/health）
│   ├── Dockerfile
│   ├── certs/                   # server.crt / server.key 生成脚本或自签证书（不入库私钥时由安装脚本生成）
│   ├── systemd/                  # 可选 systemd 单元
│   └── nginx/                    # 可选反代配置
├── scripts/                      # t14：start-windows.bat、stop-windows.bat、部署辅助脚本
├── data/                         # 运行时数据（NDR_DATA_DIR；不入库）：ndr.db、pcap/、files/、logs/、reports/、upgrade/、.secret
└── .agent-teams/                 # 团队状态（只读诊断，不手改）
`@

**只读共享资产**：`backend/app/models/`（t1 冻结）、`backend/app/core/`（t2 维护，其他域只读）、`docs/API.md`（architect 维护）、`docs/ARCHITECTURE.md`、`docs/DESIGN_SYSTEM.md`、`docs/OWNERSHIP.md`（architect 维护）。需要变更时走 §6 流程。

**运行时目录**（相对 `NDR_DATA_DIR`，默认 `<repo>/data`；t2 提供路径工具函数）：`ndr.db`（SQLite，`DATABASE_URL` 可覆盖）、`pcap/`（上传与提取 PCAP 文件，`<uuid>.pcap`）、`files/`（还原文件，按扩展名/哈希命名）、`logs/`（日志文件源与导入文件）、`reports/`（AI 报告 `<report_uid>.md|.json`）、`upgrade/`（下载与导入的特征包 `<kind>-<version>.json`）、`.secret`（首次启动生成密钥）。写入者：pcap/files 由 capture 域写；logs 由 logs 域写；reports 由 ai 域写；upgrade 由 signatures 域写；清理任务由 retention（t13/system 设置 + t2/核心注册的清理任务，t13 提供）删除过期文件。

## 2. 后端域模块约定与自注册

### 2.1 域目录结构（建议，最小要求为 `router.py`）

`@
backend/app/domains/<module>/
├── __init__.py
├── router.py        # 必需：导出 router / routers（见 2.2）
├── schemas.py       # Pydantic v2 请求/响应模型（可在同域内拆分 schemas_*.py）
├── service.py       # 业务逻辑与数据库访问（可在同域内拆分 <topic>_service.py）
├── <feature>.py     # 引擎/适配器/解析器/后台任务等（如 capture: parser.py, pcap_engine.py, file_carver.py；detection: ids_engine.py, av_engine.py）
└── tests 放 backend/tests/domains/test_<module>_*.py
`@

### 2.2 自注册约定（核心自动装载）

- **主约定**：每个域在 `backend/app/domains/<module>/router.py` 导出模块级变量 `router: fastapi.APIRouter`（一个路由器，可带多个路由）。路由器**自带完整路径前缀**（例如 `APIRouter(prefix="/capture", tags=["capture"])`），路由路径写全（`"/tasks"`、`"/tasks/{task_id}"` 等）。**不写 `/api/v1` 前缀**。
- **多路由器**：当一个域覆盖多个顶层前缀时，导出 `routers: list[APIRouter]`（如 `[auth_router, users_router, tokens_router, audit_router]`，各带自己的 prefix 与 tags）。**不得**导出多个各自独立的顶层变量名让核心猜。
- **自动装载**（由 `app/main.py`（t2）实现）：遍历 `app/domains/*/router.py`（排序后导入，忽略以 `_` 开头的目录/文件），对每个模块取 `module.routers`（若存在，列表）否则取 `[module.router]`（若存在）；以 `app.include_router(r, prefix="/api/v1")` 装载。装载失败（导入错误/缺变量/路径重复）应在启动时抛出清晰错误，不静默跳过。
- **路由冲突**：同一完整路径 + 方法只能出现一次；固定路径（`/broadcasts/queue`、`/alerts/stats`、`/alerts/bulk-update`）必须先于参数化路径（`/alerts/{alert_id}`）在路由器内注册，或使用 `int:alert_id` 路径转换器避免冲突（`/alerts/{alert_id:int}`；FastAPI 的 `{alert_id:int}` 合法）。ID 为整数自增时建议统一 `{id:int}` 风格；字符串 ID（node_id、uid）用 `{node_id}`。路径命名见各域章节。
- **依赖注入**：路由用 `Depends(get_db)`、`Depends(get_current_user)`、`Depends(require_role(...))` / `Depends(require_roles(...))`（见 §3），认证依赖可挂在 `APIRouter(dependencies=[...])` 上（公开端点单独不加）；域内自定依赖写在同域文件，不放 core。
- **非域端点**：WebSocket `GET /api/v1/ws` 由 core（`app.core.ws` 的 `get_ws_router()`）在 `main.py` 中直接挂载，不属于任何域路由器；`/health`、`/version` 同样由 `main.py` 注册。域模块不得再注册这些路径。
- **优先级/顺序**：静态资源/前端 `dist` 的 SPA fallback 由 `main.py` 在 API 路由之后挂载（`/api/v1/*` 永不落入 SPA fallback；`/health` 在 `/api/v1/health`，同时可提供根级 `/health` 别名，但不强制）。
- **各域顶层前缀（冻结）**：

| 域目录（`app/domains/`） | 顶层前缀（最终挂载在 `/api/v1` 下） | 负责人（任务） |
|---|---|---|
| auth | `/auth`、`/users`、`/api-tokens`、`/audit-logs`（routers 列表） | architect (t2) |
| capture | `/capture` | capture-engineer (t4) |
| detection | `/detection` | detection-engineer (t5) |
| signatures | `/signatures` | detection-engineer (t5) |
| analytics | `/analytics` | analytics-engineer (t6) |
| intel | `/intel` | analytics-engineer (t6) |
| logs | `/logs` | platform-engineer (t7) |
| distributed | `/distributed`、`/probe`（routers 列表；/probe 用探针头认证，见 API.md §9.5） | platform-engineer (t8) |
| assets | `/assets` | soc-engineer (t9) |
| search | `/search` | soc-engineer (t9) |
| incidents | `/alerts`、`/incidents`、`/attack-chains`、`/correlation-rules`（routers 列表） | soc-engineer (t10) |
| dashboards | `/dashboards` | soc-engineer (t10) |
| response | `/response` | ai-response-engineer (t11) |
| notifications | `/notifications`、`/broadcasts`（routers 列表） | ai-response-engineer (t11) |
| ai | `/ai` | ai-response-engineer (t12) |
| network | `/network` | platform-engineer (t13) |
| system | `/system`（`/health`、`/version` 由 core t2 在 main.py 注册，不在此域） | platform-engineer (t13) |

- **域间调用**：允许 Python 直接 import 其他域的 `service.py` 中的纯函数（不得 import 其他域的 `router.py`、不得通过 HTTP 自调）；捕获事件统一用事件总线。对尚未实现的依赖域（如 t9 检索依赖 logs/capture），先按模型直接查询数据库实现，不要等对方 API 完成；不要修改对方文件。
- **后台任务**：域需要在启动时注册周期任务/事件订阅，在 `router.py` 或 `service.py` 暴露 `def register_hooks()` / `def start_background()` 可选函数（无副作用、幂等）——**约定**：核心在启动时对每个域模块检查可选钩子 `def on_startup(app) -> None`（同步）并调用；域内可在钩子中 `scheduler.register(...)`、`event_bus.subscribe(...)`、启动监听线程（daemon）。钩子缺失视为该域无需后台任务。线程/任务必须可优雅停止（注册停止函数或检查 shutdown 标志）。**实现以 app/core/scheduler.py 与 main.py 的实际 API 为准，钩子名 `on_startup` 固定。**

## 3. app/core 对外契约（t2 必须导出、其他域只依赖这些名字）

> t2 实现时保持下列模块路径与名称稳定；签名可以增加可选参数/默认值，**不得改名或改变语义**。t2 完成后把最终 `__all__` 或函数签名补记到本节末尾的"t2 确认"区（不改变既有约定）。

| 模块 | 必需导出 | 用途与要点 |
|---|---|---|
| `app.core.config` | `settings`（pydantic-settings 实例） | 读取 §ARCHITECTURE 环境变量：`ndr_env, demo_mode, data_dir, database_url, secret_key, http_host, http_port, https_port, tls_cert, tls_key, allowed_origins, seed_demo, capture_interface, response_live_enabled, host_ops_enabled, ai_context_max_tokens` 等；提供 `settings.is_linux`、`settings.ensure_data_dirs()`。 |
| `app.core.db` | `engine`、`SessionLocal`、`get_db`（FastAPI 依赖生成器）、`init_db()`（create_all + SQLite PRAGMA WAL/busy_timeout + 缺省设置初始化）、`session_scope()`（后台线程用上下文管理器） | 所有域通过 `Depends(get_db)` 拿请求级 Session；后台线程用 `session_scope()`。`Base` 从 `app.models` 导入。 |
| `app.core.errors` | `AppError(status_code:int, code:str, message:str, details:dict|None=None, headers:dict|None=None)`；`NotFoundError`、`ConflictError`、`ValidationAppError`（可选便捷子类）；`register_exception_handlers(app)` | 统一错误体 `{error:{code,message,details,request_id}}`；未捕获异常 500 不泄漏堆栈，写日志并带 request_id。业务抛 `AppError(404,"NOT_FOUND",...)`。 |
| `app.core.security` | `hash_password`、`verify_password`、`create_access_token(user)`、`create_refresh_token(user)`、`decode_token(token)`、`generate_api_token()`（返回 `(plain, prefix, token_hash)`）、`hash_token(value)`、`generate_confirm_token()`、`hash_confirm_token` | 密码哈希（bcrypt/pbkdf2，离线可用）；JWT HS256（`NDR_SECRET_KEY`）；API Token 格式 `tj_<prefix>_<secret>`；探针令牌 `tje_<prefix>_<secret>`（`generate_probe_token()` 可复用 `generate_api_token(prefix="tje")`；实现时保持 `generate_api_token(prefix="tj")` 默认）。 |
| `app.core.deps` | `get_current_user`（依赖，返回 User ORM）、`get_optional_user`、`require_role(*roles)`（返回依赖）、`require_roles(*roles)`（同义）、`require_admin`、`require_analyst`、`get_client_ip(request)` | 解析 `Authorization: Bearer` JWT 或 `X-API-Key`/Bearer `tj_` token；`must_change_password=true` 时仅放行 `/auth/me`、`/auth/change-password`、`/auth/refresh`、`/auth/logout`（其它 403 `details.reason="password_change_required"`）；API Token 校验 `scopes` 与有效角色（交集）；角色不足 403。 |
| `app.core.pagination` | `PageParams`（依赖：`page:int=1, page_size:int=20`，校验 1≤`page_size`≤200；支持 `Depends(PageParams)` 或 `PageParams.from_request`）、`paginate(query, params, schema=None)` / `paginate_rows(rows, total, params)`、`page_response(items,total,page,page_size)` | 返回契约 `{items,total,page,page_size,pages}`；`pages = ceil(total/page_size)`（total=0 时 pages=0）。域内自行 count/slice 时用 `page_response`。 |
| `app.core.time`（或 `app.core.utils.time`） | `utcnow()`（aware UTC）、`to_iso(dt)`（`YYYY-MM-DDTHH:mm:ss(.fff)Z`）、`parse_datetime(str)`、`ensure_utc(dt)`、`window_to_range(window)`（1h/6h/24h/7d/30d → (start,end)）、`parse_time_range(start,end,default_hours=24,max_days=90)` | 时间统一 UTC aware；SQLite 读回的 naive 值按 UTC 处理；输入不带时区 → 422。**导出名**：若 t2 放在其他路径，必须在 `app/core/__init__.py` 重导出上述名字。 |
| `app.core.events` | `event_bus`（单例）：`publish(type:str, data:dict, topic:str|None=None)`、`subscribe(topic:str|None, handler)`（或 `subscribe(event_type, handler)`——以 t2 实现为准，保持 publish 签名）、`WS_TOPIC_BY_EVENT` 映射 | 进程内线程安全发布/订阅；publish 不阻塞请求（队列/后台分发）；topic 由事件类型推导（API.md §19.3）。 |
| `app.core.ws` | `ws_manager`（`connect(ws, user, access_exp)`、`disconnect`、`broadcast(topic, message)`、`connection_count`）；`get_ws_router()`（返回 `/ws` 路由，由 main.py 挂载） | WebSocket Hub；校验 token、订阅集合、ping/pong、75s 超时、到期关闭 4401；订阅 `event_bus` 并转发。 |
| `app.core.audit` | `write_audit(db, *, request=None, user=None, action:str, resource_type:str, resource_id:str|int|None=None, outcome:str="success", detail:dict|None=None, actor_type:str="user")`；`client_ip(request)` | 写入 `audit_logs`（同请求事务或独立会话均可，失败不阻断主流程；推荐同事务）；action 用 `<resource>.<verb>`（如 `alert.update`、`response.approve`）；detail 自动打码敏感键。 |
| `app.core.scheduler` | `scheduler`（单例）：`register(name, func, interval_seconds, *, initial_delay=None, jitter=0)`、`start()`、`shutdown()`、`list_jobs()`（name/next_run_at/last_run） | 后台 daemon 线程调度器；任务函数内自建 `session_scope()`；异常捕获并记录，不退出线程；支持 `run_now(name)`（可选）。 |
| `app.core.dependencies_confirm`（路径可并入 system 域? **约定：确认令牌校验函数放 core**） | `require_confirm_token(db, request_or_token, action, target, user)`（校验 `X-Confirm-Token`/body，返回 ConfirmationToken 或抛 428/422；成功后置 `used_at`）；`issue_confirm_token(db, user, action, target, purpose)` | 实现于 `app.core.confirm`，供 system/network/response 域复用。校验失败抛 `AppError(428,"CONFIRMATION_REQUIRED",...,details={"reason":...})` 或 422 mismatch。 |
| `app.core.settings_service`（或 system 域 service 暴露；**约定由 system 域（t13）提供 `get_setting(db,key)`/`get_settings(db)` 并在 `app/core/__init__.py` 以 `settings_cache` 形式只读缓存**） | `settings_registry`：键 → {default,type,category,description,options,min,max,is_secret,readonly}；`get_setting`/`get_settings`/`update_settings` | 注册表是 §API 21.2 的唯一代码化来源（`app/domains/system/settings_registry.py`，t13）；其他域读写设置走 `get_setting(db, "retention.flow_days")` 或 `get_settings(db)`，不直接查表。t2 的 `init_db` 在启动时调用注册表补齐缺省行。 |
| `app.core.seed_hooks`（可选） | — | t18 种子通过 `app/seeds/` 与 `seed_demo_data(db)` 在启动时按 `NDR_SEED_DEMO` 调用，由 t2 预留调用点（`if settings.seed_demo: run_demo_seeds()`，导入失败不阻断启动并记录警告）。 |
| `app.core.auth_optional`（可选） | — | 探针面端点使用 `app.core.probe_auth`：`get_probe(db, x_probe_id, x_probe_secret)` 校验 `X-Probe-Id`/`X-Probe-Secret`（hash 比对，常量时间）并返回 ProbeNode，失败 401；由 t8 在 distributed 域实现即可，但其他域若需要读取探针信息直接查 `probe_nodes`。 |

> **路径备注**：上表"模块"列为逻辑归属；t2 实现时允许把 `time` 放进 `app.core.utils`、把 confirm 放入 `app.core.confirm`，但**所有列出的名字必须能从 `app.core` 顶层 import**（`from app.core import settings, get_db, get_current_user, require_roles, AppError, page_response, event_bus, write_audit, scheduler, utcnow, to_iso`）。`app/core/__init__.py` 负责重导出。

**t2 确认区**（t2 已回填，2026-12-14；`pytest tests/core` 全绿、uvicorn/OpenAPI 冒烟通过）：

- 上表全部契约名均可从 `app.core` 顶层 import（已用导入脚本核对）。`app.core.get_settings` 是**设置读取服务**（`get_settings(db)` → `{key: value}`）；`Settings` 对象工厂在 `app.core.config`（`app.core.config.get_settings`，在 `app.core` 重导出为 `get_app_settings`；全局单例 `settings`）。
- `paginate` 支持两种调用式：`paginate(db, stmt, params, schema=None)` 与 `paginate(stmt, params, schema=None, db=db)`；`schema` 为 pydantic 模型类时返回 `model_dump(mode="json")` 后的 dict 列表（时间字符串以 `Z` 结尾，可直接作为路由返回值）；`PageParams` 可 `Depends(PageParams)`、`PageParams.from_request(request)` 或直接构造 `PageParams(page=1, page_size=20)`。`schema=None` 时返回 ORM 对象列表。
- `ws_manager.connection_count` 是 int 属性（`connections_count()` 方法亦可用）；WS 路由 `get_ws_router()` 由 `app.main` 挂载到 `/api/v1/ws`，不在 OpenAPI 中。
- `app.core.schemas` 提供 `APIModel`、`ORMModel`、`UTCDateTime`、`OptionalUTCDateTime`、`MessageOut(ok=True, message=None)`；`app.core.errors` 额外提供 `BadRequestError/UnauthorizedError/ForbiddenError/RateLimitedError/error_payload/error_response/get_request_id`。
- 错误体 `{error:{code,message,details,request_id}}`；`details` 为空时输出 `[]`；FastAPI 请求校验 422 由 `register_exception_handlers` 统一为标准错误体（`VALIDATION_ERROR`）。
- 事件总线：`event_bus.subscribe(topic, handler)`（`topic=None` 或 `"*"` 接收全部）、`unsubscribe(topic, handler)`、`publish(type, data, topic=None)` 非阻塞、`emit(type, data)` 同步派发（测试/工具用）；`publish_after_commit(db, type, data)` 在 commit 后发布、rollback 丢弃。`event_bus.start()/shutdown()` 由 `app.main` lifespan 管理。`WS_TOPIC_BY_EVENT` 含 18 个事件类型、`ALL_WS_TOPICS` 11 个主题。
- 告警基础服务：`upsert_alert(db, *, title, source, severity="medium", engine=None, alert_type=None, description=None, dedup_key=None, dedup_window_seconds=None, confidence=None, status=None, alert_uid=None, **fields)` → `(Alert, created)`；**不 commit**（调用方 `db.commit()` 后发布 `alert.created|alert.updated`）；同 `dedup_key` 窗口内合并：`hit_count+1`、severity 取高、confidence 取大、evidence 浅合并、tags 去重合并、原 src_ip/dst_ip/title/description 保留、引用字段（incident_id/asset_id/flow_id/dns_record_id/tls_session_id/file_id/pcap_file_id/ioc_id/probe_id/assignee_id）以非空新值覆盖；`closed/false_positive` 不合并。未传 `dedup_window_seconds` 时取设置 `detection.dedup_window_seconds`。
- 审计：`write_audit(db, *, request=None, user=None, action, resource_type, resource_id=None, outcome="success", detail=None, actor_type="user", status_code=None, username=None)` **不 commit**，随业务事务提交落库（savepoint 内写入，失败不阻断主流程）；API Token 调用自动 `actor_type="api_token"`；`client_ip(request)` 可取客户端 IP。`app.core.deps` 的 `get_current_user` 支持 `Authorization: Bearer <jwt|tj_ token>` 与 `X-API-Key: tj_...`，在 `request.state` 写入 `user/role/auth_kind/api_token`。
- 确认令牌：`issue_confirm_token(db, user, action, target, purpose="host_action", ttl_seconds=None)` → `(plain_token, ConfirmationToken)`（**调用方 commit**；action 须在 `CONFIRM_ACTIONS` 内：service.restart、host.reboot、network.apply、host.isolate、host.restore、dns.apply；TTL 取设置 `security.confirm_token_ttl_seconds`）；`require_confirm_token(db, request_or_token, action, target, user=None)` 校验并原子消费（缺失/无效/已用/过期 → 428 `CONFIRMATION_REQUIRED`，action/target 不匹配 → 422；写审计 `confirm.use`）。**非 Linux 模拟路径或功能关闭分支不得调用它**（避免消耗令牌）。
- 设置服务：`get_setting(db, key, default=_UNSET)`（int/bool/json 键返回类型化值）、`get_setting_typed`、`get_settings(db)`（dict）、`get_settings_items(db, category=None)`（API §17.3 形状 `{items,total,categories}`，未知 category → 422）、`update_settings(db, items, *, user=None)`（**不 commit**；未知键 422 `details={"keys":[...]}`、只读 422、类型/范围 422 `details=[{field,message}]`、`response.live_enabled=true` 需 env `NDR_RESPONSE_LIVE_ENABLED` 否则 409 `LIVE_MODE_DISABLED`、`host.ops_enabled=true` 需 env `NDR_HOST_OPS_ENABLED` 否则 409 `HOST_OPS_DISABLED`；返回 `[{key,value}]`）、`validate_setting_value(defn, value)`。`ensure_defaults(db)` 在 `init_db()` 中调用补齐缺省行。
- 系统域：`domains/system/settings_registry.py` 现有 49 个设置键、17 个分类（`SettingDef(key, default, type, category, description, options=None, min=None, max=None, max_length=None, is_secret=False, readonly=False)`，`SETTINGS_REGISTRY` / `SETTINGS_BY_KEY` / `CATEGORIES`）；`domains/system/router.py` 现有 `GET /system/version`、`GET /system/settings`（viewer+）、`PUT /system/settings`（admin，body `{items:[{key,value}]}`，返回 `{updated:[...]}`，审计 `system.settings.update`）。**t13 在该域追加** `/system/info`、GeoIP、services、host/reboot、confirmations 端点与相应设置键（只追加键，不改已冻结键名/类型/默认值；需要改走 CONTRACT_CHANGES.md）。
- `app.core.db`：`engine`、`SessionLocal`（`autoflush=False, expire_on_commit=False`）、`get_db`（请求依赖，产出 Session）、`session_scope()`（上下文管理器，提交/回滚/关闭）、`init_db()`（`create_all` + 缺省设置 + 空库建初始管理员）、`reset_db()`（drop+create+缺省+初始管理员，供测试）、`dispose_engine()`。SQLite 默认启用 WAL / foreign_keys / busy_timeout=30000；`:memory:` 自动 StaticPool；`DATABASE_URL` 给 PostgreSQL 时原样使用。
- 版本：`app.core.version.get_version_info()` 读 `VERSION`（回退 `app.__version__`）；`build` 取 env `NDR_BUILD|TJ_BUILD`（默认 `"dev"`），`git_commit` 取 env `NDR_GIT_COMMIT`（缺省 null）。`NDR_DEMO_MODE`、`TJ_DEMO_MODE` 均被接受（`settings.demo_mode`；非 Linux 且未显式设置时默认 `true`）。
- 初始管理员：`users` 表为空时创建 `admin`，口令取 `NDR_INITIAL_ADMIN_PASSWORD`；未设置时生成随机强口令写入 `<data>/initial_admin_password.txt`（0600，无固定默认口令）/ `must_change_password=True`，日志不打印口令。
- 启动钩子：`app.main` lifespan 顺序 = `ensure_data_dirs` → `init_db` → `event_bus.start` → `scheduler.register("core.stats_tick", emit_stats_tick, 5, initial_delay=1)` → `scheduler.start` → 各域 `on_startup(app)` 钩子（异常使启动失败）→ 种子钩子（`settings.seed_demo` 时尝试 `app.seeds.run_demo_seeds`，模块不存在则跳过，异常仅记日志）。**注意**：域 `on_startup` 若需要注册周期任务用 `scheduler.register(name, func, interval_seconds, *, initial_delay=None, jitter=0)`，`func` 须为无参同步函数且自行管理 DB Session。
- 测试：`backend/tests/conftest.py` 在导入 app 前设置临时 `NDR_DATA_DIR`、`DATABASE_URL=sqlite:///<tmp>/test.db`、`NDR_LOG_LEVEL=CRITICAL`、`NDR_DEMO_MODE=false`、`NDR_RESPONSE_LIVE_ENABLED=false`、`NDR_HOST_OPS_ENABLED=false`。共享 fixtures：`app`、`clean_db`、`client`（完整 lifespan 的 TestClient，每用例前 `reset_db` 并重置登录限流）、`users`（`t_admin/t_analyst/t_viewer`，密码 `<测试口令>`，`must_change_password=False`）、`admin_token/analyst_token/viewer_token`、`admin_headers/analyst_headers/viewer_headers`、`db_session`；helpers：`login(client, username, password)`、`recv_json(ws, timeout=5.0)`、`wait_until(predicate, timeout=3.0)`、`headers_for(user, expires_minutes=30)`；常量 `TEST_PASSWORD="<测试口令>"`、`DEFAULT_ADMIN_USERNAME="admin"`、`DEFAULT_ADMIN_PASSWORD="<旧默认口令>"`。域测试放 `backend/tests/domains/test_<module>_*.py`，直接 `from conftest import ...` 取 helper。
- 新增端点（已回填 API.md §17.1 与 CONTRACT_CHANGES.md）：`GET /api/v1/ready`（别名 `/ready`）、`GET /api/v1/version`（别名 `/version`）、`GET /api/v1/system/version`；`GET /api/v1/health` 及根级 `/health`。`app/router.py` 的 `/api/{rest:path}` 兜底在所有域路由之后注册，未匹配 API 返回标准 404 错误体。
- 已知取舍：`GET /health` 的 `capture` 组件在 capture 域未实现时返回 `status:"unavailable"`；`stats.tick` 每 5s 广播（前端/测试按 topic 订阅）；测试默认 SQLite 单文件；WS 鉴权失败握手后 close 4401，access token 到期由服务端主动 close 4401。

## 4. 各域负责人与文件归属矩阵

| 任务 | 域/目录 | 负责人（member） | 可写范围（示例） | 不应改动 |
|---|---|---|---|---|
| t1 | 共享契约与文档 | architect | `docs/{ARCHITECTURE,BENCHMARK,API,DESIGN_SYSTEM,OWNERSHIP}.md`、`backend/app/models/**` | 业务域代码 |
| t2 | core + auth | architect | `backend/app/core/**`、`backend/app/main.py`、`backend/app/domains/auth/**`、`backend/tests/{core,domains/test_auth*}`、`conftest.py`、requirements*、pytest.ini | models（冻结）、其他域 |
| t3 | 前端工程与壳 | frontend-engineer | `frontend/**`（工程配置、设计 token/组件库、登录、路由壳、API 客户端、WS 单例、全局布局、账户/改密） | backend |
| t4 | capture | capture-engineer | `backend/app/domains/capture/**`、`backend/tests/domains/test_capture*` | models、core、其他域 |
| t5 | detection + signatures | detection-engineer | `backend/app/domains/{detection,signatures}/**`、`backend/tests/domains/test_{detection,signatures}*`、可选内嵌特征库 JSON 放域目录 `data/` 子目录（代码内置） | models、core |
| t6 | analytics + intel | analytics-engineer | `backend/app/domains/{analytics,intel}/**`、`backend/tests/domains/test_{analytics,intel}*` | models、core |
| t7 | logs | platform-engineer | `backend/app/domains/logs/**`、`backend/tests/domains/test_logs*` | models、core |
| t8 | distributed | platform-engineer | `backend/app/domains/distributed/**`（含 `/probe` 路由）、`backend/tests/domains/test_distributed*` | capture/logs 域（可 import 其 service） |
| t9 | assets + search | soc-engineer | `backend/app/domains/{assets,search}/**`、`backend/tests/domains/test_{assets,search}*` | capture/incidents 域 |
| t10 | incidents + dashboards | soc-engineer | `backend/app/domains/{incidents,dashboards}/**`、`backend/tests/domains/test_{incidents,dashboards}*` | 其他域 |
| t11 | response + notifications | ai-response-engineer | `backend/app/domains/{response,notifications}/**`、`backend/tests/domains/test_{response,notifications}*` | 其他域 |
| t12 | ai | ai-response-engineer | `backend/app/domains/ai/**`、`backend/tests/domains/test_ai*` | 其他域 |
| t13 | network + system | platform-engineer | `backend/app/domains/{network,system}/**`、`backend/tests/domains/test_{network,system}*`、`backend/app/domains/system/settings_registry.py` | core、models |
| t14 | 部署与发布 | platform-engineer | `install.sh`、`deploy/**`、`scripts/**`、`VERSION`、`backend/requirements-deploy.txt`（如需） | 业务代码（发现缺陷回报给负责人或 captain） |
| t15 | 大屏 | frontend-engineer | `frontend/src/pages/screen/**`、`frontend/src/layouts/ScreenLayout*`、大屏相关 `components/domain/**`、图表封装 | backend |
| t16 | 控制台 A | frontend-engineer | `frontend/src/pages/{dashboard,capture,detection,events,alerts,search,assets,intel}/**` 及对应组件/API 模块 | backend |
| t17 | 控制台 B | frontend-engineer | `frontend/src/pages/{ai,reports,response,notifications,logs,distributed,network,system,about}/**` 及对应组件/API 模块 | backend |
| t18 | 演示种子与集成 | architect | `backend/app/seeds/**`、`backend/tests/integration/**`、必要时 `docs` 补充 | 业务域代码（缺陷回报） |
| t19 | 联调与视觉走查 | frontend-engineer | `frontend/**` 修复、`docs/UI_REVIEW.md`（新建） | backend |
| t20 | 全链路验收与质量报告 | architect | `docs/QA_REPORT.md`（新建）、`backend/tests/integration/**` | 业务域代码（缺陷回报） |
| t21 | README 与发布 | architect | `README.md`、`VERSION`、`docs/OPERATIONS.md`（新建） | 业务域代码 |

### 4.1 前端归属（t3 之后由 frontend-engineer 统一负责，t15–t17/t19 在 frontend/ 内协作）

- `frontend/src/styles/tokens.css`：**设计 token 与 DESIGN_SYSTEM §2–§4 一一对应**；改动需同步设计文档。
- `frontend/src/components/ui/@*`：基础组件（Tj 前缀）；`components/domain/*`：领域组件（SeverityBadge、AttackChainGraph 等）。
- `frontend/src/api/*`：按域拆分的 API 模块（`client.ts` 基类 + `auth.ts, capture.ts, detection.ts, signatures.ts, analytics.ts, intel.ts, logs.ts, distributed.ts, assets.ts, search.ts, incidents.ts, dashboards.ts, response.ts, notifications.ts, ai.ts, system.ts, network.ts, ws.ts`），类型放 `frontend/src/types/*`。每个 API 模块返回类型必须与 API.md 字段名一致（snake_case 直接使用，不做自动 camelCase 转换，避免字段漂移）。
- `frontend/src/router.tsx`：全部路由注册（含权限 meta 与懒加载）；新增页面路由须先更新 DESIGN_SYSTEM §7。

### 4.2 测试归属

- `backend/tests/core/`：t2；`backend/tests/domains/test_<module>_*.py`：各域负责人（与域同时提交）；`backend/tests/integration/`：t18/t20。测试用 FastAPI `TestClient` + 临时 SQLite（`tmp_path` 或内存）；每个域至少覆盖：权限（401/403）、校验错误（422）、核心成功路径、安全边界（模拟/降级/令牌/SSRF 等）、关键状态机。`backend/tests/conftest.py` 提供 `client`、`admin_token`、`analyst_token`、`viewer_token`、`db_session` 等 fixture（t2 建立，严禁依赖外部网络；所有外呼（AI/情报/防火墙/通知）在测试中必须被 mock 或走模拟/降级）。

## 5. 命名与编码规范

- **Python**：包/模块 snake_case；类 PascalCase；函数/变量 snake_case；常量 UPPER_SNAKE；SQLAlchemy 模型在 `app/models` 已冻结；域内 Pydantic 模型以 `...In`（请求）/`...Out`（响应）/`...Update`（部分更新）结尾；服务函数直接以动词命名（`create_alert`）。不得 `from app.models import *`。
- **数据库**：表名复数 snake_case（已冻结）；新增索引命名 `ix_<table>_<cols>`（t1 已有者保持）；禁止在域代码里 `Base.metadata.create_all` 之外建表/改列；需要临时表用内存结构。
- **API**：路径 kebab-case 或单词（`/ids-rules`、`/av-signatures`、`/upgrade-sources`、`/upgrade-history`、`/enrollment-tokens`、`/attack-chains`、`/correlation-rules`、`/discovery-candidates`、`/pcap/extract`）；路径参数 snake_case（`{alert_id}`、`{node_id}`、`{data_type}`）；JSON 字段 snake_case；ID 为 int 自增（models 约定）或 `*_uid` 字符串（对外可展示）；布尔字段 `is_*`/`has_*`；时间字段 `*_at`/`start`/`end`（查询参数）/`first_seen`/`last_seen`/`start_time`/`end_time`（模型）；写操作禁止用 GET（除明确标注的 `/test`? 不——测试通信用 POST）；POST 动作返回 200 或创建 201、异步 202（见 API.md §1）。
- **错误**：业务异常一律 `AppError`，模块内不 `return {"error":...}`；错误码只用 API.md §1.4/§21.3 的集合，附加原因放 `details.reason`。
- **审计 action**：`<resource>.<verb>`（`auth.login`、`user.create`、`rule.update`、`pcap.upload`、`response.approve`、`settings.update`、`signature.activate`、`host.reboot`、`network.apply` 等）；资源 `resource_type` 用单数表意（`alert, incident, rule, signature_package, firewall_device, response_action, notification_channel, broadcast, log_source, probe, asset, settings, service, network_interface, route, dns, confirmation, ioc, ai_report, user, api_token`）。
- **代码边界**：域代码不得 `import` 其他域的 `router.py`；不得使用全局可变状态做跨域数据传递（事件总线/DB 除外）；线程中不得持有请求 `Session`；同步阻塞型耗时操作（嗅探、大量解析、AI 调用）须放线程/后台并设超时；所有外呼使用 `requests/httpx` 带 `timeout` 与大小上限（见 ARCHITECTURE §8）。
- **依赖**：后端只用 `backend/requirements.txt` 已列依赖（t2 初始化：fastapi、uvicorn、sqlalchemy、pydantic、pydantic-settings、python-multipart、PyJWT/pyjwt、passlib 或 hashlib、httpx/requests、psutil；可选：scapy 或自研 pcap 解析（需评估）、paramiko 可选、pytest 开发）。**新增第三方依赖必须告知 captain 并加入 requirements 与 README**；优先纯 Python 标准库 + 已有依赖实现（PCAP 读写、DNS/TLS 解析、MAC 厂商表可选内置）。不得使用需要在线下载模型/词表的依赖（除非可选且缺失时降级）。
- **模拟/降级**：任何平台相关或外部依赖功能必须有"当前平台/依赖不支持 → 显式模拟或降级并标注"的分支（`is_simulated/simulated/executed/is_fallback/degraded`），不得假装成功，不得 500。
- **安全**：不回显密钥/哈希；SQL 用参数化（ORM 或 `text()` 绑定参数）；不拼接 shell（如必须执行系统命令用参数列表且命令白名单固定，不拼接用户输入）；上传文件名净化；下载响应带 `Content-Disposition: attachment` 与 `X-Content-Type-Options: nosniff`；HTML 输出前端不自造 `dangerouslySetInnerHTML`（AI 报告 Markdown 渲染须净化或只允许白名单语法）。

## 6. 共享契约变更流程（与 API.md §21.4 一致，摘要）

1. 冻结项：`backend/app/models/**`、`backend/app/core/**`（t2 交付后由 architect 维护）、`docs/API.md`、`docs/ARCHITECTURE.md`、`docs/DESIGN_SYSTEM.md`、`docs/OWNERSHIP.md`。
2. 变更申请：发现契约缺口/矛盾时，**不要直接改冻结文件**；向 captain 发消息（并抄送 architect）说明：位置（文件/章节/字段）、问题、建议改法、影响域。architect 汇总到 `docs/CONTRACT_CHANGES.md` 并落地修改，随后通知受影响域。
3. 兼容原则：只增不改不删；新增字段必须可空或有默认；新增路由需避免与现有路径冲突；新增设置键必须同时更新 API.md §21.2；新增枚举值追加到 `models/enums.py` 的 `ALL` 元组并通知所有域。
4. 任何 PR/提交（本团队按文件直接落盘）不得修改他人域文件；跨域小修复（如拼写）也须先通过 captain 获得文件所有者同意并在报告中列明。
5. 变更后验证：`python -c "import app.models; Base.metadata.create_all(...)"` 冒烟；启动应用确认路由自动装载无冲突（t2 之后）；相关域测试通过。

**CONTRACT_CHANGES.md 初始记录（v1.0，t1）**：冻结 `app/models/**`（57 表）与 `docs/{API,ARCHITECTURE,DESIGN_SYSTEM,OWNERSHIP,BENCHMARK}.md`；核心约定见 §3；后续变更追加于此（由 architect 或 captain 指定人维护）。

## 7. 完成定义（Definition of Done，所有域通用）

1. **契约一致**：路由路径/方法/字段/错误码/状态机/枚举与 `docs/API.md` 和 `app/models/` 一致（不得改名；如不一致先提变更）；响应字段包含文档列出的全部必需字段（可多返回可选字段）。
2. **自注册可装载**：`app/domains/<module>/router.py` 导出 `router`/`routers`；能被 `app/main.py` 自动装载（t2 完成后本地启动验证 `/api/v1` 前缀与 OpenAPI 文档可见）。
3. **权限与审计**：按 API.md §21.1 实施 `require_roles` 与 scope；写操作写审计；密钥不回显；敏感导出写审计。
4. **安全边界**：沙箱不执行样本；响应默认模拟、真实响应受限且可审批/回滚；AI 可降级且不自动执行建议；非 Linux 特权操作显式模拟；外呼有 SSRF 防护、超时与大小限制；不引入主动扫描/爆破/漏洞利用行为。
5. **健壮性**：输入校验（422）；不因外部依赖失败 500；错误信息含可定位的 `code`/`reason` 与 request_id；分页/时间窗上限生效；后台任务异常隔离。
6. **测试**：`backend/tests/domains/test_<module>_*.py` 覆盖上述 1–5 的关键路径，全部通过（pytest，不联网）；新增依赖已入 requirements。
7. **报告**：完成后向 captain 发送一条简报（任务 id、attempt_id、改动文件列表、验证命令与结果、未决问题/风险、对下游的依赖提示）。跨域缺陷或契约缺口：在报告中明确"需谁修什么"，不自行改他人文件。
8. **不越界**：只改自己任务的所有权范围；不改 .agent-teams/ 状态文件；不提前实现后续任务。

## 8. 任务 → 域对照（简要）

| 任务 | 域/交付 | 主要依赖 |
|---|---|---|
| t2 | core + auth（认证/RBAC/审计/事件总线/WS Hub/调度器/路由装载/health/version/设置初始化） | t1 |
| t3 | 前端工程 + 设计系统落地 + 登录 + 路由壳 + 全局布局 + 播报组件基础 | t1（API/DESIGN_SYSTEM） |
| t4 | capture（采集/解析/还原/PCAP/flows/dns/tls） | t1,t2 |
| t5 | detection + signatures（IDS/AV/内置库/规则/特征包升级） | t1,t2 |
| t6 | analytics + intel（行为异常/情报/沙箱） | t1,t2 |
| t7 | logs | t1,t2 |
| t8 | distributed + /probe | t4,t7 |
| t9 | assets + search | t2,t4,t7 |
| t10 | incidents（alerts/incidents/attack-chain/correlation）+ dashboards | t5,t6,t7,t9 |
| t11 | response + notifications/broadcasts | t1,t2 |
| t12 | ai | t10,t11 |
| t13 | network + system（设置/GeoIP/服务/确认令牌） | t1,t2 |
| t14 | deploy/install/HTTPS 9443/Windows 脚本/版本 | t2,t3,t13 |
| t15 | 大屏 4 屏 | t3,t4,t8,t10 |
| t16 | 控制台页面 A：检测/采集/事件/告警/检索/资产/情报/总览 | t2,t3 |
| t17 | 控制台页面 B：AI/报告/响应/通知播报/日志/分布式/网络/系统/关于 | t7,t8,t11,t12,t13,t14,t16 |
| t18 | 种子数据 + 全链路冒烟 | t4–t14 |
| t19 | 联调 + 视觉走查 | t15,t17,t18 |
| t20 | 全链路验收 + 安全边界检查 + 质量报告 | t19,t18 |
| t21 | README/运维手册/发布 v1.0.0 | t14,t18,t20 |

---

*本文档与 docs/API.md §21.4 共同构成共享契约变更流程；任何冲突以 captain 裁定并记录到 docs/CONTRACT_CHANGES.md。*
