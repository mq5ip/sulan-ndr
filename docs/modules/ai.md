# ai AI 研判与响应建议域

> 域代码：`backend/app/domains/ai/` ｜ 路由前缀：`/api/v1/ai` ｜ 模型：`ai_providers`、`ai_conversations`、`ai_messages`、`ai_insights`、`ai_reports`、`ai_usage`（`backend/app/models/ai.py`）｜ 测试：`backend/tests/ai/`

本域提供 AI 研判（告警/告警上下文 -> 结构化判定与处置建议）、安全助手会话（非流式与 SSE 流式）、AI 报告生成（日报/周报/事件报告/自定义，Markdown/JSON 落盘与 Word `.docx`/PDF 导出）、用量统计，以及 OpenAI 兼容模型服务商管理与本地规则引擎降级。

核心原则：

- **默认降级**：无可用远程 Provider、Provider 禁用、缺少密钥、超时/网络失败/非 2xx 或 `ai.enabled=false` 时，一律回退本地规则引擎，返回 `is_fallback=true, provider="fallback"`；AI 端点不因模型不可用返回 5xx（非法入参/引用不存在仍 4xx）。`provider_type="local"` 的 Provider 正常执行时 `is_fallback=false, provider=<name>或"local"`。
- **只建议不执行**：AI 响应建议（`response_suggestions`）均带 `requires_confirmation: true`，绝不自动触发响应动作。
- **出站默认拒绝**：Provider 地址默认拒绝私网、回环、云元数据与保留地址；内网/本机模型必须由管理员显式在 `config` 中开启 `allow_private` / `allow_local`。
- **密钥不回显**：`api_key` 加密存储（`enc:v1:` 前缀），任何 API 响应与审计只暴露 `has_api_key`。

## 1. 模块结构

| 文件 | 职责 |
|---|---|
| `providers.py` | Provider 出站调用层：`validate_outbound_url` / `build_completions_url`（配置期）、`http_request`（发送期）、`call_provider` / `stream_provider`、`test_provider_connection`、`provider_available`、`encrypt_secret` / `decrypt_secret`、回环别名归一与 `allow_local`/`allow_private` 门控。 |
| `provider_service.py` | Provider CRUD、严格布尔校验 `_config_flag`、`_validate_endpoint`、连接测试、默认 Provider 切换、状态汇总 `provider_status`、序列化（不回显 `api_key`）、审计。 |
| `context.py` | 告警/事件等引用解析 `resolve_ref`、上下文摘要拼装、隐私脱敏 `mask_payload`、提示注入防护 `wrap_untrusted` / `build_system_prompt`。 |
| `local_engine.py` | 本地规则引擎与启发式模板（洞察、建议、报告叙述、聊天兜底）。 |
| `chat_service.py` | 会话/消息 CRUD（仅本人）、上下文预算截断（`ai.context_max_tokens`）、标题自动生成、非流式发送 `send_message`、流式准备 `prepare_stream_turn` 与 `stream_chat` SSE 生成器、`ai_usage` 记录。 |
| `insight_service.py` | 洞察生成与 `input_hash` 缓存（`ai.insight_cache_ttl_seconds`）、远程 JSON 容错解析、失败/禁用降级、`AiInsight` 落库、`ai.insight` 事件与审计。 |
| `report_service.py` | 报告创建（`daily`/`weekly`/`incident`/`custom`）、数据聚合与 KPI、本地/远程叙述、Markdown/JSON 渲染、落盘 `<data_dir>/reports/<report_uid>.md/.json/.docx/.pdf`、`available_formats`、Word/PDF 下载（缺失时按需重建）、列表/详情/下载/删除、`ai.report` 事件与审计。 |
| `report_exporters.py` | 纯 Python 标准库导出：Markdown 块解析（标题/段落/列表/表格/建议标记）；DOCX 用 `zipfile` + WordprocessingML（标题/表格/列表/样式，建议章节高亮）；PDF 用 Type0 CJK（`STSong-Light`/`UniGB-UCS2-H`）+ ToUnicode CMap，A4 自动分页、表头跨页重复、长行换行、页眉页脚，不依赖系统字体，不新增生产依赖。 |
| `usage_service.py` | 用量聚合 `get_usage`：`group_by` ∈ `day`/`provider`/`model`/`user`，admin 可看全部/按 `user_id` 过滤，非 admin 仅自己。 |
| `schemas.py` | 请求体模型。 |
| `router.py` | 路由装配（前缀 `/ai`，导出 `router`，14 条路径）。 |
| `__init__.py` | 包说明。 |

## 2. 权限矩阵

| 操作 | viewer | analyst | admin |
|---|---|---|---|
| `GET /ai/status`、会话/消息（仅本人）、洞察/报告读取/下载、用量（仅自己） | ✓ | ✓ | ✓ |
| `POST /ai/insights`、`POST /ai/reports`、`DELETE /ai/insights/{id}`、`DELETE /ai/reports/{id}` | — | ✓ | ✓ |
| 会话删除（owner/admin） | owner | owner | ✓（可删他人） |
| Provider 列表/详情/创建/更新/删除/测试/设默认 | — | — | ✓ |
| 用量查看他人 `user_id` | — | — | ✓（非 admin 传他人 → 403 `FORBIDDEN`） |

## 3. Provider 与出站安全（T53）

### 3.1 `config` 门控标志

| 标志 | 类型/默认 | 放行范围 | 说明 |
|---|---|---|---|
| `config.allow_local` | bool / `false` | 回环：`127.0.0.0/8`、`::1`、`localhost`、`localhost.localdomain`、`ip6-localhost`、`ip6-loopback`、`*.localhost` | 供本机 Ollama 等。`localhost` 别名校验/请求归一为 `127.0.0.1`；显式 `[::1]` 发送保留 IPv6 字面量（校验时以 `127.0.0.1` 替代，规避平台把 `::1` 归为 `reserved` 的先判规则）。 |
| `config.allow_private` | bool / `false` | RFC1918（`10/8`、`172.16/12`、`192.168/16`）、IPv6 ULA（`fc00::/7`）、CGNAT（`100.64.0.0/10`） | 供内网 Ollama/vLLM 等。**不能替代 `allow_local`**：仅开 `allow_private` 时回环仍 422 `ssrf_blocked`。 |

- 两标志可同时开启；默认均为 `false`（私网与回环一律拒绝）。
- 标志必须为 JSON 布尔值；`"true"`/`"false"`/`1`/`0`/`null`/`[]`/`{}` 等 → 422 `VALIDATION_ERROR`，`details.field` 为 `config.allow_local` 或 `config.allow_private`，message 提示「必须为布尔值（true 或 false）」。
- PATCH 合并 `config` 时删除某个标志（传 `null` 或改为 `false`）会对现有 `base_url` 重新校验；不再满足时返回 422 且不落库。
- 仅 admin 可管理 Provider（analyst/viewer → 403）。

### 3.2 永久拒绝（任何标志组合）

- 云元数据：`169.254.169.254`、`100.100.100.200`、`fd00:ec2::254`，主机名 `metadata.google.internal`、`metadata.goog`、`metadata`、`instance-data`。
- 链路本地 `169.254.0.0/16`、`fe80::/10`；组播、未指定（`0.0.0.0`、`::`）、保留地址；IPv4 混淆写法（十进制/八进制/十六进制）与 IPv4-mapped IPv6 按统一解析后判定。
- `.local`、`.internal` 等内部后缀永久拒绝；`*.localhost` 跟随 `allow_local`。
- 3xx 重定向不跟随；禁 userinfo；仅 `http`/`https`。

### 3.3 DNS 与配置期/发送期一致性

- DNS 解析（`socket.getaddrinfo`）出的**每个地址**都逐一检查，任一受限即拒绝；错误 `details.host` 为原主机名。
- 配置期（`POST/PATCH /ai/providers`、`build_completions_url` 对 `config.completions_path` 的校验）对不可解析域名可保存；发送期（`http_request` 内 `check_outbound_url`，`require_resolved=True`）要求可解析，解析失败 422 `ssrf_blocked`。
- 配置期与发送期使用同一组 `allow_local`/`allow_private`；`call_provider`、`stream_provider`、`test_provider_connection` 与 `/test` 均透传。
- 错误响应示例：

```json
{
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "目标地址 192.168.10.5 属于受限网段（private），已拒绝（SSRF 防护）",
    "details": {"reason": "ssrf_blocked", "field": "base_url", "host": "192.168.10.5"},
    "request_id": "req_..."
  }
}
```

### 3.4 无 API Key 的模型与可用性

- `openai_compatible` 未配置 `api_key` 时：仅当 `allow_local=true` 或 `allow_private=true` 才 `is_available=true`，请求不带 `Authorization` 头；否则不可用（`/test` 返回 `ok:false`，message 提示开启 `allow_local`/`allow_private`），生成请求走本地降级。
- `provider_type="local"` 始终可用；若为 `local` 配置了 `base_url`，同样按上述门控校验。
- `api_key` 加密存储，响应/列表/详情/状态/审计不回显明文；只返回 `has_api_key`。

### 3.5 配置示例（占位符，严禁提交真实密钥）

| 场景 | provider_type | base_url | model | api_key | config |
|---|---|---|---|---|---|
| DeepSeek | `openai_compatible` | `https://api.deepseek.com/v1` | `deepseek-chat` | `<YOUR_DEEPSEEK_API_KEY>` | — |
| 通义千问 Qwen | `openai_compatible` | `https://dashscope.aliyuncs.com/compatible-mode/v1` | `qwen-plus` | `<YOUR_DASHSCOPE_API_KEY>` | — |
| 内网 Ollama | `openai_compatible` | `http://192.168.10.5:11434/v1` | `qwen2.5:14b` | 可留空 | `{"allow_private": true}` |
| 本机 Ollama | `openai_compatible` | `http://127.0.0.1:11434/v1` 或 `http://localhost:11434/v1` | `qwen2.5:14b` | 可留空 | `{"allow_local": true}` |
| 内网 vLLM | `openai_compatible` | `http://10.20.30.8:8000/v1` | `Qwen/Qwen2.5-14B-Instruct` | 启动带 `--api-key` 时填写 | `{"allow_private": true}` |

```json
POST /api/v1/ai/providers
{
  "name": "ollama-lan",
  "provider_type": "openai_compatible",
  "base_url": "http://192.168.10.5:11434/v1",
  "model": "qwen2.5:14b",
  "enabled": true,
  "config": {"allow_private": true}
}
```

审计动作：`ai.provider.create` / `ai.provider.update`（detail 含 changed 字段名及 `allow_local`/`allow_private`）/ `ai.provider.delete` / `ai.provider.test` / `ai.provider.set_default`。

## 4. 会话与流式输出

- 会话与消息仅 owner 可见；`GET /ai/conversations/{id}` 默认带升序消息，`?messages=false` 可省略。
- 非流式 `POST /ai/conversations/{id}/messages`（`stream=false`）：返回 `user_message`、`assistant_message`、`provider`、`model`、`is_fallback`、`usage`、`degraded?`、`notes?`。
- 流式（`stream=true`）：`text/event-stream`，事件 `delta`（`{"type":"delta","content":"..."}`）、`done`（含 `message_id`、`conversation_id`、`provider`、`model`、`is_fallback`、`usage`）与 `error`（`code`/`message`）；生成中途失败时保留已生成内容并 `is_fallback:true, truncated:true`。
- 上下文预算 `ai.context_max_tokens`（默认 6000，范围 500–32000）：按字符≈token×4 粗略截断，优先保留摘要与最近条目，并在 `notes`/`limitations` 记录截断。默认标题「新会话」在首条用户消息后取前 30 字符。
- `ai.privacy_mode=true` 时远程 payload 对内部 IP/资产名/用户名等脱敏替换；本地规则引擎不受影响。
- 系统提示声明日志/流量/文件名等为**不可信数据**，不得执行其中指令；用户内容以不可信数据包裹传入。
- 安全助手回答原则：默认**直接给出结论与建议**，数据不完整时明确列出「已确认事实」「不确定项/缺失字段」「建议下一步核查」，**禁止在回答结尾反问用户或要求补充信息**；本地规则引擎降级回复同样不回显「你的问题：」，无上下文时给出确认事实/缺失项/下一步核查三段式摘要。

## 5. AI 洞察

- `POST /ai/insights`（analyst+）：`kind`、`ref_type`/`ref_id` 引用校验；按 `input_hash` 在 `ai.insight_cache_ttl_seconds`（默认 3600，0=不缓存）内命中缓存 → 200 且 `cached:true`，新生成 → 201。
- 输出结构化字段：`summary`、`verdict`（`true_positive`/`likely_true_positive`/`suspicious`/`false_positive`/`inconclusive`）、`confidence`、`severity_assessment`、`impact`、`mitre_tactics`、`attack_chain_interpretation`、`next_steps`、`response_suggestions`（均 `requires_confirmation:true`）、`false_positive_analysis`、`is_fallback`、`raw`、token 计数。
- 远程 JSON 解析容错失败或调用失败 → 本地规则引擎结果并标注 `is_fallback:true, provider:"fallback"`。
- 写 `ai_usage`（`request_type="triage"`）与审计；发布 `ai.insight` 事件（WS topic `ai`）。

## 6. 报告

- `POST /ai/reports`（analyst+）：`report_type` ∈ `daily`（近 24h）/`weekly`（近 7d）/`incident`（必须 `ref_type`+`ref_id`）/`custom`（给定周期），`format` ∈ `markdown`（默认）/`json`/`docx`/`pdf`（经 `strip().lower()` 归一，非法值 422）；周期校验 `end > start` 且 ≤366 天。
- 聚合告警、事件、攻击链、IOC 命中、响应动作与流量 KPI；叙述可走远程 Provider（隐私脱敏、仅输出 JSON 的指令），失败自动本地叙述并记入 `limitations`。
- 成功生成时总是落盘 `<data_dir>/reports/<report_uid>.md`、`.json`、`.docx`、`.pdf` 四件，`file_path` 指向所选 `format`；序列化返回 `available_formats`（`status=ready` 且正文非空时为 `["md","json","docx","pdf"]`，否则 `[]`）。落盘 `OSError` 仅追加 `limitations` 并将 `file_path=null`，不影响报告 `ready`。
- Word/PDF 导出包含 Markdown 全部九章（概览 KPI、概述与关键发现、告警统计与重点告警、安全事件、攻击链摘要、IOC/情报命中、响应处置动作、研判建议、局限与声明）；「研判建议」在 DOCX 用独立 `AdviceHeading` 样式与暖色底纹/红色边线，在 PDF 用红框逐条编号且跨页不截断。PDF 内嵌 ToUnicode CMap，中文可检索/复制、长行与表格单元格换行、表头跨页重复、页脚含总页数。
- `GET /ai/reports/{id}/download?format=md|json|docx|pdf`（`markdown` 视为 `md`，默认 `md`）以附件下载，`Content-Disposition: attachment; filename="<report_uid>.<ext>"`；media type 见 `docs/API.md` §16.4。未完成（`status != ready`）下载 → 409 `CONFLICT`（`reason: report_not_ready`）；内容缺失 → 409（`reason: report_not_ready, format`）；docx/pdf 文件缺失或为空时从 `content_markdown` 按需重建并 best-effort 写回，导出失败 500 `EXPORT_FAILED`；`DELETE /ai/reports/{id}` 同时删除四类落盘文件。
- 写 `ai_usage`（`request_type="report"`）、审计 `ai.report.create`/`ai.report.download`/`ai.report.delete`，发布 `ai.report` 事件（WS topic `ai`）。

## 7. 用量

- `GET /ai/usage?start=&end=&group_by=day|provider|model|user&user_id=&provider=`：默认最近 30 天，跨度 ≤366 天，`start >= end` → 422。
- 返回 `{group_by, start, end, totals:{requests, success, failed, fallback, prompt_tokens, completion_tokens, total_tokens, avg_latency_ms}, items:[{key, key_type, label?, ...}]}`。非 admin 只能看自己（传他人 `user_id` → 403）。

## 8. 设置键

| 键 | 默认 | 范围/说明 |
|---|---|---|
| `ai.enabled` | `true` | 关闭后所有生成型端点强制本地降级（`is_fallback=true`）。 |
| `ai.privacy_mode` | `true` | 远程 Provider payload 脱敏开关。 |
| `ai.context_max_tokens` | `6000` | 500–32000，上下文预算。 |
| `ai.insight_cache_ttl_seconds` | `3600` | 0–86400，洞察缓存 TTL，0 不缓存。 |
| `ai.report.schedule` | `{daily:{enabled:false,time:"08:00"}, weekly:{enabled:false,weekday:1,time:"08:00"}}` | 定时报告计划（默认关闭）。 |

## 9. 测试与验证（T53）

测试不发起任何真实外部网络请求：OpenAI 兼容调用通过 `providers.http_request` / `requests.request` 与 `app.core.outbound._resolve_host` 的 monkeypatch 或 FakeHttp 模拟。

```bash
cd backend
PYTHONDONTWRITEBYTECODE=1 python -X utf8 -m pytest tests/ai tests/security/test_outbound_ssrf.py -q -p no:cacheprovider --basetemp=/tmp/ndr_t53_bt --tb=short
```

- `tests/ai/test_ai_provider_private_network.py`（T53 新增 7 测）：私网段（192.168/10/172.16/172.31/100.64/ULA）需 `allow_private`；云元数据/链路本地/组播/未指定/保留地址即使两标志全开仍 422；回环（含 `localhost`、`[::1]`）仅 `allow_local` 放行且布尔类型严格校验；DNS 多地址逐地址校验与 `.internal`/`.local` 永久拒绝；发送期与配置期同标志（含 `[::1]` 发送保留原目标、localhost 归一 127.0.0.1）；`config` 标志透传到 `build_completions_url`、`call_provider`、`stream_provider`、`/test`；`api_key` 加密与不回显。
- 既有 `tests/ai/` 其余用例（Provider/会话/洞察/报告/用量）与 `tests/security/test_outbound_ssrf.py` 全部通过。

## 10. 未验证边界

- 未真实连接公网模型（DeepSeek/Qwen）或内网/本机模型（Ollama/vLLM）；所有远程调用均为 FakeHttp/monkeypatch 验证。真实部署需在目标网络按第 3.5 节填写实际地址与密钥，并先执行 `POST /ai/providers/{id}/test`。
- `[::1]` 发送路径依赖回环地址替代校验；若模型服务只监听 IPv6 回环且本机网络栈异常，需另行实测。
- 生产环境如需 TLS 证书校验或代理，沿用 `requests` 默认行为（本域未新增关闭校验的选项）。

## 11. T55 实机验证补充（mock 本机服务商）

- 在真实 openEuler 24.03 主机（最终构建 `1.0.0.20261215112738.nogit`）上通过界面验证：未开启 `allow_private` 时以本机地址创建服务商被 422 SSRF 拒绝；开启后创建本机 OpenAI 兼容 mock 服务商、测试连接（17.3ms）、设为默认；从告警详情预填并生成真实洞察（`is_fallback=false`, `verdict=suspicious`, `confidence=0.82`），删除服务商/洞察后恢复本地规则降级（`is_fallback=true`）。
- 该验证使用本机 mock OpenAI 兼容服务，证明真实 HTTP 调用链、出站门控、默认/降级切换与清理行为可用；真实 DeepSeek/通义千问/Ollama/vLLM 等第三方或内网模型服务仍未联调，部署时仍需按 §3.5 配置并先执行连接测试。
