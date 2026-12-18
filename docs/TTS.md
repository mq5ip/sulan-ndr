# TTS 语音播报服务配置（后端）

> 适用版本：v1.0.13 开发线。本文描述后端已落地的配置、合成与探测契约；前端播放器尚未在本任务中实现或验收。

## 1. 能力边界与默认模式

- 默认 `provider=local`：服务端不调用任何外部 TTS，不保存音频，只返回**客户端播报指令**。`local_instruction.engine=browser_speechSynthesis`，需要客户端（浏览器）自行调用语音合成；服务端不声称已播放，`synthesized=false`、`audio_base64=null`、`bytes=0`。
- 可选 `provider=openai_compatible` 或 `azure_speech`：仅管理员显式配置 HTTPS 地址、凭据、模型/语音后，服务端才发起一次受限外部请求。成功时返回 `audio_base64` 与 `content_type`，由客户端解码播放；服务端仍不验证客户端扬声器是否实际出声。
- 支持 `fallback_policy=local`（默认）或 `text`。外部服务失败时，`/tts/synthesize` 仍返回 HTTP 200，但会如实带 `fallback_used=true`、稳定的 `reason`、`mode=local|text`、`synthesized=false`；降级成功不等于外部服务可用。
- 无真实 OpenAI/Azure 账户或真实浏览器/扬声器端到端验证；目前只有协议级假传输与 API 测试，详见 §9。

## 2. 数据与权限

- 新表 `tts_config`（单行 `id=1`，默认不预插入）由 `TtsConfig` 模型注册；全新库及旧库启动补表沿用现有通用建表路径。数据库总表数 61→62。
- `api_key` 使用现有 `core.crypto.encrypt_secret` 得到 `tjenc:v1:` 密文，只存 `api_key_encrypted`；接口、审计、日志、错误响应不回显明文或密文。凭据不可解密时状态为 `unreadable`，不会发外呼。
- 表还保存外呼合成测试与探测的安全摘要（时间、ok、status、message、latency）；不保存合成原文、音频或返回头原文。

所有路由前缀为 `/api/v1/tts`，除注明外响应均为 JSON：

| 方法与路径 | 权限 | 用途 |
|---|---|---|
| `GET /config` | viewer+ | 读取脱敏配置、凭据状态及最近 test/probe |
| `PUT /config`、`PATCH /config` | admin | 配置外部供应商或本地模式；未提交键保持，提交 `api_key` 才替换凭据 |
| `DELETE /config` | admin | 清空配置并恢复默认本地模式、清除密文与运行摘要，写审计 |
| `GET /availability` | viewer+ | 只读计算有效模式和降级顺序；不联网、不写库/审计 |
| `POST /synthesize` | analyst+ | 按当前配置合成或返回本地指令；body `text` 必填，可带仅本次生效的 `voice`/`speed` |
| `POST /test` | admin | 实际执行一次合成并记录 `last_test`；body 可为空或覆盖 `text`/`voice`/`speed` |
| `POST /probe` | admin | 外部真实可用性探测/记录 `last_probe`；无 body |

管理写入与 test/probe 立即生效，无需重启服务；`viewer` 与 `analyst` 不能改配置。未知 JSON 字段返回 422。

## 3. 配置字段

| 字段 | 规则 |
|---|---|
| `provider` | `local`（默认）、`openai_compatible`、`azure_speech` |
| `base_url` | 外部必填，带协议；长度 ≤2048；必须通过现有出站安全校验（HTTPS、DNS 解析后地址检查，不能是回环/私网/保留/元数据等；禁 userinfo） |
| `api_key` | 外部必填字符串 ≤4096，去空白后非空、禁控制字符；只写属性，读取响应只有布尔 `api_key_configured` 与 `credential_status` |
| `clear_api_key` | 布尔；与同请求的 `api_key` 互斥（422） |
| `model` | OpenAI 兼容必填 ≤128；Azure 可传空串（用于 GET→PUT 回传），服务使用供应商固定 Azure 路径；本地强制清空 |
| `voice` | 外部必填 ≤128；OpenAI 常见默认 `alloy`，Azure `zh-CN-XiaoxiaoNeural`；本地强制清空 |
| `speed` | 0.25–4.0 的有限数值，非 bool，默认 1.0 |
| `timeout_seconds` | 1–30 秒，默认 10 |
| `audio_format` | `mp3/wav/ogg/opus/aac/flac`；OpenAI 不接受 `ogg`；Azure 仅 `mp3`/`wav`；默认/切外部为 `mp3` |
| `extra_params` | 默认 `{}`；仅 OpenAI 兼容允许，Azure/local 必须为空。最多 24 键、JSON ≤4096 字节，值仅 string(≤1024)/bool/int/有限 float/null；不可覆盖 `model/input/voice/speed/response_format`；键须匹配 `^[A-Za-z][A-Za-z0-9_.-]{0,63}$` 且不得含 `key/token/secret/password/passwd/authorization/credential/cookie` |
| `fallback_policy` | `local`（默认）或 `text` |

更新规则：`PUT`/`PATCH` 都只合并提交的字段；外部供应商切换时会清空旧 `base_url`/密文/extra 并重置外部默认值，**绝不把一个供应商的凭据带给另一个供应商**；切到本地清空外部凭据及外部专用项。外部首次/切换 PUT 必须给齐 `base_url/api_key/model/voice`（Azure `model` 可为空）；后续 PATCH 可只改某项。

`GET /config` 返回：`provider/base_url/model/voice/speed/audio_format/timeout_seconds/extra_params/fallback_policy`、`api_key_configured`、`credential_status`（`not_configured|unreadable|available`）、`external_ready`（外部且 base_url 在且凭据可读）、`updated_at`、`last_test`、`last_probe`。不返回 base64 密文、明文密钥、请求头或文件路径。

`GET /availability` 返回 `default_mode=local`、`configured_provider`、`local={engine:'browser_speechSynthesis',server_audio:false,requires_client_capability:true}`、`external={configured,provider,ready,credential_status,last_probe}`、`effective_mode`、`fallback_policy`、`degradation_order`：

- 外部 ready：`fallback_policy=local` → `[provider,'local','text']`；`text` → `[provider,'text']`，`effective_mode=external`。
- 外部未就绪：`local` → `['local','text']`；`text` → `['text']`，有效模式为 `local` 或 `text`。

## 4. 外部请求协议

### 4.1 OpenAI 兼容 `/audio/speech`

`base_url` 后追加 `/audio/speech`，保留已有 query、去掉 fragment。POST JSON：`model`、`input`（清理后的文本）、`voice`、`speed`、`response_format=audio_format`、允许的 `extra_params`；请求头 `Authorization: Bearer <key>`、`Content-Type: application/json`、`Accept: audio/*`。

### 4.2 Azure Speech SSML

`base_url` 后追加 `/cognitiveservices/v1`。POST `application/ssml+xml`，`Ocp-Apim-Subscription-Key: <key>`；`voice` 前缀取合法语言（缺省 `en-US`），SSML 对 voice/text 做 XML 转义，`<prosody rate="...">` 使用受限数值。输出格式头按 `audio_format` 固定映射：`mp3 → audio-24khz-48kbitrate-mono-mp3`，`wav → riff-24khz-16bit-mono-pcm`。不使用任意 SSML/额外参数，不接受调用方传模板。

### 4.3 出站与响应防御

- 保存/更新配置时校验 `base_url`；每次 `send` 在发起 `requests` 请求前还会对最终 URL 再校验一次，不仅依赖配置保存时校验。拒绝 `http://`、重定向、私网/回环/保留地址等；校验失败为稳定 `outbound_blocked`（未发流量），收到重定向则为 `redirect_blocked`。
- `requests` 单次调用，`stream=True`、`allow_redirects=False`、`verify=True`；无自动重试。任何状态码不等于 2xx 都按 `upstream_http_error` 处理且不读取响应体。仅 `requests.Timeout` → `timeout`，其余 `requests.RequestException` → `network_error`，错误响应不含上游响应体或请求头/密钥。
- 仅接受 `Content-Type: audio/*`、`application/ogg`、`application/octet-stream`；其他类型在读取正文前拒绝（`invalid_content_type`）。
- 流式读取最多 8 MiB（8192 字节块）；超限 `response_too_large`、空正文字段 `empty_audio`；所有传输分支 `finally` 关闭响应对象。成功返回去除参数的小写媒体类型与原始音频，不落盘。
- 这不是电池级音频解码校验：不验证音频可播放性、音质或真实供应商 SLA；也不替代边界防火墙/系统时间等运维控制。

## 5. 合成、测试与探测响应语义

`POST /synthesize` 输入 `text` 必须为字符串：清理首尾空白后非空、≤2000 字符，不允许除换行/制表/回车之外的控制字符。`voice` 仅本地可任意字符串；外部依赖当前供应商校验。`speed` 规则同配置。每次 voice/speed 只影响本次请求，不写回配置。

公开合成结果字段：

- `ok`：本地/成功外呼或按策略降级的响应都是 `true`；能否真实外部合成看 `synthesized` 与 `mode`。
- `mode`: `external|local|text`；`provider`: 实际提供方（成功外部为当前供应商，本地/文本降级视图见下）；`requested_provider`: 配置的供应商；`synthesized`: 只有外部成功才 true；`fallback_used` 与可空 `reason`。
- 外部成功：`audio_base64`、`content_type`、`bytes`、实际 `voice`、`speed`、清理后的 `text`，`local_instruction=null`。
- 本地/降级：`audio_base64=null`、`content_type=null`、`bytes=0`、`voice=null`；`mode=local` 时 `local_instruction={engine:'browser_speechSynthesis',text,rate}`；`mode=text` 时 `local_instruction=null`，由客户端仅显示 `text`。
- 外部失败稳定 `reason`（安全、无上游正文）：`invalid_configuration`、`credentials_missing`、`credentials_unreadable`、`configuration_incomplete`、`outbound_blocked`、`redirect_blocked`、`timeout`、`network_error`、`invalid_content_type`、`empty_audio`、`response_too_large`、`upstream_http_error`。对应中文消息映射在 `providers.SAFE_MESSAGES`；不可识别原因不得编造成功。
- `POST /synthesize` 不写配置、不更新 last_test/last_probe、不写审计；base64 音频只存在于本次响应。

`POST /test`：默认播报 `语音播报测试：溯澜 NDR 运行正常。`，可用 body 临时覆盖文本/voice/speed；响应是上述合成结果（不返回保存摘要）。存储规则：本地模式 `last_test={ok:true,status:'local',message:'本地浏览器语音模式，无需外部服务',latency_ms:0}`；外部成功 `{ok:true,status:'ok',message:'外部 TTS 服务合成成功'}`；外部失败即使策略返回 local/text 降级，仍 `ok:false,status:'degraded'`，消息为安全错误说明加“已降级为本地浏览器语音/仅显示文本”。保存摘要中的 HTTP 状态不附加（防止回显上游信息）；写 `tts.test` 审计，外部失败降级时 outcome 按最终模式记录。

`POST /probe`：**外部成功才算可用**。本地模式不联网，返回 `{ok:true,available:true,provider:'local',status:'local',reason:null,message:'本地浏览器语音模式，无需外部探测',latency_ms:0}`。外部模式调用一次正常合成（默认文本 `溯澜 NDR 语音播报可用性探测。`）：成功返回 `{ok:true,available:true,provider,status:'ok',reason:null,message:'外部 TTS 服务可用',latency_ms,bytes,content_type}` 并记 `last_probe ok=true`；失败返回 HTTP 200 `{ok:false,available:false,provider,status:'failed',reason,message,latency_ms}` 并记 `last_probe ok=false`。即使降级策略会返回可用本地指令，probe 也不会吞掉外部失败。写 `tts.probe` 审计。

## 6. 审计与排障

- 动作 `tts.config.update`、`tts.config.reset`：资源 `tts_config/default`；detail 含 provider、host（仅主机名，不含路径/query）、model/voice/speed/audio_format/fallback_policy、changed_fields，以及布尔 `key_updated`、`key_cleared`。**不**在 detail 记录密钥、密文、base_url 全路径或 extra_params 值。字段采用 `key_updated/key_cleared` 而非含 `api_key` 的键名，因核心脱敏会把含敏感片段键的值替换为 `***`；这是有意兼容，不应“修正”回被屏蔽字段。
- 动作 `tts.test`/`tts.probe`：detail 含 provider、mode、synthesized、fallback_used、reason、latency_ms、text_chars、bytes（不记录文本正文/音频/凭据）。
- `PUT/PATCH/DELETE /config` 由 admin 执行且写审计；viewer GET 与 analyst synthesize 不写配置审计。test/probe 写审计并返回摘要。

| 症状 | 先看什么 / 处理 |
|---|---|
| `GET /availability` 外部 `ready=false` | 看 `credential_status`：`not_configured` 重新保存密钥；`unreadable` 多为加密密钥/存储变化，重新保存一份测试密钥；配置缺失则补 `base_url/model/voice`。 |
| `/synthesize` 返回 `mode=local` 且 `synthesized=false` | 可能本来就是默认本地模式，也可能外部失败降级；看 `fallback_used` 与 `reason`，再跑 `/probe` 区分外部实际可用性。 |
| `outbound_blocked` / 422 `base_url` | 地址不是公网 HTTPS 或 DNS 解析出私网/保留地址；不要关闭出站保护，改用合法可达端点并检查 DNS。 |
| `invalid_configuration` / `configuration_incomplete` | 对照 §3：供应商、格式、Azure extra 为空、model/voice/base_url/key 完整性。 |
| `timeout` / `network_error` | 检查外部服务连通、DNS、代理/防火墙及 timeout（1–30 秒）；后端只有一次尝试、不会自动重试，重试由管理员显式再发。 |
| `redirect_blocked` / `invalid_content_type` / `empty_audio` / `response_too_large` | 核对真实端点路径是否以 `/audio/speech` 或 `/cognitiveservices/v1` 结尾、是否返回音频流、是否 ≤8 MiB；不要靠关闭校验绕过。 |
| 管理页保存后密钥变成 `***` 或消失 | 确认是审计 detail 展示问题还是配置接口：配置 GET 永远不返回密钥；审计只使用布尔键名。通过 `api_key_configured`/`credential_status` 判断。日志若意外出现真实上传密钥，应立即在供应商侧吊销并轮换，不把密钥贴进故障单。 |

## 7. 前端对接契约（未做前端实现）

1. 读 `/availability` 决定展示已配置/可用的模式；不要把 `local.engine` 说成服务端音频。
2. 调 `/synthesize`：若 `synthesized=true` 且 `audio_base64` 存在，按 `content_type` 构造音频播放；否则 `local_instruction` 存在时调用浏览器 `speechSynthesis`，`mode=text` 时仅显示 `text`。浏览器能力缺失/被禁音需显示真实提示，不报服务端合成成功。
3. 管理员配置表单的 key 输入应为 write-only，不回填已有密钥；读取只展示 `api_key_configured`。测试/探测按钮展示 `ok/status/degraded/reason`，不要把 HTTP 200 当外部可用。
4. 任何提醒音、语音播报音量/开关与权限仍属前端/用户设置，本轮后端没有新增相关字段。

## 8. 运维要点

- 备份包含加密后的 `tts_config` 与加密材料；不要只搬数据库而遗漏解密配置，否则会显示 `unreadable`，需重新保存凭据。轮转子密钥导致旧密文不可读时应重新配置。
- 当前无音频缓存、无后台主动播报/队列、无供应商失败自动重试。多次告警的语音选择/限流/去重由调用方负责，本后端不承诺。
- 当前没有用环境变量覆盖 TTS 业务的配置入口；通过管理 API 持久化设置。

## 9. 验证证据与未验证边界

- 定向后端测试文件：`backend/tests/domains/test_tts.py`，通过 `python -B -m pytest tests/domains/test_tts.py -q --tb=short --no-header`（工作目录 `backend`，`PYTHONDONTWRITEBYTECODE=1`）。2026-12-18 本轮实跑 **83 passed，退出码 0**（仅既有 StarletteDeprecationWarning 与 `logs/parser.py` SyntaxWarning）；覆盖默认本地无外呼、权限/脱敏/加密/轮换/解密失败、输入与 extra 限制、OpenAI/Azure 请求体与 SSML 转义、假 transport 响应限制与关闭、出站阻断、失败降级、test/probe 记录及审计。
- 所有外部成功与失败路径使用的是内存假 `_request` / `FakeResponse`；未建立真实 OpenAI/Azure 账户，未向真实服务发请求，未上传真实凭据。不能把本测试写成真实供应商通过。
- 未做真实浏览器 speechSynthesis 播放、扬声器出声、前端页面交互或四主题验收；本地模式仅验证返回指令。未做真实 DNS 重绑定攻击、上游代理/网关兼容性、实际长时延迟与真实音频解码测试。
- 所有结论以当前后端源码、单测及最终实跑结果为准；本文件不是发布公告，也不改变版本号或发布产物。
