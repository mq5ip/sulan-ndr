# TLS 被动解密分析（NSS Key Log）

本文档描述溯澜 NDR 的 TLS 会话密钥导入与被动解密能力（T56）。

## 1. 能力概览与边界

- **离线/被动解密**：导入客户端导出（或中间盒提供）的 NSS Key Log Format（`SSLKEYLOGFILE`）密钥后，对**之后处理**的 TLS 流量（PCAP 回放、探针上报、实时采集写入的流量解析）进行应用数据记录解密。
- **复用既有链路**：解密出的 HTTP/1.x 明文交给现有 HTTP 解析、攻击特征（SQL 注入/XSS/路径穿越/扫描器 UA 等）、文件还原与检测域事件链路；仅当明文可识别为 HTTP 请求/响应时，流 `app_protocol` 置为 `HTTP`，`flow.http` 正常填充，文件写入隔离目录并发布 `file.recovered`。
- **TLS 元数据保留**：`flow.meta["tls"]` 与 `tls_sessions` 仍保留 SNI、JA3/JA3S/JA4/JA4S、证书信息、风险标记与加解密状态；原始流的包数/字节数不变。
- **明文不落盘**：解密后的明文字节只在内存中参与解析；数据库仅保存既有 HTTP 元数据（方法、URI、Host、状态码、头子集等）与还原文件，不保存解密明文原文。
- **明确不支持**：静态 RSA 私钥解密（非 PFS 套件）、CBC/CCM/RC4/NULL 套件、DTLS、QUIC、0-RTT（`CLIENT_EARLY_TRAFFIC_SECRET` 不在支持标签内，作为未知标签拒绝）、HTTP/2/HTTP/3 帧内 HTTP 解析（解密后的 h2 二进制不会被解析成 `flow.http`）、中间盒 KeyUpdate 之外的密钥更新场景。

## 2. 密钥库

新增表 `tls_session_keys`（模型 `TlsSessionKey`，表数 58 → 59）：

| 列 | 说明 |
| --- | --- |
| `id` | 主键 |
| `label` | key-log 标签，如 `CLIENT_RANDOM`、`CLIENT_TRAFFIC_SECRET_0` |
| `client_random` | 64 位小写十六进制 ClientHello random |
| `secret_encrypted` | 使用 `app.core.crypto.encrypt_secret` 加密后的密文，明文密钥绝不落库 |
| `source` | 来源文件名（仅保留 basename）或 `api:text` |
| `created_by` | 导入用户 ID |
| `last_used_at` | 最近一次成功解密该 `client_random` 对应会话的时间 |
| `created_at` / `updated_at` | 时间戳（UTC） |

- 唯一约束 `(label, client_random)`；重复导入相同 secret 计入 `duplicates`，不同 secret 更新密文并计入 `updated`。
- 缓存：`app.domains.capture.tls_keys.get_tls_key_map(db)` 在进程内缓存解密后的映射（TTL 30 秒），并用 `(count, max(id), max(updated_at))` 签名校验数据库变化；导入/删除/清空立即失效。
- `tls_sessions` 新增三列（加性迁移）：`decrypt_status`（默认 `not_attempted`）、`decrypted_protocol`（如 `HTTP`）、`decrypt_error`（短原因码，不含密钥）。
- 迁移：`app/core/db.py::_ensure_schema_compat` 与 `deploy/migrate.py` 在 SQLite/PostgreSQL 上补齐三列并创建 `tls_session_keys` 表。

## 3. Key Log 格式与解析

每行格式：`<LABEL> <CLIENT_RANDOM_64HEX> <SECRET_HEX>`。支持空行、`#` 注释、UTF-8 BOM、CRLF；十六进制大小写不敏感并统一为小写。

支持的标签与 secret 长度：

| 标签 | 用途 | secret 字节数 |
| --- | --- | --- |
| `CLIENT_RANDOM` | TLS 1.0–1.2 master secret | 48 |
| `CLIENT_HANDSHAKE_TRAFFIC_SECRET` | TLS 1.3 客户端握手流量密钥 | 32 / 48 |
| `SERVER_HANDSHAKE_TRAFFIC_SECRET` | TLS 1.3 服务端握手流量密钥 | 32 / 48 |
| `CLIENT_TRAFFIC_SECRET_0` | TLS 1.3 客户端应用流量密钥 | 32 / 48 |
| `SERVER_TRAFFIC_SECRET_0` | TLS 1.3 服务端应用流量密钥 | 32 / 48 |
| `EXPORTER_SECRET` | 可导入保存，当前不参与记录解密 | 32 / 48 |

限制与校验：

- 单次导入原始大小上限 2 MiB（`MAX_KEYLOG_BYTES = 2097152`），超过返回 `413 PAYLOAD_TOO_LARGE`（`details.max_bytes`）。
- 行数上限 5000 行，超过返回 `422 VALIDATION_ERROR`，`details[0].reason = "too_many_lines"`。
- 畸形/未知行逐行计入 `rejected` 并返回行号与原因码（`malformed_line` / `unknown_label` / `invalid_client_random` / `invalid_secret`），不影响有效行；**响应、错误体、审计日志只包含行号与原因码，绝不回显密钥内容**。
- 没有任何有效行、空内容、非 UTF-8 输入返回 `422 VALIDATION_ERROR`（`reason` 分别为 `no_valid_entries` / `invalid_encoding`）。

## 4. 解密引擎（`capture/tls_decrypt.py`）

纯函数 `decrypt_tls_streams(client_stream, server_stream, *, client_random=None, keys=None, cipher_suite=None, version=None, server_random=None) -> DecryptResult`，记录级解析见 `capture/tls_fingerprint.py`，从不因畸形输入抛异常。

### 4.1 支持版本与套件

| 协议版本 | 所需密钥标签 |
| --- | --- |
| TLS 1.2（record 0x0300–0x0303） | `CLIENT_RANDOM`（48 字节 master secret） |
| TLS 1.3（0x0304） | 握手阶段：`*_HANDSHAKE_TRAFFIC_SECRET`；应用阶段：`*_TRAFFIC_SECRET_0`（仅应用 secret 亦可跳过握手记录直接解密应用数据） |

支持套件（按套件名称后缀匹配 AEAD 套件）：

- `AES_128_GCM_SHA256`（TLS 1.2 例：`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` 0xC02F；TLS 1.3：0x1301）
- `AES_256_GCM_SHA384`（TLS 1.2 例：0xC030；TLS 1.3：0x1302）
- `CHACHA20_POLY1305_SHA256`（TLS 1.2 例：0xCCA8/0xCCA9；TLS 1.3：0x1303）

其余套件（CBC、CCM、RC4、NULL 或未知名称）明确返回 `decrypt_status = "unsupported_cipher"`、`decrypt_error = "unsupported_cipher_suite"`。

### 4.2 实现要点

- **TLS 1.2**：用 `PRF(master_secret, "key expansion", server_random + client_random)` 派生客户端/服务端写密钥与 IV；ChangeCipherSpec 之后按方向独立递增记录序号。AES-GCM 采用 4 字节固定 IV + 8 字节显式 nonce，AAD 为 `seq(8) || type || version || plaintext_len(2)`；ChaCha20-Poly1305 采用 12 字节固定 IV 与序号异或 nonce。
- **TLS 1.3**：使用 HKDF `Expand-Label` 派生 `key`/`iv`；记录外层类型 23，nonce 为 IV 与 12 字节序号异或，AAD 为外层记录头；内层明文末字节为真实内容类型。握手 epoch 解密后检测 Finished（消息类型 20）切换到应用 epoch（序号归零，使用 `*_TRAFFIC_SECRET_0`）；支持应用阶段 KeyUpdate（消息类型 24，`traffic upd` 更新 secret 并重置序号，计数 `key_update`）。仅提供应用流量密钥时，无法解密的握手记录被跳过，首个成功解密的应用记录重置失败计数。
- **失败即结构化返回**：错误密钥返回 `failed/decrypt_failed`；部分记录解密成功、后续失败返回 `decrypted` 且 `decrypt_error = "partial_decrypt"`；缺少必要密钥返回 `failed/missing_client_random_secret`、`missing_traffic_secret`、`missing_app_secret` 等。
- **优雅降级**：`cryptography` 未安装时不会导致导入失败；`crypto_available()` 为假，解密返回 `failed/crypto_unavailable`，`/api/v1/system/info` 的 `features.tls_decrypt` 同步为 `false`（与 `capabilities.tls_cert_parse.available` 一致）。

### 4.3 状态与原因码

`tls_sessions.decrypt_status`（同时写入 `flow.meta["tls"]["decrypt_status"]`）：

| 状态 | 含义 |
| --- | --- |
| `not_attempted` | 尚未尝试（默认值） |
| `no_key` | 该会话没有可用密钥（`decrypt_error = no_key_material`） |
| `decrypted` | 至少一条应用数据记录解密成功 |
| `no_app_data` | 握手记录已解密或流中无应用数据记录 |
| `unsupported_cipher` | 套件不受支持 |
| `unsupported_version` | TLS 版本不受支持 |
| `failed` | 解密失败（错误密钥、缺少密钥、加密库不可用、内部错误等） |

`decrypt_error` 取值包括 `no_key_material`、`decrypt_failed`、`partial_decrypt`、`missing_client_random_secret`、`missing_traffic_secret`、`missing_app_secret`、`missing_cipher_suite`、`unsupported_cipher_suite`、`unsupported_tls_version`、`crypto_unavailable`、`decrypt_internal_error`。

## 5. 分析链路集成

- `FlowAnalyzer` / `analyze_packets` / `analyze_raw_packets` / `analyze_capture_bytes` 新增可选关键字参数 `tls_keys={client_random_hex: {label: secret}}` 或 `tls_key_resolver=lambda client_random_hex: mapping`；旧调用完全兼容。
- `service._process_task` 处理每个抓包/回放/演示任务时，从密钥库读取当前密钥映射并传给分析器；任务完成后将成功解密的 `client_random` 回写 `last_used_at`。
- 仅影响**之后处理**的流：导入密钥后回放同一 PCAP 即可解密历史流量；删除/清空密钥后再次处理将回到 `no_key`。
- `flow.meta["tls"]` 新增：`decrypted`（布尔）、`decrypt_status`、`decrypt_error`、`inner_protocol`（`HTTP` 或 `null`）、`client_random`；`flow.app_protocol` 在识别出 HTTP/1.x 明文时为 `HTTP`。
- 解密出的 HTTP 明文沿用现有 `_analyze_http` 逻辑：URL/Host/方法/状态码写入 `flow.http`，响应附件/上传文件进入隔离目录并记录 `recovered_files`，攻击载荷命中写入 `flow.meta["attack_flags"]` 与 `risk_score`。

## 6. API

均位于 `/api/v1/capture` 下：

| 方法与路径 | 权限 | 说明 |
| --- | --- | --- |
| `POST /capture/tls/keys/import` | admin | 导入 key-log。`multipart/form-data` 字段 `file`（或 `keylog`），或 `text/plain` 原始文本。返回 `imported/updated/duplicates/rejected/total_lines/valid/blank_lines/comment_lines/rejected_lines`，绝不返回密钥 |
| `GET /capture/tls/keys` | viewer+ | 分页元数据列表，可按 `label` 过滤；字段 `id/label/client_random/source/created_by/created_at/last_used_at`，无 secret |
| `DELETE /capture/tls/keys/{id}` | admin | 删除单条，成功 `204`；不存在 `404` |
| `DELETE /capture/tls/keys` | admin | 清空全部，返回 `{"deleted": n}` |
| `GET /capture/tls` / `GET /capture/tls/{id}` | viewer+ | 响应新增 `decrypt_status`、`decrypted_protocol`、`decrypt_error` |
| `GET /api/v1/system/info` | viewer+ | `features.tls_decrypt` 反映运行时解密能力（`cryptography` 可用性） |

审计（`audit_logs`）：`capture.tls_key.import`、`capture.tls_key.delete`、`capture.tls_key.clear`，`resource_type="tls_key"`；`detail` 仅包含来源、计数、`label`、`client_random` 等元数据，不含任何密钥。

## 7. 安全与隐私

- 密钥密文存储（沿用平台 `NDR_SECRET_KEY` 加密机制）；接口、错误体、日志、审计均不回显 secret。
- 上传需要管理员权限；读取密钥列表仅返回元数据；`/capture/tls` 读取需 viewer+。
- 还原文件仍按既有策略落盘隔离目录（不执行、记录哈希/类型/来源），下载仅 analyst+ 并通过附件头禁止内联渲染。
- 解密明文仅驻留内存；如密钥泄漏风险较高，建议导入后及时 `DELETE /capture/tls/keys` 清空。
- 该能力用于**自有/授权流量**的安全运营与取证；请遵守当地法律与组织授权边界。

## 8. 操作步骤

1. 在受控终端/浏览器导出 key log（示例：启动 `curl` 前设置环境变量 `SSLKEYLOGFILE=/secure/path/sslkeylog.log`；Firefox/Chromium 可通过策略或启动参数设置同名环境变量）。
2. 管理员导入：
   ```bash
   curl -sS -X POST "$BASE/api/v1/capture/tls/keys/import" \
     -H "Authorization: Bearer $ADMIN_TOKEN" \
     -F "file=@/secure/path/sslkeylog.log"
   ```
3. 回放对应 PCAP（先上传 `POST /api/v1/capture/pcaps`，再 `POST /api/v1/capture/tasks`，`mode=replay`，`pcap_file_id=...`）。
4. 查看 `GET /api/v1/capture/tls?page_size=50` 的 `decrypt_status`/`decrypted_protocol`/`decrypt_error`；在 `GET /api/v1/capture/flows?app_protocol=HTTP` 与 `GET /api/v1/capture/files` 查看解析与还原结果。
5. 不再需要时清空密钥：`DELETE /api/v1/capture/tls/keys`（admin）。

## 9. 未实现边界与替代路线

- **未实现（后续路线）**：主机 Agent / eBPF uprobe 在主机侧提取 TLS 明文（当前仅密钥导入）；TLS 终止反向代理/WAF 的明文镜像接入（属于部署架构方案，可由镜像交换机/代理把明文 HTTP 流量镜像到采集口，无需本功能）；RSA 私钥静态解密；CBC/CCM 套件；HTTP/2 帧解析；TLS 1.3 0-RTT 与 HelloRetryRequest 特殊流程验证。
- **性能**：解密为每条流在内存中进行的 AEAD 运算，未在本轮进行基准测试，因此不提供性能数字；开销与加密记录数量近似线性相关。

## 10. 测试与验证

- `backend/tests/capture/test_tls_decrypt.py`：key-log 解析与拒绝原因、TLS 1.2 三种 AEAD 套件、TLS 1.3 三种套件、仅应用密钥/仅握手密钥、KeyUpdate、错误密钥、不支持 CBC、加密库不可用降级、分析器集成（HTTP 文件还原与 SQL 注入攻击标记）、密钥库加密与缓存、59 表与迁移兼容性、`/system/info` 能力标志。
- `backend/tests/capture/test_tls_decrypt_api.py`：导入/列表/删除/清空权限矩阵与审计、密钥不回显、加密落库、重复/更新、畸形行、超限 422/413、缓存失效，以及「上传 PCAP → 导入 keylog → 创建回放任务 → 查询解密后的 TLS/Flow/File → 清空密钥再回放变为 no_key」端到端流程。
- 合成 TLS 流由测试支撑 `tests/capture/tls_test_support.py` 独立实现 RFC 5246 PRF / RFC 8446 HKDF Expand-Label 与 AEAD 记录，不复用被测解密实现。

## 11. 共享文档补记（交由 T55 收口）

- `docs/API.md`：§3 capture 增加 `POST/GET/DELETE /capture/tls/keys*` 端点、`decrypt_status/decrypted_protocol/decrypt_error` 字段；§17 `/system/info` 增加 `features.tls_decrypt`。
- `docs/CONTRACT_CHANGES.md`：记录新增表 `tls_session_keys`（58→59）、`tls_sessions` 三列、新端点与能力标志。
- `README.md` / `docs/QA_REPORT.md`：补充 TLS 被动解密能力说明与验证计数。
- `requirements.lock` / `deploy/wheelhouse`：由 T58 补齐 `cryptography`（T56 仅在 `requirements.txt` 增加 `cryptography>=42,<52`）。
- 前端（T57）：在 TLS 会话列表/详情展示 `decrypt_status` 等字段与密钥导入入口。

## 12. 真实 OpenSSL 互操作补证（v1.0.13 / T10）

- 新测试 `backend/tests/capture/test_tls_decrypt_openssl_interop.py` 不合成 TLS 记录，而是使用本机 Python `ssl`（OpenSSL 3.0.18）的 `MemoryBIO` 客户端/服务端完成真实握手：临时 RSA 2048 自签证书、`SSLContext.keylog_filename` 导出真实 NSS key log，再读取双方 `SSLObject.write`/`read` 产生的加密记录。
- 覆盖 TLS 1.2（`CLIENT_RANDOM`）及 TLS 1.3（握手/应用四个流量 secret）；先断言 HTTP 请求/响应明文不在原始密文 wire 中出现，再把同一 `client_random` 对应标签交给现有 `parse_keylog_text`/`decrypt_tls_streams`。结果 `decrypted`、无错误、版本 0x0303/0x0304、解密明文与请求/响应一致且有应用记录。
- 这说明既有 AEAD/PRF 实现至少可与这份 OpenSSL 的真实 TLS 1.2/1.3 记录互操作，不是仅靠测试内复刻加密逻辑自证。定向两例实际通过；与 HTTPS 证书端点测试一起运行 **21 passed，exit 0**。
- 边界：这是 loopback 真实协议互操作，未用外部 HTTPS 站点、生产 PCAP、浏览器导出的 key log、KeyUpdate/HRR/0-RTT 或网络中间盒样本验证；不改变第 1、4 节所列不支持项，也不代表性能达标。
