# HTTPS 服务证书校验、导入与回滚

本文档是 T10 的后端实现与前端接入契约。它管理的是 **NDR Web/API 服务自身的 TLS 服务端证书**；与 `docs/TLS_DECRYPTION.md` 的流量解密密钥库无关。两者不应合并上传入口或共享存储。

## 1. 能力与边界

- 管理员可调用 `/api/v1/system/https-certificate/validate` 校验材料而不写入；`/import` 校验并原子替换活动证书/私钥；`/rollback` 换回上一份有效备份。`viewer` 及以上只读状态，未登录返回 401，非管理员写操作返回 403。
- 接受 PEM 证书链 + 独立 PEM 私钥、同一 PEM 文件内的证书与唯一私钥，或带口令的 PFX/P12。PEM 私钥可为未加密、传统加密或加密 PKCS#8；口令只作为 multipart 表单字段 `password` 传入。
- 仅处理服务器证书与私钥材料。**不提供** ACME/CSR 自动签发、HSM/PKCS#11、自动轮换、吊销检查（CRL/OCSP）、系统信任库安装或多节点同步。
- 保存后不会热加载当前进程的 TLS 监听。导入/回滚只改变磁盘文件并返回 `restart_required`；必须按部署方式重启 API 后新连接才使用新证书，重启会中断现有连接。`restart_required` 只比较进程启动时记录的证书文件 SHA-256 与当前磁盘文件，不能证明监听进程已加载某张证书。
- 验证目标是**材料格式、密钥匹配和已提供链的签发连续性/约束**，不是公网 TLS 或客户端信任验收。拒绝请求表示没有写文件；校验成功不保证客户端信任链、主机名或实际服务重启成功。

## 2. 请求格式与大小上限

所有端点前缀 `/api/v1/system/https-certificate`。写请求为 `multipart/form-data`：

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `certificate` | 是 | PEM 证书链（叶证书在前）或二进制 PFX/P12。最多 256 KiB；非 PEM 的 PFX/P12 最多 512 KiB。 |
| `private_key` | 否 | PEM 私钥，最多 64 KiB。仅 PEM 证书需要；已内嵌于证书 PEM 时不要重复给；PFX/P12 时不要提供。 |
| `password` | 否 | 加密 PEM 私钥或 PFX/P12 的口令，最多 1024 字符。未加密私钥带口令会明确拒绝。 |

证书链最多 16 张，PEM 包内只能有一个私钥。超限返回 `413 PAYLOAD_TOO_LARGE`，`details` 为 `{field,max_bytes}`（也可能是数组，前端取首个或按对象兼容处理）。未给证书/缺失或重复私钥/口令错误/格式不符返回 `422 VALIDATION_ERROR`，`details[] = {field,reason,message}`。错误、状态和审计不回显上传的 PEM、私钥、口令或 PFX 字节。

## 3. 校验规则

- 叶证书必须在最前；链中相邻证书的 issuer 与签名必须匹配，否则 `certificate_chain_invalid`。PFX 中的附加证书必须可接入叶证书签发链，否则 `pfx_unused_certificates`。
- 叶证书和所有已提供的上级证书必须在当前时刻有效。原因码：叶 `certificate_expired`/`certificate_not_yet_valid`，链 `chain_certificate_expired`/`chain_certificate_not_yet_valid`。
- 中间证书与根证书必须有 `BasicConstraints.ca=true`（缺扩展也为拒绝）；若存在 KeyUsage，须允许 `keyCertSign`。原因码 `chain_certificate_not_ca`、`invalid_ca_key_usage`。若最大一级自签，其自身签名必须有效。
- 证书签名摘要拒绝 MD5/SHA-1（`weak_signature_hash`）；私钥与叶证书 SPKI 必须一致（`key_certificate_mismatch`）；支持 RSA/ECDSA/Ed25519/Ed448 密钥类型，拒绝 RSA < 2048 位或 EC < 224 位（`weak_key`）。实际 TLS 握手是否支持该算法仍由服务端 OpenSSL/部署决定。
- 叶 KeyUsage 若存在须含 `digitalSignature` 或 `keyEncipherment`；EKU 若存在须含 `serverAuth` 或 `anyExtendedKeyUsage`。缺 EKU 会产生告警，缺 KU 不拒绝且不单独告警；EKU 明确为 clientAuth 会拒绝。

校验成功时的告警（不阻止导入，`warnings[] = {code,message}`）：

| code | 含义 |
| --- | --- |
| `self_signed_certificate` | 叶证书自签；客户端必须可信任它。自签非 CA 叶证书可被接受并返回此告警。 |
| `chain_root_missing` | 未提供链根；仅验证已提供部分的连续性。 |
| `expires_soon` | 叶证书 30 天内到期。 |
| `missing_extended_key_usage` / `missing_subject_alt_name` / `empty_subject_alt_name` | 可能影响客户端兼容性，请人工确认。 |
| `leaf_is_ca` | 叶证书带 CA 约束；可接受但建议改用专用服务端证书。 |
| `trust_store_not_checked` | **始终告警**：不检查系统/浏览器信任库、吊销、主机名或全部 RFC 5280 路径约束（例如 NameConstraints/pathLen）。 |

成功元数据 `metadata`：`valid`、`mode`（`pem`/`pfx`）、`fingerprint_sha256`（叶证书 DER SHA-256）、`serial_number`（十六进制）、`subject`、`issuer`、`sans[]`、`not_before`、`not_after`（UTC ISO 8601）、`days_remaining`、`is_self_signed`、`is_expired`（已接受的叶证书为 false；过期材料在校验时拒绝）、`is_ca`、`chain_length`、`signature_algorithm`、`key_type`、`key_bits`、`warnings[]`。响应没有文件名、证书原文、私钥、PFX 或口令。

## 4. HTTP API 与前端契约

以下响应均为 JSON；认证沿用平台 Bearer 管理员/只读会话。前端尚未在本次后端改动中接线，下面给出可直接落地的最小契约。

### 4.1 状态 `GET /api/v1/system/https-certificate`（viewer+）

```json
{
  "active": {"mode": "pem", "fingerprint_sha256": "…", "warnings": []},
  "status": "ok",
  "error": null,
  "backup_available": true,
  "backup": {"fingerprint_sha256": "…"},
  "restart_required": true,
  "runtime_snapshot_taken": true,
  "restart_note": "导入、校验和回滚不会热加载 TLS 证书。…"
}
```

- `active`、`backup` 是第 3 节元数据（状态中 `active` 也含全部字段），不返回私钥。`backup` 在无状态文件或不可读时为 `null`。
- `status=ok` 表活动对通过校验；`missing` 表两个文件都不存在；`incomplete` 表缺少其中一个；`invalid` 表文件不可读、内容或配对无效。`error` 为 `{code,message,details}`，保持脱敏。
- `backup_available` 只表示备份的三个文件都存在，不保证备份仍有效；`rollback` 会重新校验备份并可能返回 `409 HTTPS_CERTIFICATE_BACKUP_INVALID`。
- `runtime_snapshot_taken=false` 时若磁盘有证书则 `restart_required=true`（无法确认运行实例已加载）；启动钩子记录 `settings.tls_cert` 整个文件原始字节的 SHA-256。比较的是活动证书文件而非私钥或运行中 TLS 会话。

### 4.2 校验 `POST /validate`（admin）

字段同第 2 节。只读，不建备份、不写证书/私钥、不改状态、不写成功审计。响应：

```json
{"valid": true, "mode": "pem", "metadata": {}, "warnings": []}
```

### 4.3 导入 `POST /import`（admin）

字段同第 2 节。返回校验成功字段，并增加 `restart_required`、`backup_available`、`restart_note`。校验先于任何写入；导入成功后推荐前端提示“文件已保存，请安排重启生效”，不得显示为已热更新。

### 4.4 回滚 `POST /rollback`（admin，无请求体）

返回 `valid=true`、`rolled_back=true`、恢复版本的 `mode/metadata/warnings` 以及 `restart_required`、`backup_available`、`restart_note`。无备份返回 `409 HTTPS_CERTIFICATE_NO_BACKUP`；备份损坏/不再通过规则返回 `409 HTTPS_CERTIFICATE_BACKUP_INVALID`。`restart_required` 仍为磁盘指纹对比，不表示已重启。

其他错误：`500 HTTPS_CERTIFICATE_STORAGE_ERROR`（写失败，已尝试恢复原对）、`HTTPS_CERTIFICATE_CONFIG_INVALID`（两路径指向同一文件）、`HTTPS_CERTIFICATE_BACKUP_FAILED`（备份/回滚点轮换失败，未提交新活动版本），以及 `413 PAYLOAD_TOO_LARGE`、`422 VALIDATION_ERROR`。未列的内部信息不返回给客户端。

### 4.5 前端接入建议

1. 页面进入/刷新后 `GET` 状态，展示活动证书 subject/issuer/SAN/有效期/指纹、`warnings`、备份可用性和 `restart_required`。viewer 可读；只给 admin 渲染导入/回滚按钮。
2. 表单字段 `certificate`（required）、`private_key`（optional）、`password`（password input，optional）。用 `FormData` 经正常认证请求提交，不要拼 URL、localStorage/sessionStorage 或日志。上传前可提示文件大小限制，但服务端校验为准。
3. 先调用 `/validate` 展示结果/告警，再让管理员确认 `/import`；请求进行中禁用重复提交，成功后刷新 `GET`。错误按 `error.details[].reason` 显示可操作说明，不回显原文。
4. 回滚要求显式确认并提示将改回上一版且需要重启；成功后重新读取状态。不要自动调用重启、无限重试或将 `valid=true` 当作服务已生效。
5. 更新后重启 API，再以实际 TLS 连接核对服务端叶证书 SHA-256 与本页 `fingerprint_sha256`。这是部署操作，不由导入 API 自动执行。

## 5. 存储、备份与失败恢复

- 活动证书与私钥路径沿用 `NDR_TLS_CERT`/`NDR_TLS_KEY`（即 `settings.tls_cert`/`settings.tls_key`）。导入将证书链规范化为 PEM（仅证书），私钥规范化为**无加密 PKCS#8 PEM** 保存，因此活动私钥文件的保护依赖文件权限/主机访问控制；PFX 或 PEM 口令不会保存。
- 单文件先写同目录临时文件、flush + fsync、设权限、`os.replace`，再尽力设权限；非 Windows 目标 key 0600、cert 0644。写两个文件不是跨文件系统事务：第二文件失败时尝试写回旧对并抛 `HTTPS_CERTIFICATE_STORAGE_ERROR`。恢复写入本身也可能受磁盘故障影响，因此保留 `backup_available`/重启后状态检查，不应把错误信息当作绝对恢复保证。
- 备份在 `{settings.data_dir}/https_certificate_backup/`：`server.crt`、`server.key`、`state.json`。目录尝试 0700、key/state 0600、cert 0644；`state.json` 仅保存时间和第 3 节元数据，不含口令/私钥。
- 当前活动对有效时，导入前会将其保存为备份（若随后写活动失败，备份仍是这份未变的活动对）；只有一个备份槽位。每次导入用旧活动对替换备份；回滚把备份写回活动，并把此前有效的活动对轮换为备份（可再次回滚）。如果当前活动已无效/缺失，新导入不会把它存为备份；已有旧备份可能仍在，回滚目标为那份备份。
- `validate` 不写磁盘；被拒绝的导入不改活动与备份，也不写成功审计。导入的备份步骤失败不会写活动文件；替换活动失败会尝试恢复。回滚先验证备份再写，若轮换新备份失败则尝试恢复回滚前活动对。磁盘完全失效、进程在系统调用间崩溃等场景只能靠外部备份和重启核验。
- 多进程/多节点不会共享锁与自动同步：本实现锁为进程内文件级操作串行化，适用于单实例管理端。集群部署需运维把同一套材料分发到各节点并逐节点重启验证；本版不声称已实现分布式证书下发。

## 6. 审计

成功导入写 `action=system.https_certificate.import`，成功回滚写 `action=system.https_certificate.rollback`；`resource_type=https_certificate`，`resource_id` 为恢复/导入后的叶指纹。`detail` 仅 `mode`、`fingerprint_sha256`、`serial_number`、`chain_length`、`key_type`、`key_bits`、`warnings` 的 code 列表、`restart_required`、`backup_available`。不写口令、PEM、PFX 或私钥。校验和失败请求不写成功审计（失败是否由通用访问日志记录取决于部署配置，本功能不另行承诺）。

## 7. 运维步骤与故障排查

1. 先在非维护期执行 `validate`，确认 SAN 覆盖用户实际访问的 DNS/IP、有效期和链告警；自签/内网 CA 需先把对应根或叶证书分发到客户端信任库。
2. 维护窗口先做部署级外部备份（含活动证书、私钥和 `https_certificate_backup`，限制读取权限），再由管理员导入。下面只展示未加密 PEM+独立私钥的 curl 形态；认证头放在受限文件（0600）而不是命令行展开令牌。PFX/加密私钥请在管理 UI 或客户端内存中用 multipart 的 `password` 字段提交，不要把真实口令写进 argv、脚本模板、shell 历史或日志。

```bash
BASE="https://127.0.0.1:443"
# /secure/path/auth-header.txt（0600）包含一行 Authorization 头；令牌不要写在命令行
curl --fail --silent --show-error --cacert /path/to/ca.pem \
  -H @/secure/path/auth-header.txt \
  -F "certificate=@server-fullchain.crt" -F "private_key=@server.key" \
  "$BASE/api/v1/system/https-certificate/validate"
curl --fail --silent --show-error --cacert /path/to/ca.pem \
  -H @/secure/path/auth-header.txt \
  -F "certificate=@server-fullchain.crt" -F "private_key=@server.key" \
  "$BASE/api/v1/system/https-certificate/import"
curl --fail --silent --show-error --cacert /path/to/ca.pem \
  -H @/secure/path/auth-header.txt \
  -X POST "$BASE/api/v1/system/https-certificate/rollback"
```

3. 使用部署提供的重启方式（`ndrctl restart` 或部署平台的重启操作）只在维护窗口执行；等待健康检查后重新读取状态，检查实际 TLS 握手中的服务端叶证书指纹与预期一致。服务监听证书时口令/私钥权限由部署用户与文件权限保证，本接口不修改 systemd 或进程管理器配置。
4. 若需要切回：`POST /rollback` 后再次重启并核对。若备份已损坏，回滚会拒绝且不改活动文件，此时使用部署级外部备份与人工核验恢复。

| 症状 | 排查 |
| --- | --- |
| 401/403 | 会话过期或角色不足；仅 admin 可写，viewer 可读状态。 |
| 413 `PAYLOAD_TOO_LARGE` | 证书/PFX/PEM、私钥或口令超过第 2 节上限；不要通过截断内容规避。 |
| 422 `missing_private_key` / `missing_private_key_password` / `invalid_private_key_password` / `unexpected_private_key_password` | 缺私钥、加密私钥缺/错口令，或给明文私钥多传了口令。重新提供正确配对。 |
| 422 `certificate_chain_invalid` / `leaf_not_first` | chain 不匹配/叶不在前；改用叶证书在前的 fullchain。 |
| 422 `chain_certificate_not_ca` / `invalid_ca_key_usage` / `chain_certificate_expired` | 链里混入非 CA、无签发权限或过期证书；更新正确中间证书/根。 |
| 422 `pfx_unused_certificates` / `pfx_missing_key_or_certificate` | PFX 含无关证书或未同时导出私钥/叶证书；重新导出或改用 PEM+私钥。 |
| 422 `key_certificate_mismatch` / `weak_key` / `weak_signature_hash` | 密钥不匹配或强度/摘要过弱；换匹配且现代的密钥/证书。 |
| 状态 200 且有 `trust_store_not_checked`，但浏览器/客户端报证书不受信任或主机名不匹配 | API 不检查信任库/SAN 与访问名匹配；配置正确 SAN 的证书并让客户端信任签发链。自签仅告警。 |
| 导入 200 但连接仍看到旧证书/`restart_required=true` | 按部署方式重启所有服务 worker，再核对状态和握手叶指纹。若重启后仍失败，检查端口/进程使用同一 `NDR_TLS_CERT`/`NDR_TLS_KEY` 路径与反向代理配置。 |
| 409 `HTTPS_CERTIFICATE_NO_BACKUP` / `HTTPS_CERTIFICATE_BACKUP_INVALID` | 尚无备份或备份文件损坏/校验失败；活动未改；用部署级外部备份恢复并重试导入。 |
| 500 `HTTPS_CERTIFICATE_STORAGE_ERROR` / `HTTPS_CERTIFICATE_BACKUP_FAILED` | 检查 `GET` 状态、磁盘空间、目录权限、文件是否可替换；读回活动对和备份后再操作，必要时从外部备份恢复。 |

## 8. 测试与真实验证边界

- `backend/tests/domains/test_system/test_https_certificate.py`：证书/PFX 校验、密钥匹配、乱序/垃圾、自签告警、链有效期/CA/KeyUsage 约束、口令语义、权限、大小限制、导入原子恢复、备份轮换/回滚、拒绝导入不改文件/审计、损坏备份拒绝、脱敏与审计只含元数据。
- `backend/tests/capture/test_tls_decrypt_openssl_interop.py`：真实 Python `ssl`/OpenSSL 3.0.18 MemoryBIO 做 TLS 1.2、1.3 握手并导出 NSS key log，再经 `parse_keylog_text`/`decrypt_tls_streams` 自动解密出请求和响应明文。它证明既有解密器与真实 OpenSSL 记录互操作，不证明 HTTPS 证书管理已热加载或任何公网站点/生产 PCAP 已解密。
- 本轮定向命令（`src/backend`，`C:/Python314/python.exe -B -m pytest tests/domains/test_system/test_https_certificate.py tests/capture/test_tls_decrypt_openssl_interop.py -q --tb=short --no-header`）实际结果：**21 passed，exit 0**；输出仅 Starlette httpx 弃用和既有 logs/parser.py SyntaxWarning。
- **未做/未验证**：没有启动独立 uvicorn 实例用导入后的文件完成真实 HTTPS 重载/重启交接；没有真实 CA 签发、OCSP/CRL、客户端信任库、集群多节点分发、HSM/PKCS#11，也没有自动化前端页面。不能将接口/材料测试通过写成生产证书或热更新已验收。实际部署放行还需：受控实例重启后握手叶指纹核对、客户端信任检查与回滚演练。
