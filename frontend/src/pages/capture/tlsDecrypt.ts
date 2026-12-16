import { ApiError, errorMessage } from '@/api/client';
import type { TagTone } from '@/components/ui/Tag';
import type { TlsKeyImportRejectedLine, TlsKeyImportResult } from '@/api/ops/capture';

export const KEYLOG_MAX_BYTES = 2 * 1024 * 1024;
export const KEYLOG_MAX_LINES = 5000;
export const KEYLOG_ACCEPTED_LABELS = [
  'CLIENT_RANDOM',
  'CLIENT_HANDSHAKE_TRAFFIC_SECRET',
  'SERVER_HANDSHAKE_TRAFFIC_SECRET',
  'CLIENT_TRAFFIC_SECRET_0',
  'SERVER_TRAFFIC_SECRET_0',
  'EXPORTER_SECRET',
] as const;

export interface DecryptStatusMeta {
  label: string;
  tone: TagTone;
  hint: string;
}

const STATUS_META: Record<string, DecryptStatusMeta> = {
  not_attempted: {
    label: '未尝试',
    tone: 'neutral',
    hint: '导入对应会话密钥后，新采集/回放的 TLS 会话会按 key-log 尝试解密；此前已落库的会话不会自动回填。',
  },
  no_key: {
    label: '缺少密钥',
    tone: 'outline',
    hint: '未找到与该会话 ClientRandom 匹配的 key-log 密钥；导入对应会话的 SSLKEYLOGFILE 后重新回放/采集。',
  },
  decrypted: {
    label: '已解密',
    tone: 'ok',
    hint: '已使用导入的会话密钥还原应用层明文（仅内存分析，不落盘明文）。',
  },
  no_app_data: {
    label: '无应用数据',
    tone: 'cyan',
    hint: '密钥可用且握手可解密，但该会话未携带可还原的应用层数据。',
  },
  unsupported_cipher: {
    label: '套件不支持',
    tone: 'warn',
    hint: '仅支持 AES-GCM / ChaCha20-Poly1305 套件；CBC/CCM 等不会猜测解密。',
  },
  unsupported_version: {
    label: '版本不支持',
    tone: 'warn',
    hint: '仅支持 TLS 1.2 / TLS 1.3 的密钥解密；更早版本不会尝试。',
  },
  failed: {
    label: '解密失败',
    tone: 'cinnabar',
    hint: '密钥材料、加密库或 TLS 记录异常导致未能解密；可查看错误原因。',
  },
};

export function decryptStatusMeta(status: unknown): DecryptStatusMeta {
  if (typeof status === 'string' && STATUS_META[status]) return STATUS_META[status];
  return {
    label: typeof status === 'string' && status ? status : '未知状态',
    tone: 'neutral',
    hint: '后端返回了未识别的解密状态。',
  };
}

export const DECRYPT_STATUS_OPTIONS: { value: string; label: string }[] = [
  { value: '', label: '全部解密状态' },
  { value: 'decrypted', label: '已解密' },
  { value: 'no_app_data', label: '无应用数据' },
  { value: 'no_key', label: '缺少密钥' },
  { value: 'not_attempted', label: '未尝试' },
  { value: 'unsupported_cipher', label: '套件不支持' },
  { value: 'unsupported_version', label: '版本不支持' },
  { value: 'failed', label: '解密失败' },
];

const ERROR_LABELS: Record<string, string> = {
  no_key_material: '缺少可用密钥：未导入与 ClientRandom 匹配的 key-log 条目',
  decrypt_failed: '解密失败：密钥与套件不匹配，或 TLS 记录损坏',
  partial_decrypt: '仅部分 TLS 记录成功解密',
  missing_traffic_secret: '缺少 TLS 流量密钥（Handshake / Traffic Secret）',
  missing_app_secret: '缺少应用层流量密钥（TRAFFIC_SECRET_0）',
  missing_client_random_secret: '缺少该 ClientRandom 对应的密钥',
  missing_client_random: '未能从握手中提取 ClientRandom',
  missing_server_hello: '未找到可解析的 ServerHello',
  missing_cipher_suite: '无法确定 TLS 加密套件',
  invalid_key_material: '密钥材料格式无效',
  malformed_tls_stream: 'TLS 流结构异常，无法解析',
  malformed_record: 'TLS 记录畸形，无法解析',
  crypto_unavailable: '服务端缺少加密库（cryptography），无法执行解密',
  unsupported_cipher_suite: '不支持的加密套件（仅支持 AES-GCM / ChaCha20-Poly1305）',
  unsupported_tls_version: '不支持的 TLS 版本（仅支持 TLS 1.2 / 1.3）',
  decrypt_internal_error: '解密过程中发生内部错误',
};

export function decryptErrorLabel(code: unknown): string {
  if (typeof code !== 'string' || !code) return '';
  return ERROR_LABELS[code] ?? code;
}

const REJECT_REASON_LABELS: Record<string, string> = {
  malformed_line: '格式错误：每行须为 3 列（标签 ClientRandom 密钥材料）',
  unknown_label: '不支持的标签（仅接受 NSS key-log 标准标签）',
  invalid_client_random: 'ClientRandom 须为 64 位十六进制字符',
  invalid_secret: '密钥材料须为合法十六进制，且长度符合标签要求',
};

export function keylogRejectReasonLabel(reason: unknown): string {
  if (typeof reason !== 'string' || !reason) return '格式无效';
  return REJECT_REASON_LABELS[reason] ?? reason;
}

const IMPORT_REASON_LABELS: Record<string, string> = {
  no_valid_entries: '没有可导入的有效 key-log 条目',
  invalid_encoding: '文件不是有效的 UTF-8 文本',
  too_many_lines: `key-log 超过 ${KEYLOG_MAX_LINES} 行上限`,
};

export function importReasonLabel(reason: unknown): string {
  if (typeof reason !== 'string' || !reason) return '导入失败';
  return IMPORT_REASON_LABELS[reason] ?? reason;
}

export interface KeylogTextCheck {
  ok: boolean;
  message?: string;
  bytes: number;
  lineCount: number;
}

/** 与服务端 tls_keys.py 限制一致的前端预校验（2 MiB / 5000 行），避免无谓上传。 */
export function validateKeylogText(text: string): KeylogTextCheck {
  const bytes = new TextEncoder().encode(text ?? '').length;
  const lines = (text ?? '').split(/\r?\n/);
  if ((text ?? '').endsWith('\n')) lines.pop();
  const lineCount = lines.length;
  if (!text || !text.trim()) {
    return { ok: false, message: '请粘贴 key-log 内容或选择 key-log 文件。', bytes, lineCount: 0 };
  }
  if (bytes > KEYLOG_MAX_BYTES) {
    return { ok: false, message: `内容大小 ${(bytes / 1024 / 1024).toFixed(2)} MiB 超过上限 2 MiB，请拆分后导入。`, bytes, lineCount };
  }
  if (lineCount > KEYLOG_MAX_LINES) {
    return { ok: false, message: `内容共 ${lineCount} 行，超过上限 ${KEYLOG_MAX_LINES} 行，请拆分后导入。`, bytes, lineCount };
  }
  return { ok: true, bytes, lineCount };
}

export interface KeylogErrorInfo {
  message: string;
  reason?: string;
  rejectedLines: TlsKeyImportRejectedLine[];
  rejectedCount?: number;
  maxBytes?: number;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

export function parseRejectedLines(value: unknown): TlsKeyImportRejectedLine[] {
  if (!Array.isArray(value)) return [];
  const out: TlsKeyImportRejectedLine[] = [];
  for (const item of value) {
    const rec = asRecord(item);
    if (!rec) continue;
    const line = Number(rec.line);
    if (!Number.isFinite(line)) continue;
    out.push({ line, reason: typeof rec.reason === 'string' ? rec.reason : 'unknown' });
  }
  return out;
}

/** 把 /capture/tls/keys/import 的结构化错误（413 / 422 / 400）整理为可展示信息。 */
export function parseKeylogError(err: unknown, fallback = '导入 key-log 失败'): KeylogErrorInfo {
  if (!(err instanceof ApiError)) {
    return { message: errorMessage(err, fallback), rejectedLines: [] };
  }
  const candidates: Record<string, unknown>[] = [];
  if (Array.isArray(err.details)) {
    for (const item of err.details) {
      const rec = asRecord(item);
      if (rec) candidates.push(rec);
    }
  } else {
    const rec = asRecord(err.details);
    if (rec) candidates.push(rec);
  }
  let reason: string | undefined;
  let rejectedLines: TlsKeyImportRejectedLine[] = [];
  let rejectedCount: number | undefined;
  let maxBytes: number | undefined;
  for (const rec of candidates) {
    if (!reason && typeof rec.reason === 'string') reason = rec.reason;
    if (!rejectedLines.length) {
      const lines = parseRejectedLines(rec.rejected_lines);
      if (lines.length) rejectedLines = lines;
    }
    if (rejectedCount == null && typeof rec.rejected === 'number') rejectedCount = rec.rejected;
    if (maxBytes == null && typeof rec.max_bytes === 'number') maxBytes = rec.max_bytes;
  }
  let message: string;
  if (err.status === 413 || err.code === 'PAYLOAD_TOO_LARGE') {
    const limit = maxBytes ?? KEYLOG_MAX_BYTES;
    message = `文件超过大小上限（最大 ${(limit / 1024 / 1024).toFixed(0)} MiB）`;
  } else if (reason) {
    message = importReasonLabel(reason);
  } else {
    message = errorMessage(err, fallback);
  }
  if (rejectedCount && rejectedCount > 0 && !message.includes('拒绝')) {
    message = `${message}（已拒绝 ${rejectedCount} 行）`;
  }
  return { message, reason, rejectedLines, rejectedCount, maxBytes };
}

export function formatKeylogImportSummary(r: TlsKeyImportResult): string {
  const parts = [`新增 ${r.imported ?? 0}`, `更新 ${r.updated ?? 0}`, `重复 ${r.duplicates ?? 0}`, `拒绝 ${r.rejected ?? 0}`];
  const meta = [`共 ${r.total_lines ?? 0} 行`, `有效 ${r.valid ?? 0}`];
  if (r.comment_lines) meta.push(`注释 ${r.comment_lines}`);
  if (r.blank_lines) meta.push(`空行 ${r.blank_lines}`);
  return `${parts.join('，')}（${meta.join('，')}）`;
}

/** 从 flow.http 结构中安全读取可展示字段（TLS 解密后明文 HTTP）。 */
export interface DecryptedHttpSummary {
  count: number;
  method: string;
  uri: string;
  host: string;
  statusCode: number | null;
  userAgent: string;
  requestBodySize: number | null;
  responseBodySize: number | null;
  exchanges: { method: string; uri: string; host: string; statusCode: number | null; requestBodySize: number | null; responseBodySize: number | null }[];
  requestHeaders: unknown;
  responseHeaders: unknown;
}

function numOrNull(v: unknown): number | null {
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

export function parseDecryptedHttp(http: unknown): DecryptedHttpSummary | null {
  const rec = asRecord(http);
  if (!rec) return null;
  const exchangesRaw = Array.isArray(rec.exchanges) ? rec.exchanges : [];
  const exchanges = exchangesRaw.map((ex) => {
    const r = asRecord(ex) ?? {};
    return {
      method: typeof r.method === 'string' ? r.method : '',
      uri: typeof r.uri === 'string' ? r.uri : '',
      host: typeof r.host === 'string' ? r.host : '',
      statusCode: numOrNull(r.status_code),
      requestBodySize: numOrNull(r.request_body_size),
      responseBodySize: numOrNull(r.response_body_size),
    };
  });
  const count = numOrNull(rec.count) ?? exchanges.length;
  return {
    count,
    method: typeof rec.method === 'string' ? rec.method : '',
    uri: typeof rec.uri === 'string' ? rec.uri : '',
    host: typeof rec.host === 'string' ? rec.host : '',
    statusCode: numOrNull(rec.status_code),
    userAgent: typeof rec.user_agent === 'string' ? rec.user_agent : '',
    requestBodySize: numOrNull(rec.request_body_size),
    responseBodySize: numOrNull(rec.response_body_size),
    exchanges,
    requestHeaders: rec.request_headers,
    responseHeaders: rec.response_headers,
  };
}
