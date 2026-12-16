import { describe, expect, it } from 'vitest';
import { ApiError } from '@/api/client';
import {
  DECRYPT_STATUS_OPTIONS,
  KEYLOG_MAX_BYTES,
  KEYLOG_MAX_LINES,
  decryptErrorLabel,
  decryptStatusMeta,
  formatKeylogImportSummary,
  importReasonLabel,
  keylogRejectReasonLabel,
  parseDecryptedHttp,
  parseKeylogError,
  parseRejectedLines,
  validateKeylogText,
} from './tlsDecrypt';

describe('tlsDecrypt status helpers', () => {
  it('maps all documented decrypt_status values with labels and tags', () => {
    const expected = ['not_attempted', 'no_key', 'decrypted', 'no_app_data', 'unsupported_cipher', 'unsupported_version', 'failed'];
    for (const status of expected) {
      const meta = decryptStatusMeta(status);
      expect(meta.label).not.toBe(status);
      expect(meta.label.length).toBeGreaterThan(1);
      expect(meta.hint.length).toBeGreaterThan(4);
    }
    expect(decryptStatusMeta('decrypted').tone).toBe('ok');
    expect(decryptStatusMeta('no_key').tone).toBe('outline');
    expect(decryptStatusMeta('failed').tone).toBe('cinnabar');
    expect(decryptStatusMeta(null).label).toBe('未知状态');
    expect(decryptStatusMeta('weird_status').label).toBe('weird_status');
    expect(DECRYPT_STATUS_OPTIONS.map((o) => o.value)).toEqual(['', 'decrypted', 'no_app_data', 'no_key', 'not_attempted', 'unsupported_cipher', 'unsupported_version', 'failed']);
  });

  it('translates decrypt_error codes and falls back to raw code', () => {
    expect(decryptErrorLabel('no_key_material')).toContain('缺少可用密钥');
    expect(decryptErrorLabel('crypto_unavailable')).toContain('cryptography');
    expect(decryptErrorLabel('unsupported_cipher_suite')).toContain('AES-GCM');
    expect(decryptErrorLabel('malformed_tls_stream')).toContain('TLS');
    expect(decryptErrorLabel('brand_new_code')).toBe('brand_new_code');
    expect(decryptErrorLabel('')).toBe('');
    expect(decryptErrorLabel(null)).toBe('');
  });

  it('labels keylog rejection and import failure reasons', () => {
    expect(keylogRejectReasonLabel('malformed_line')).toContain('3 列');
    expect(keylogRejectReasonLabel('unknown_label')).toContain('标签');
    expect(keylogRejectReasonLabel('invalid_client_random')).toContain('64');
    expect(keylogRejectReasonLabel('invalid_secret')).toContain('密钥材料');
    expect(keylogRejectReasonLabel('other')).toBe('other');
    expect(importReasonLabel('no_valid_entries')).toContain('没有可导入');
    expect(importReasonLabel('invalid_encoding')).toContain('UTF-8');
    expect(importReasonLabel('too_many_lines')).toContain(String(KEYLOG_MAX_LINES));
    expect(importReasonLabel(undefined)).toBe('导入失败');
  });
});

describe('validateKeylogText', () => {
  it('rejects empty input', () => {
    const r = validateKeylogText('   \n  ');
    expect(r.ok).toBe(false);
    expect(r.message).toContain('请粘贴');
  });

  it('accepts normal NSS key-log lines', () => {
    const text = `# comment\nCLIENT_RANDOM ${'a'.repeat(64)} ${'b'.repeat(96)}\n`;
    const r = validateKeylogText(text);
    expect(r.ok).toBe(true);
    expect(r.lineCount).toBe(2);
    expect(r.bytes).toBeGreaterThan(100);
  });

  it('rejects content over the 2 MiB limit', () => {
    const text = 'a'.repeat(KEYLOG_MAX_BYTES + 1);
    const r = validateKeylogText(text);
    expect(r.ok).toBe(false);
    expect(r.message).toContain('2 MiB');
  });

  it('rejects content over 5000 lines', () => {
    const text = Array.from({ length: KEYLOG_MAX_LINES + 1 }, () => '#').join('\n');
    const r = validateKeylogText(text);
    expect(r.ok).toBe(false);
    expect(r.message).toContain('5000');
  });
});

describe('parseKeylogError', () => {
  it('parses 422 validation details array with rejected_lines', () => {
    const err = new ApiError({
      status: 422, code: 'VALIDATION_ERROR', message: 'key-log 中没有可导入的有效密钥行',
      details: [{ field: 'file', reason: 'no_valid_entries', rejected: 2, rejected_lines: [{ line: 3, reason: 'malformed_line' }, { line: 7, reason: 'unknown_label' }] }],
    });
    const info = parseKeylogError(err);
    expect(info.reason).toBe('no_valid_entries');
    expect(info.message).toContain('没有可导入');
    expect(info.message).toContain('已拒绝 2 行');
    expect(info.rejectedCount).toBe(2);
    expect(info.rejectedLines).toEqual([{ line: 3, reason: 'malformed_line' }, { line: 7, reason: 'unknown_label' }]);
  });

  it('parses 413 PAYLOAD_TOO_LARGE max_bytes', () => {
    const err = new ApiError({ status: 413, code: 'PAYLOAD_TOO_LARGE', message: 'key-log 超过大小限制', details: { max_bytes: 2097152 } });
    const info = parseKeylogError(err);
    expect(info.message).toContain('2 MiB');
    expect(info.maxBytes).toBe(2097152);
    expect(info.rejectedLines).toEqual([]);
  });

  it('parses single-object reason details and falls back for plain errors', () => {
    const err = new ApiError({ status: 422, code: 'VALIDATION_ERROR', message: 'too many', details: { field: 'file', reason: 'too_many_lines' } });
    expect(parseKeylogError(err).message).toContain('5000 行');
    expect(parseKeylogError(new Error('boom'), '导入失败').message).toBe('boom');
    expect(parseKeylogError(null, '导入失败').message).toBe('导入失败');
  });

  it('normalizes rejected line arrays defensively', () => {
    expect(parseRejectedLines('not-array')).toEqual([]);
    expect(parseRejectedLines([{ line: '5', reason: 'invalid_secret' }, { line: 'x' }, null, { line: 9 }]))
      .toEqual([{ line: 5, reason: 'invalid_secret' }, { line: 9, reason: 'unknown' }]);
  });
});

describe('formatKeylogImportSummary', () => {
  it('summarizes counts in Chinese', () => {
    const text = formatKeylogImportSummary({ imported: 2, updated: 1, duplicates: 3, rejected: 1, total_lines: 8, valid: 6, blank_lines: 1, comment_lines: 1, rejected_lines: [] });
    expect(text).toContain('新增 2');
    expect(text).toContain('更新 1');
    expect(text).toContain('重复 3');
    expect(text).toContain('拒绝 1');
    expect(text).toContain('共 8 行');
    expect(text).toContain('注释 1');
    expect(text).toContain('空行 1');
  });
});

describe('parseDecryptedHttp', () => {
  it('extracts plaintext HTTP summary and exchanges safely', () => {
    const parsed = parseDecryptedHttp({
      count: 2, method: 'POST', uri: '/login', host: 'example.test', status_code: 200,
      user_agent: 'curl/8', request_body_size: 12, response_body_size: 34,
      request_headers: { 'Content-Type': 'application/json' }, response_headers: [{ name: 'Server', value: 'nginx' }],
      exchanges: [
        { method: 'POST', uri: '/login', host: 'example.test', status_code: 200, request_body_size: 12, response_body_size: 34 },
        { method: 'GET', uri: '/', host: 'example.test', status_code: 302 }, 
      ],
    });
    expect(parsed).not.toBeNull();
    expect(parsed?.count).toBe(2);
    expect(parsed?.method).toBe('POST');
    expect(parsed?.uri).toBe('/login');
    expect(parsed?.statusCode).toBe(200);
    expect(parsed?.exchanges).toHaveLength(2);
    expect(parsed?.exchanges[1].statusCode).toBe(302);
    expect(parsed?.exchanges[1].requestBodySize).toBeNull();
    expect(parsed?.requestHeaders).toEqual({ 'Content-Type': 'application/json' });
  });

  it('returns null for missing or malformed http payloads', () => {
    expect(parseDecryptedHttp(null)).toBeNull();
    expect(parseDecryptedHttp('bad')).toBeNull();
    expect(parseDecryptedHttp([])).toBeNull();
    const empty = parseDecryptedHttp({});
    expect(empty?.count).toBe(0);
    expect(empty?.exchanges).toEqual([]);
  });
});