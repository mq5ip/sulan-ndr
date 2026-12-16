import { describe, expect, it } from 'vitest';
import {
  SHA256_FILE_MAX_BYTES,
  baseName,
  buildCliGuidance,
  digestsMatch,
  errorDetailString,
  formatElapsed,
  isTerminalUpgradeStatus,
  normalizeDigest,
  readShaFileText,
  resolveShaText,
  shaByLength,
  shortSha,
  upgradeReasonLabel,
  upgradeStatusMeta,
  validateZipFile,
} from './upgradeUtils';
import type { OfflineUpgradeStatus } from '@/types/system';

const HASH_A = 'a'.repeat(64);
const HASH_B = 'b'.repeat(64);

describe('校验和解析', () => {
  it('normalizeDigest 与 digestsMatch', () => {
    expect(normalizeDigest('  ' + HASH_A.toUpperCase() + '\n')).toBe(HASH_A);
    expect(normalizeDigest('not-a-hash')).toBeNull();
    expect(normalizeDigest(null)).toBeNull();
    expect(digestsMatch(HASH_A.toUpperCase(), HASH_A)).toBe(true);
    expect(digestsMatch(HASH_A, HASH_B)).toBe(false);
    expect(digestsMatch(HASH_A, null)).toBe(false);
  });

  it('resolveShaText 接受单行 64 位十六进制（忽略 BOM 与空白，转小写）', () => {
    const r = resolveShaText('  ' + HASH_A.toUpperCase() + '\r\n', 'bundle.zip');
    expect(r.digest).toBe(HASH_A);
    expect(r.matchedBy).toBe('single');
    expect(r.error).toBeNull();
  });

  it('resolveShaText 从 SHA256SUMS 多行中按文件名匹配（支持 * 前缀、注释与空行）', () => {
    const text = ['# checksums', '', HASH_B + '  other.zip', HASH_A.toUpperCase() + ' *sulan-ndr.zip', ''].join('\n');
    const r = resolveShaText(text, 'C:\\tmp\\sulan-ndr.zip');
    expect(r.digest).toBe(HASH_A);
    expect(r.matchedBy).toBe('sums-file');
    expect(r.entries).toBe(2);
    expect(r.error).toBeNull();
  });

  it('resolveShaText 返回明确中文错误：空 / 格式非法 / 多行未匹配', () => {
    expect(resolveShaText('   ', 'a.zip').error).toContain('未提供 SHA256 摘要');
    expect(resolveShaText('xyz', 'a.zip').error).toContain('64 位十六进制');
    expect(resolveShaText(HASH_A + '  other.zip', 'a.zip').error).toContain('无法解析');
  });

  it('readShaFileText 读取文本，过大文件报错', async () => {
    const ok = await readShaFileText(new File([HASH_A + '  a.zip\n'], 'SHA256SUMS'));
    expect(ok.error).toBeNull();
    expect(ok.text).toContain(HASH_A);
    const big = new File([new Uint8Array(SHA256_FILE_MAX_BYTES + 1)], 'big.sha256');
    const res = await readShaFileText(big);
    expect(res.text).toBeNull();
    expect(res.error).toContain('校验文件过大');
  });

  it('baseName / shortSha / shaByLength', () => {
    expect(baseName('C:\\dir\\x.zip')).toBe('x.zip');
    expect(baseName('/tmp/a/b.tar.gz')).toBe('b.tar.gz');
    expect(shortSha(HASH_A)).toBe('aaaaaaaaaa…aaaaaa');
    expect(shortSha(HASH_A, 4, 2)).toBe('aaaa…aa');
    expect(shaByLength('')).toBe('—');
    expect(shaByLength(null)).toBe('—');
    expect(shaByLength(HASH_A)).toBe(HASH_A);
  });
});

describe('升级包校验与状态工具', () => {
  it('validateZipFile 校验缺失/扩展名/空文件/大小限制', () => {
    const mk = (name: string, size: number) => new File([new Uint8Array(size)], name);
    expect(validateZipFile(null)).toContain('请选择');
    expect(validateZipFile(mk('bundle.tar.gz', 10))).toContain('.zip');
    expect(validateZipFile(mk('bundle.zip', 0))).toContain('空');
    expect(validateZipFile(mk('bundle.zip', 101), { max_zip_bytes: 100 })).toContain('超过');
    expect(validateZipFile(mk('bundle.ZIP', 100), { max_zip_bytes: 100 })).toBeNull();
    expect(validateZipFile(mk('bundle.zip', 10))).toBeNull();
  });

  it('upgradeStatusMeta 覆盖所有状态与终态判断', () => {
    expect(upgradeStatusMeta('queued').label).toBe('排队等待');
    expect(upgradeStatusMeta('validating').label).toBe('校验升级包');
    expect(upgradeStatusMeta('upgrading').label).toBe('升级中');
    expect(upgradeStatusMeta('restarting').label).toBe('服务重启中');
    expect(upgradeStatusMeta('succeeded')).toMatchObject({ label: '升级成功', tone: 'ok' });
    expect(upgradeStatusMeta('failed')).toMatchObject({ label: '升级失败', tone: 'cinnabar', progressTone: 'danger' });
    expect(upgradeStatusMeta('rolled_back')).toMatchObject({ label: '已回滚', tone: 'warn' });
    expect(upgradeStatusMeta('unknown-status').label).toBe('unknown-status');
    expect(isTerminalUpgradeStatus('succeeded')).toBe(true);
    expect(isTerminalUpgradeStatus('failed')).toBe(true);
    expect(isTerminalUpgradeStatus('rolled_back')).toBe(true);
    expect(isTerminalUpgradeStatus('upgrading')).toBe(false);
    expect(isTerminalUpgradeStatus('upgrading', true)).toBe(true);
  });

  it('upgradeReasonLabel 与 buildCliGuidance 针对各不支持原因给出中文步骤和 CLI 命令', () => {
    expect(upgradeReasonLabel('not_linux')).toContain('Linux');
    expect(upgradeReasonLabel('not_installed')).toContain('安装');
    expect(upgradeReasonLabel('helper_not_installed')).toContain('助手');
    expect(upgradeReasonLabel('helper_inactive')).toContain('助手');
    expect(upgradeReasonLabel('layout_invalid')).toContain('目录');
    expect(upgradeReasonLabel('weird_reason')).toBe('weird_reason');
    for (const reason of ['not_linux', 'not_installed', 'helper_not_installed', 'helper_inactive', 'layout_invalid']) {
      const g = buildCliGuidance({ supported: false, reason } as OfflineUpgradeStatus);
      expect(g.title.length).toBeGreaterThan(0);
      expect(g.steps.length).toBeGreaterThan(0);
      expect(g.commands.length).toBeGreaterThan(0);
      expect(g.commands.length).toBeGreaterThan(0);
    }
    expect(buildCliGuidance({ supported: false, reason: 'not_linux' } as OfflineUpgradeStatus).commands.join('\n')).toContain('ndrctl upgrade --bundle');
    expect(buildCliGuidance({ supported: false, reason: 'not_installed' } as OfflineUpgradeStatus).commands.join('\n')).toContain('install.sh');
    expect(buildCliGuidance({ supported: false, reason: 'helper_inactive' } as OfflineUpgradeStatus).commands.join('\n')).toContain('systemctl');
    const g = buildCliGuidance({ supported: false } as OfflineUpgradeStatus);
    expect(g.commands.length).toBeGreaterThan(0);
  });

  it('formatElapsed 与 errorDetailString', () => {
    expect(formatElapsed(0, 0, 0)).toBe('00:00:00');
    expect(formatElapsed(1000, undefined, 1000 + 3723000)).toBe('01:02:03');
    expect(formatElapsed(1000, 1000 + 65000, 0)).toBe('00:01:05');
    expect(formatElapsed(2000, 1000, 0)).toBe('00:00:00');
    expect(errorDetailString({ details: { reason: 'not_linux', x: 1 } }, 'reason')).toBe('not_linux');
    expect(errorDetailString({ details: { reason: 5 } }, 'reason')).toBeNull();
    expect(errorDetailString('oops', 'reason')).toBeNull();
  });
});
