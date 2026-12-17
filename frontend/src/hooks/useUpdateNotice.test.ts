import { describe, expect, it } from 'vitest';
import type { OnlineUpgradeStatus } from '@/types/system';
import { resolveUpdateNotice } from './useUpdateNotice';

function status(over: Partial<OnlineUpgradeStatus>): OnlineUpgradeStatus {
  return { available: true, ...over };
}

describe('resolveUpdateNotice 新版本提示解析', () => {
  it('后端确认 update_available 且带版本号时才提示', () => {
    const info = resolveUpdateNotice(status({ update_available: true, latest: { version: '1.2.0', build: '1.2.0-b123' } }));
    expect(info.available).toBe(true);
    expect(info.version).toBe('1.2.0');
    expect(info.build).toBe('1.2.0-b123');
  });

  it('未检查、无可用更新、缺少版本号均不提示', () => {
    expect(resolveUpdateNotice(null).available).toBe(false);
    expect(resolveUpdateNotice(status({ update_available: false, latest: { version: '1.2.0' } })).available).toBe(false);
    expect(resolveUpdateNotice(status({ update_available: true, latest: {} })).available).toBe(false);
    expect(resolveUpdateNotice(status({ update_available: true, latest: null })).available).toBe(false);
  });

  it('透传发布说明且保持安全纯字符串', () => {
    const info = resolveUpdateNotice(status({ update_available: true, latest: { version: '1.2.0', release_notes: ' 修复若干问题 ' } }));
    expect(info.notes).toBe('修复若干问题');
  });
});
