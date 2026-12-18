import { describe, expect, it } from 'vitest';
import { geoDetailWindowRange } from './GeoAttackDetail';

const NOW = Date.UTC(2026, 11, 18, 0, 0, 0);

describe('geoDetailWindowRange 详情时间窗', () => {
  it('30d 显式限定 30×24h，不退化为接口默认 24h', () => {
    const range = geoDetailWindowRange('30d', NOW)!;
    expect(range).not.toBeNull();
    expect(Date.parse(range.end) - Date.parse(range.start)).toBe(30 * 24 * 60 * 60 * 1000);
    expect(range.end).toBe(new Date(NOW).toISOString());
  });
  it('其余窗口沿用 screenWindowRange（实时 60 秒）', () => {
    const range = geoDetailWindowRange('realtime', NOW)!;
    expect(Date.parse(range.end) - Date.parse(range.start)).toBe(60_000);
  });
});
