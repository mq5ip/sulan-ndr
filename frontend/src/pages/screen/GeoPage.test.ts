import { describe, expect, it } from 'vitest';
import type { GeoPoint } from '@/types/screen';
import { countryNameZh } from './countryZh';
import { displayCountryName, selectedLocationText } from './GeoPage';

function point(over: Partial<GeoPoint>): GeoPoint {
  return { ip: '203.0.113.1', flows: 1, bytes: 1024, alerts: 0, ...over };
}

describe('GeoPage 国家名中文映射', () => {
  it('CN / US 等 ISO alpha-2 代码映射为简体中文，大小写与空白不敏感', () => {
    expect(countryNameZh('CN')).toBe('中国');
    expect(countryNameZh('us')).toBe('美国');
    expect(countryNameZh('  DE  ')).toBe('德国');
    expect(countryNameZh('HK')).toBe('中国香港');
    expect(countryNameZh('TW')).toBe('中国台湾');
  });

  it('未知代码、空值与占位代码返回 null', () => {
    expect(countryNameZh('ZZ')).toBeNull();
    expect(countryNameZh('')).toBeNull();
    expect(countryNameZh(null)).toBeNull();
    expect(countryNameZh(undefined)).toBeNull();
    expect(countryNameZh('XX')).toBeNull();
  });

  it('展示层优先中文名；无映射时回退 GeoIP 原始 country_name', () => {
    expect(displayCountryName('CN', 'China')).toBe('中国');
    expect(displayCountryName('US', 'United States')).toBe('美国');
    expect(displayCountryName('ZZ', 'Wonderland')).toBe('Wonderland');
    expect(displayCountryName('ZZ')).toBe('ZZ');
    expect(displayCountryName('XX', 'Unknown')).toBe('未知');
  });

  it('选中点位文案使用中文国家名，同时保留 GeoIP 城市原文', () => {
    expect(selectedLocationText(point({ country_code: 'CN', country_name: 'China', city: 'Beijing' }))).toBe('中国 · Beijing');
    expect(selectedLocationText(point({ country_code: 'US', country_name: 'United States', city: 'New York' }))).toBe('美国 · New York');
    expect(selectedLocationText(point({ country_code: 'ZZ', country_name: 'Wonderland', city: 'Capital' }))).toBe('Wonderland · Capital');
    expect(selectedLocationText(point({ country_code: 'DE', country_name: 'Germany' }))).toBe('德国');
  });

  it('内部点与 GeoIP 未命中保持原有语义', () => {
    expect(selectedLocationText(point({ is_internal: true, country_code: 'CN', country_name: 'China', city: 'Beijing' }))).toBe('内部网络（不参与地理落点）');
    expect(selectedLocationText(point({ country_code: 'XX', country_name: null, city: null }))).toBe('未知（GeoIP 未命中）');
  });
});
