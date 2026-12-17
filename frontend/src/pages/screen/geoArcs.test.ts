import { describe, expect, it } from 'vitest';
import type { GeoArc } from '@/types/screen';
import { arcThreatColor, arcThreatRank, arcTone, sortArcsByThreat } from './geoArcs';

function arc(over: Partial<GeoArc>): GeoArc {
  return { src_ip: '203.0.113.1', dst_ip: '198.51.100.2', bytes: 100, flows: 1, ...over };
}

describe('geoArcs 威胁弧线优先', () => {
  it('threat_level 映射为恶意 > 可疑 > 正常', () => {
    expect(arcThreatRank(arc({ threat_level: 'malicious' }))).toBe(3);
    expect(arcThreatRank(arc({ threat_level: 'suspicious' }))).toBe(2);
    expect(arcThreatRank(arc({ threat_level: 'normal' }))).toBe(1);
    expect(arcTone(arc({}))).toBe('normal');
    expect(arcThreatColor(arc({ threat_level: 'malicious' }))).toContain('cinnabar');
    expect(arcThreatColor(arc({ threat_level: 'suspicious' }))).toContain('gold');
  });

  it('大流量正常弧线不会挤掉小流量恶意/可疑弧线', () => {
    const items = [
      { arc: arc({ src_ip: 'a', threat_level: 'normal', bytes: 999999, flows: 900 }) },
      { arc: arc({ src_ip: 'b', threat_level: 'suspicious', bytes: 10, flows: 1 }) },
      { arc: arc({ src_ip: 'c', threat_level: 'malicious', bytes: 1, flows: 1 }) },
    ];
    expect(sortArcsByThreat(items).map((x) => x.arc.src_ip)).toEqual(['c', 'b', 'a']);
  });

  it('同威胁等级按严重级、告警数、会话数、字节数排序', () => {
    const items = [
      { arc: arc({ src_ip: 'low', threat_level: 'suspicious', severity: 'low', alert_count: 9, flows: 99 }) },
      { arc: arc({ src_ip: 'high', threat_level: 'suspicious', severity: 'high', alert_count: 1, flows: 1 }) },
      { arc: arc({ src_ip: 'high-more-alerts', threat_level: 'suspicious', severity: 'high', alert_count: 3, flows: 2 }) },
    ];
    expect(sortArcsByThreat(items).map((x) => x.arc.src_ip)).toEqual(['high-more-alerts', 'high', 'low']);
  });
});
