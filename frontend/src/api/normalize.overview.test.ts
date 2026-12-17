import { describe, expect, it } from 'vitest';
import { normalizeOverview, normalizeTraffic } from './normalize';

describe('dashboards normalize：容器 + 元素内标量的运行时不变量', () => {
  it('overview 数组内的非字符串/非数值字段被收口，null/标量元素被过滤', () => {
    const o: any = normalizeOverview({
      kpi: 'oops',
      trends: [null, 'junk', { bucket: { a: 1 }, alerts: 'x', incidents: {} }],
      severity_distribution: [{ severity: 5, count: '1' }, { severity: { a: 1 }, count: 3 }],
      top_sources: [{ source: { a: 1 }, count: 'x' }, { source: 'ids', count: 4 }],
      top_alert_types: [{ alert_type: { a: 1 }, count: [], engine: 5 }, { alert_type: 'Scan', count: 2, engine: 'ids' }],
      recent_alerts: [null, 'junk', { id: 7, alert_uid: 5, title: { a: 1 }, severity: 12, status: { x: 1 }, src_ip: [], created_at: 123, incident_id: 'x' }],
      recent_incidents: [null, { id: 9, title: {}, severity: [], status: 3, attack_type: 7, attack_stage: {}, risk_score: 'high', alert_count: 'many' }],
      top_risky_assets: [null, { id: 1, ip: { a: 1 }, hostname: 5, alert_count: 'x', risk_score: Number.POSITIVE_INFINITY }],
      health: { status: 'ok', components: 'oops' },
    });
    expect(o.kpi).toEqual({});
    expect(o.trends).toHaveLength(1);
    expect(o.trends[0]).toMatchObject({ bucket: '', alerts: 0, incidents: 0 });
    expect(o.severity_distribution).toEqual([{ severity: 'info', count: 0 }, { severity: 'info', count: 3 }]);
    expect(o.top_sources).toEqual([{ source: '', count: 0 }, { source: 'ids', count: 4 }]);
    expect(o.top_alert_types[0]).toMatchObject({ alert_type: '', count: 0, engine: null });
    expect(o.top_alert_types[1]).toMatchObject({ alert_type: 'Scan', count: 2, engine: 'ids' });
    expect(o.recent_alerts).toHaveLength(1);
    expect(o.recent_alerts[0]).toMatchObject({ id: 7, alert_uid: '', title: '', severity: 'info', status: '', src_ip: null, incident_id: undefined });
    expect(o.recent_incidents).toHaveLength(1);
    expect(o.recent_incidents[0]).toMatchObject({ id: 9, title: '', severity: 'info', status: '', attack_type: null, attack_stage: null, risk_score: undefined, alert_count: undefined });
    expect(o.top_risky_assets).toHaveLength(1);
    expect(o.top_risky_assets[0]).toMatchObject({ id: 1, ip: '', hostname: null, alert_count: 0, risk_score: undefined });
    expect(o.health.components).toEqual({});
  });

  it('traffic 各数组元素数值/文本字段被收口，非有限值不进入图表', () => {
    const t: any = normalizeTraffic({
      kpi: 12,
      timeline: [null, { bucket: { a: 1 }, bytes: '5000', packets: {}, flows: [] }, { bucket: 't1', bytes: 10, packets: 2, flows: 1 }],
      protocol_distribution: [{ protocol: { a: 1 }, bytes: 'x', flows: Number.NaN }],
      app_protocol_distribution: [{ app_protocol: { a: 1 }, flows: 'x' }],
      direction_distribution: [{ direction: 5, bytes: Infinity, flows: '2' }],
      top_conversations: [{ src_ip: {}, dst_ip: 5, dst_port: '443', app_protocol: [], bytes: 'x', packets: {}, flows: [] }],
      top_assets: [{ asset_id: 'x', ip: {}, hostname: 5, bytes_out: 'x', bytes_in: Infinity, flows: {} }],
      top_ports: [{ port: '80', flows: [] }],
    });
    expect(t.kpi).toEqual({});
    expect(t.timeline).toHaveLength(2);
    expect(t.timeline[0]).toMatchObject({ bucket: '', bytes: 0, packets: 0, flows: 0 });
    expect(t.timeline[1]).toMatchObject({ bucket: 't1', bytes: 10, packets: 2, flows: 1 });
    expect(t.protocol_distribution[0]).toMatchObject({ protocol: '', bytes: 0, flows: 0 });
    expect(t.app_protocol_distribution[0]).toMatchObject({ app_protocol: '', flows: 0 });
    expect(t.direction_distribution[0]).toMatchObject({ direction: '', bytes: 0, flows: 0 });
    expect(t.top_conversations[0]).toMatchObject({ src_ip: '', dst_ip: '', dst_port: undefined, app_protocol: null, bytes: 0, packets: 0, flows: 0 });
    expect(t.top_assets[0]).toMatchObject({ asset_id: 0, ip: '', hostname: null, bytes_out: 0, bytes_in: 0, flows: 0 });
    expect(t.top_ports[0]).toMatchObject({ port: 0, flows: 0 });
  });
});
