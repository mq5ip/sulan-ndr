import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from '@/api/client';
import { alertsApi, broadcastsApi } from '@/api/alerts';
import { alertsOpsApi } from '@/api/ops/alerts';
import { assetsApi } from '@/api/ops/assets';
import { dashboardsApi } from '@/api/ops/dashboards';
import { incidentsApi } from '@/api/ops/incidents';
import {
  normalizeAlertRecord,
  normalizeAlertStats,
  normalizeAssetProfile,
  normalizeAssetRecord,
  normalizeAttackChainResponse,
  normalizeAttackChains,
  normalizeBroadcastQueue,
  normalizeGeo,
  normalizeIncidentComments,
  normalizeIncidentRecord,
  normalizeIncidentTimeline,
  normalizeOverview,
  normalizePage,
  normalizeRealtimeStatus,
  normalizeThreats,
  normalizeTopology,
  normalizeTraffic,
} from '@/api/normalize';

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('T81 API 响应归一化：dashboards', () => {
  it('overview 对 undefined/null/标量字段一律回退空数组与空对象', () => {
    for (const raw of [undefined, null, {}, 'oops', 42, []]) {
      const res = normalizeOverview(raw);
      expect(res.trends).toEqual([]);
      expect(res.severity_distribution).toEqual([]);
      expect(res.top_sources).toEqual([]);
      expect(res.top_alert_types).toEqual([]);
      expect(res.recent_alerts).toEqual([]);
      expect(res.recent_incidents).toEqual([]);
      expect(res.top_risky_assets).toEqual([]);
      expect(res.kpi).toEqual({});
      expect(res.health.components).toEqual({});
    }
  });

  it('overview 过滤数组里的 null/标量，保留合法对象并透传其它字段', () => {
    const res = normalizeOverview({
      generated_at: '2026-12-17T00:00:00Z',
      trends: [null, { bucket: 'a', alerts: 1, incidents: 0 }, 'x', { bucket: 'b', alerts: 2, incidents: 1 }],
      severity_distribution: 'bad',
      recent_alerts: [undefined, { id: 1 }],
      health: { status: 'ok', components: null },
    });
    expect(res.trends).toEqual([{ bucket: 'a', alerts: 1, incidents: 0 }, { bucket: 'b', alerts: 2, incidents: 1 }]);
    expect(res.severity_distribution).toEqual([]);
    expect(res.recent_alerts).toEqual([{ id: 1 }]);
    expect(res.generated_at).toBe('2026-12-17T00:00:00Z');
    expect(res.health.status).toBe('ok');
    expect(res.health.components).toEqual({});
  });

  it('traffic 与 threats 的所有数组字段缺失/非数组时不抛错且为空数组', () => {
    const trafficKeys = ['timeline', 'protocol_distribution', 'app_protocol_distribution', 'direction_distribution', 'top_conversations', 'top_assets', 'top_ports'] as const;
    for (const raw of [undefined, null, {}, []]) {
      const t = normalizeTraffic(raw);
      for (const key of trafficKeys) expect(t[key]).toEqual([]);
    }
    const bad = normalizeTraffic({ timeline: 'no', top_assets: { a: 1 }, top_ports: [null, 1, { port: 80, flows: 3 }] });
    expect(bad.timeline).toEqual([]);
    expect(bad.top_assets).toEqual([]);
    expect(bad.top_ports).toEqual([{ port: 80, flows: 3 }]);

    const threatKeys = ['timeline', 'severity_distribution', 'source_distribution', 'engine_distribution', 'attack_type_top', 'mitre_distribution', 'kill_chain_distribution', 'top_attackers', 'top_targets', 'recent_alerts', 'recent_incidents'] as const;
    for (const raw of [undefined, null, {}, 0]) {
      const th = normalizeThreats(raw);
      for (const key of threatKeys) expect(th[key]).toEqual([]);
      expect(th.kpi).toEqual({});
    }
  });

  it('topology 的 nodes/edges/meta 缺失为 null 或非数组时兜底', () => {
    const a = normalizeTopology({ nodes: null, edges: 'x' });
    expect(a.nodes).toEqual([]);
    expect(a.edges).toEqual([]);
    expect(a.meta).toEqual({});
    const b = normalizeTopology({ nodes: [{ id: 'n1' }, null], edges: [{ source: 'n1', target: 'n2' }, 3] });
    expect(b.nodes).toEqual([{ id: 'n1' }]);
    expect(b.edges).toEqual([{ source: 'n1', target: 'n2' }]);
  });

  it('geo 的 points/arcs/countries 与 point.top_attack_types 归一', () => {
    const g = normalizeGeo({ points: [{ ip: '1.1.1.1', top_attack_types: ['scan', null, 7] }, null], arcs: null, countries: 3 });
    expect(g.points).toEqual([{ ip: '1.1.1.1', top_attack_types: ['scan', '7'] }]);
    expect(g.arcs).toEqual([]);
    expect(g.countries).toEqual([]);
    expect(normalizeGeo(undefined).points).toEqual([]);
  });

  it('attack-chains 的 chains/phases/raw_phases/nodes/edges 归一且不强造缺失的详情', () => {
    const res = normalizeAttackChains({
      total: 2,
      chains: [
        null,
        { id: 1, phases: null, raw_phases: 'x' },
        { id: 2, phases: [{ phase: 'recon', count: 1 }], nodes: [{ node_key: 'a' }], edges: null },
      ],
    });
    expect(res.total).toBe(2);
    expect(res.chains).toHaveLength(2);
    expect(res.chains[0].phases).toEqual([]);
    expect(res.chains[0].raw_phases).toEqual([]);
    expect('nodes' in res.chains[0]).toBe(false);
    expect(res.chains[1].nodes).toEqual([{ node_key: 'a' }]);
    expect(res.chains[1].edges).toEqual([]);
    expect(normalizeAttackChains(undefined).chains).toEqual([]);
  });

  it('realtime-status 的 degraded_reasons 与 capture 嵌套数组兜底，capture=null 不伪造成对象', () => {
    for (const raw of [undefined, null, {}]) {
      const status = normalizeRealtimeStatus(raw);
      expect(status.degraded_reasons).toEqual([]);
    }
    expect(normalizeRealtimeStatus({ capture: null }).capture).toBeNull();
    const withCapture = normalizeRealtimeStatus({ degraded_reasons: 'bad', capture: { status: 'live', degraded_reasons: null, live_tasks: 'x' } });
    expect(withCapture.degraded_reasons).toEqual([]);
    expect(withCapture.capture?.degraded_reasons).toEqual([]);
    expect(withCapture.capture?.live_tasks).toEqual([]);
    expect(withCapture.capture?.status).toBe('live');
  });
});

describe('T81 API 响应归一化：分页/告警/事件/资产', () => {
  it('normalizePage 缺 total/page 等按 items 推导，items 非数组为空', () => {
    expect(normalizePage(undefined)).toEqual({ items: [], total: 0, page: 1, page_size: 0, pages: 1 });
    expect(normalizePage({ items: null })).toMatchObject({ items: [], total: 0 });
    const page = normalizePage({ items: [{ id: 1 }, null, { id: 2 }], total: 10, page: 2, page_size: 5 });
    expect(page.items).toEqual([{ id: 1 }, { id: 2 }]);
    expect(page).toMatchObject({ total: 10, page: 2, page_size: 5, pages: 2 });
    expect(normalizePage({ items: [{ id: 1 }, { id: 2 }] })).toMatchObject({ total: 2, page: 1, page_size: 2, pages: 1 });
  });

  it('告警记录 tags 为 null/缺字段/非数组时回退空数组；异常时间线为空', () => {
    expect(normalizeAlertRecord({ id: 1, tags: null }).tags).toEqual([]);
    expect(normalizeAlertRecord({ id: 1 }).tags).toEqual([]);
    expect(normalizeAlertRecord({ id: 1, tags: 'x' }).tags).toEqual([]);
    expect(normalizeAlertRecord({ id: 1, tags: ['a', null, 3, 'b'] }).tags).toEqual(['a', '3', 'b']);
    expect(normalizeAlertStats({ total: 1, timeline: null }).timeline).toEqual([]);
    expect(normalizeAlertStats(undefined).timeline).toEqual([]);
  });

  it('事件记录与关联结构的数组字段缺失时为空数组（不改变其余字段）', () => {
    const inc = normalizeIncidentRecord({ id: 9, title: 't', tags: null, mitre_tactics: 'bad', kill_chain_phases: null, affected_asset_ids: [1, '2', null], alert_ids: 'x', latest_attack_chain: { id: 3, phases: null } });
    expect(inc.tags).toEqual([]);
    expect(inc.mitre_tactics).toEqual([]);
    expect(inc.kill_chain_phases).toEqual([]);
    expect(inc.affected_asset_ids).toEqual([1]);
    expect(inc.alert_ids).toEqual([]);
    expect(inc.latest_attack_chain?.phases).toEqual([]);
    expect(inc.title).toBe('t');
    expect(normalizeIncidentRecord(undefined).tags).toEqual([]);

    expect(normalizeIncidentTimeline(undefined).items).toEqual([]);
    expect(normalizeIncidentTimeline({ items: [null, { id: 1 }], total: 1 }).items).toEqual([{ id: 1 }]);
    expect(normalizeIncidentComments({ items: null }).items).toEqual([]);
    expect(normalizeAttackChainResponse({ nodes: null, edges: 'x', chain: null })).toMatchObject({ nodes: [], edges: [], chain: null });
    expect(normalizeAttackChainResponse(undefined)).toMatchObject({ nodes: [], edges: [], chain: undefined });
  });

  it('资产记录/画像/统计的嵌套数组归一，缺失的嵌套对象保持原样', () => {
    const asset = normalizeAssetRecord({ id: 1, tags: null, discovery_sources: 'x', services: [{ port: 80 }, null] });
    expect(asset.tags).toEqual([]);
    expect(asset.discovery_sources).toEqual([]);
    expect(asset.services).toEqual([{ port: 80 }]);
    expect(normalizeAssetRecord(undefined).services).toEqual([]);

    const prof = normalizeAssetProfile({
      asset: { id: 1, services: null },
      risk: { risk_score: 3, factors: null },
      alerts: { total: 2, recent: [null, { id: 4, tags: null }] },
      incidents: { total: 1 },
      flows: { total_24h: 1, top_peers: 'bad', series: null },
      logs: { total_24h: 0, recent: null },
      files: null,
      iocs: undefined,
      timeline: [{ time: 't', title: 'x' }, null],
    });
    expect(prof.asset.services).toEqual([]);
    expect(prof.risk?.factors).toEqual([]);
    expect(prof.alerts?.recent).toEqual([{ id: 4, tags: [] }]);
    expect(prof.incidents?.recent).toEqual([]);
    expect(prof.flows?.top_peers).toEqual([]);
    expect(prof.flows?.series).toEqual([]);
    expect(prof.logs?.recent).toEqual([]);
    expect(prof.files).toEqual([]);
    expect(prof.iocs).toEqual([]);
    expect(prof.timeline).toHaveLength(1);
    expect(normalizeAssetProfile(undefined)).toMatchObject({ files: [], iocs: [], timeline: [] });
    expect(normalizeAssetProfile({}).risk).toBeUndefined();
  });

  it('待播播报队列 items 缺字段/非数组时为空', () => {
    expect(normalizeBroadcastQueue(undefined).items).toEqual([]);
    expect(normalizeBroadcastQueue({ items: [{ id: 1 }, null] }).items).toEqual([{ id: 1 }]);
  });
});

describe('T81 API 边界接入：响应形状漂移不向页面泄漏 undefined 数组', () => {
  it('dashboardsApi 各端点遇到空/缺字段响应时返回数组默认值', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({} as never);
    const o = await dashboardsApi.overview();
    expect(o.trends).toEqual([]);
    expect(o.recent_alerts).toEqual([]);
    expect(o.kpi).toEqual({});
    const t = await dashboardsApi.traffic();
    expect(t.timeline).toEqual([]);
    const th = await dashboardsApi.threats();
    expect(th.timeline).toEqual([]);
    const topo = await dashboardsApi.topology();
    expect(topo.nodes).toEqual([]);
    expect(topo.edges).toEqual([]);
    const g = await dashboardsApi.geo();
    expect(g.points).toEqual([]);
    const c = await dashboardsApi.attackChains();
    expect(c.chains).toEqual([]);
    const rs = await dashboardsApi.realtimeStatus();
    expect(rs.degraded_reasons).toEqual([]);
  });

  it('alerts/incidents/assets 列表接口遇到缺失 items 时返回空数组', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({ total: 'oops' } as never);
    const a = await alertsOpsApi.list();
    expect(a.items).toEqual([]);
    expect(a.total).toBe(0);
    const inc = await incidentsApi.list();
    expect(inc.items).toEqual([]);
    const asset = await assetsApi.list();
    expect(asset.items).toEqual([]);
    const cand = await assetsApi.candidates();
    expect(cand.items).toEqual([]);
  });

  it('alerts 详情/统计、事件关联与资产画像在缺字段时归一', async () => {
    vi.spyOn(api, 'get').mockResolvedValue({ id: 1 } as never);
    expect((await alertsOpsApi.get(1)).tags).toEqual([]);
    expect((await alertsOpsApi.stats()).timeline).toEqual([]);
    expect((await incidentsApi.timeline(1)).items).toEqual([]);
    expect((await incidentsApi.comments(1)).items).toEqual([]);
    expect((await incidentsApi.alerts(1)).items).toEqual([]);
    expect((await incidentsApi.attackChain(1)).nodes).toEqual([]);
    expect((await assetsApi.profile(1)).files).toEqual([]);
  });

  it('旧 alertsApi.list 与 broadcastsApi.queue 同样经过归一', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      json: async () => ({}),
      text: async () => '{}',
    } as unknown as Response));
    expect((await alertsApi.list()).items).toEqual([]);
    expect((await broadcastsApi.queue()).items).toEqual([]);
  });
});
