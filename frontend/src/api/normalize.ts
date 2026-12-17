/**
 * API 响应运行时归一化（T81）：把契约中「应为数组」的字段统一收敛为真数组。
 *
 * 背景：后端字段缺失 / null / 结构漂移时，页面 render 中的 .length / .map / 解构会直接抛
 * "Cannot read properties of undefined (reading 'length')" —— 静态类型声明（tsc strict）发现不了这种 type lie。
 * 这里只补齐数组与嵌套容器（对象数组成员会过滤掉 null/标量），不发明数据、不改动其它字段语义。
 * 归一化失败时回退空数组，绝不因响应形状异常让整页进入错误边界。
 */
import { asArray, asNumber, asRecord, asStringArray, type UnknownRecord } from '@/lib/arrays';
import type { BroadcastOut, BroadcastQueueResponse, Page } from '@/types/api';
import type {
  AlertRecord,
  AlertStats,
  AssetProfile,
  AssetRecord,
  AssetStats,
  AttackChain,
  AttackChainResponse,
  IncidentAlertsResponse,
  IncidentComment,
  IncidentRecord,
  IncidentTimelineItem,
  IncidentTimelineResponse,
} from '@/types/ops';
import type {
  AttackChainsResponse,
  DashboardChain,
  GeoPoint,
  GeoResponse,
  OverviewResponse,
  RealtimeStatusCapture,
  RealtimeStatusResponse,
  ThreatsResponse,
  TopologyResponse,
  TrafficResponse,
} from '@/types/screen';

function isRecord(value: unknown): value is UnknownRecord {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** 只保留对象元素（过滤 null/undefined/标量），确保下游 row.xxx 不会在 null 上读取属性。 */
function records(value: unknown): UnknownRecord[] {
  return asArray(value).filter(isRecord);
}

/** 可选嵌套对象：不是对象时原样保留（undefined/null 不伪造成对象，避免改变「有无该数据」的分支判断）。 */
function mapRecord<T>(value: unknown, fn: (record: UnknownRecord) => T): T {
  return (isRecord(value) ? fn(value) : value) as T;
}

function numberArray(value: unknown): number[] {
  return asArray(value).filter((item): item is number => typeof item === 'number' && Number.isFinite(item));
}

/** 文本标量：非 string 视为缺失（回落 fallback），避免下游直接 .toLowerCase/.trim/.slice 抛错。 */
function textScalar(value: unknown, fallback: string | null = null): string | null {
  return typeof value === 'string' ? value : fallback;
}

/** 计数/度量标量：非有限 number 回落 fallback（不把字符串数字静默当数值，也不臆造其它值）。 */
function numberScalar(value: unknown, fallback = 0): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

/** 可选数值：非法类型回落 undefined，让「有值才显示」的分支保持关闭而不是显示 0。 */
function optionalNumber(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

/** 时间桶标签：字符串原样；有限数字转文本；对象/数组等回落空串（避免对象进入 ECharts 轴数据）。 */
function bucketText(value: unknown): string {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  return '';
}

/**
 * 只收口「实际存在」的字段：缺失字段保持缺失，继续遵守既有契约「保留合法对象并透传其它字段」
 * （不补造默认字段，避免最小对象被扩成另一份形状）。
 */
function coercePresent(record: UnknownRecord, coercers: Record<string, (value: unknown) => unknown>): UnknownRecord {
  const out = { ...record };
  for (const [key, coerce] of Object.entries(coercers)) {
    if (key in out) out[key] = coerce(out[key]);
  }
  return out;
}

// ---------- 通用分页 ----------

/**
 * 分页响应归一：items 必为对象数组；total/page/page_size/pages 缺失时按 items 推导，避免分页控件 .length / 算术崩溃。
 * 其它字段（[extra]）原样透传。
 */
export function normalizePage<T = UnknownRecord>(raw: unknown): Page<T> {
  const r = asRecord(raw);
  const items = records(r.items) as unknown as T[];
  const page = Math.max(1, asNumber(r.page, 1));
  const pageSize = Math.max(0, asNumber(r.page_size, items.length));
  const total = Math.max(0, asNumber(r.total, items.length));
  const pages = Math.max(1, asNumber(r.pages, pageSize > 0 ? Math.ceil(total / pageSize) : 1));
  return { ...(r as unknown as Page<T>), items, total, page, page_size: pageSize, pages };
}

// ---------- 态势大屏 /dashboards/* ----------

export function normalizeOverview(raw: unknown): OverviewResponse {
  const r = asRecord(raw);
  const health = asRecord(r.health);
  return {
    ...(r as unknown as OverviewResponse),
    kpi: asRecord(r.kpi) as unknown as OverviewResponse['kpi'],
    // 元素内的标量字段同样要收口：容器已过滤 null，但 severity/title/alert_type 若是数字/对象/数组，
    // 渲染层的 .toLowerCase()/.slice()/React child 仍会让整页进入错误边界（fuzz 实测崩溃面）。
    trends: records(r.trends).map((t) => ({
      ...coercePresent(t, { bucket: bucketText, alerts: numberScalar, incidents: numberScalar }),
    })) as unknown as OverviewResponse['trends'],
    severity_distribution: records(r.severity_distribution).map((s) => ({
      ...coercePresent(s, { severity: (v) => textScalar(v, 'info') ?? 'info', count: numberScalar }),
    })) as unknown as OverviewResponse['severity_distribution'],
    top_sources: records(r.top_sources).map((s) => ({
      ...coercePresent(s, { source: (v) => textScalar(v, '') ?? '', count: numberScalar }),
    })) as unknown as OverviewResponse['top_sources'],
    top_alert_types: records(r.top_alert_types).map((t) => ({
      ...coercePresent(t, { alert_type: (v) => textScalar(v, '') ?? '', count: numberScalar, engine: textScalar }),
    })) as unknown as OverviewResponse['top_alert_types'],
    recent_alerts: records(r.recent_alerts).map((a) => ({
      ...coercePresent(a, {
        id: numberScalar,
        alert_uid: (v) => textScalar(v, '') ?? '',
        title: (v) => textScalar(v, '') ?? '',
        severity: (v) => textScalar(v, 'info') ?? 'info',
        status: (v) => textScalar(v, '') ?? '',
        src_ip: textScalar,
        dst_ip: textScalar,
        created_at: textScalar,
        incident_id: optionalNumber,
        tags: asStringArray,
      }),
    })) as unknown as OverviewResponse['recent_alerts'],
    recent_incidents: records(r.recent_incidents).map((i) => ({
      ...coercePresent(i, {
        id: numberScalar,
        title: (v) => textScalar(v, '') ?? '',
        severity: (v) => textScalar(v, 'info') ?? 'info',
        status: (v) => textScalar(v, '') ?? '',
        priority: textScalar,
        attack_type: textScalar,
        attack_stage: textScalar,
        src_ip: textScalar,
        dst_ip: textScalar,
        risk_score: optionalNumber,
        alert_count: optionalNumber,
      }),
    })) as unknown as OverviewResponse['recent_incidents'],
    top_risky_assets: records(r.top_risky_assets).map((a) => ({
      ...coercePresent(a, {
        id: numberScalar,
        ip: (v) => textScalar(v, '') ?? '',
        hostname: textScalar,
        risk_score: optionalNumber,
        risk_level: textScalar,
        alert_count: numberScalar,
      }),
    })) as unknown as OverviewResponse['top_risky_assets'],
    health: { ...health, components: asRecord(health.components) } as unknown as OverviewResponse['health'],
  };
}

export function normalizeTraffic(raw: unknown): TrafficResponse {
  const r = asRecord(raw);
  const keys = [
    'timeline', 'protocol_distribution', 'app_protocol_distribution', 'direction_distribution',
    'top_conversations', 'top_assets', 'top_ports',
  ] as const;
  const out: UnknownRecord = { ...r, kpi: asRecord(r.kpi) };
  for (const key of keys) out[key] = records(r[key]);
  // 图表直接消费这些数值做算术（bytes*8/bucketSec）或渲染坐标；非有限数值会让整条曲线变 NaN。
  out.timeline = (out.timeline as UnknownRecord[]).map((p) =>
    coercePresent(p, { bucket: bucketText, bytes: numberScalar, packets: numberScalar, flows: numberScalar }),
  );
  out.protocol_distribution = (out.protocol_distribution as UnknownRecord[]).map((p) =>
    coercePresent(p, { protocol: (v) => textScalar(v, '') ?? '', bytes: numberScalar, flows: numberScalar }),
  );
  out.app_protocol_distribution = (out.app_protocol_distribution as UnknownRecord[]).map((p) =>
    coercePresent(p, { app_protocol: (v) => textScalar(v, '') ?? '', flows: numberScalar }),
  );
  out.direction_distribution = (out.direction_distribution as UnknownRecord[]).map((p) =>
    coercePresent(p, { direction: (v) => textScalar(v, '') ?? '', bytes: numberScalar, flows: numberScalar }),
  );
  out.top_conversations = (out.top_conversations as UnknownRecord[]).map((p) =>
    coercePresent(p, {
      src_ip: (v) => textScalar(v, '') ?? '',
      dst_ip: (v) => textScalar(v, '') ?? '',
      dst_port: optionalNumber,
      app_protocol: textScalar,
      bytes: numberScalar,
      packets: numberScalar,
      flows: numberScalar,
    }),
  );
  out.top_assets = (out.top_assets as UnknownRecord[]).map((p) =>
    coercePresent(p, {
      asset_id: numberScalar,
      ip: (v) => textScalar(v, '') ?? '',
      hostname: textScalar,
      bytes_out: numberScalar,
      bytes_in: numberScalar,
      flows: numberScalar,
    }),
  );
  out.top_ports = (out.top_ports as UnknownRecord[]).map((p) => coercePresent(p, { port: numberScalar, flows: numberScalar }));
  return out as unknown as TrafficResponse;
}

export function normalizeThreats(raw: unknown): ThreatsResponse {
  const r = asRecord(raw);
  const keys = [
    'timeline', 'severity_distribution', 'source_distribution', 'engine_distribution', 'attack_type_top',
    'mitre_distribution', 'kill_chain_distribution', 'top_attackers', 'top_targets', 'recent_alerts', 'recent_incidents',
  ] as const;
  const out: UnknownRecord = { ...r, kpi: asRecord(r.kpi) };
  for (const key of keys) out[key] = records(r[key]);
  return out as unknown as ThreatsResponse;
}

export function normalizeTopology(raw: unknown): TopologyResponse {
  const r = asRecord(raw);
  return {
    ...(r as unknown as TopologyResponse),
    nodes: records(r.nodes) as unknown as TopologyResponse['nodes'],
    edges: records(r.edges) as unknown as TopologyResponse['edges'],
    meta: asRecord(r.meta) as unknown as TopologyResponse['meta'],
  };
}

export function normalizeGeo(raw: unknown): GeoResponse {
  const r = asRecord(raw);
  const points = records(r.points).map((p) => ({
    ...p,
    top_attack_types: asStringArray(p.top_attack_types),
  })) as unknown as GeoPoint[];
  return {
    ...(r as unknown as GeoResponse),
    points,
    arcs: records(r.arcs) as unknown as GeoResponse['arcs'],
    countries: records(r.countries) as unknown as GeoResponse['countries'],
  };
}

/** 大屏聚合里的攻击链（链形结构 + 可选 nodes/edges 详情）；nodes/edges 缺失时不强造详情，存在时归一为数组。 */
function normalizeDashboardChain(record: UnknownRecord): UnknownRecord {
  const out: UnknownRecord = {
    ...record,
    phases: records(record.phases),
    raw_phases: asStringArray(record.raw_phases),
  };
  if ('nodes' in record) out.nodes = records(record.nodes);
  if ('edges' in record) out.edges = records(record.edges);
  return out;
}

export function normalizeAttackChains(raw: unknown): AttackChainsResponse {
  const r = asRecord(raw);
  return {
    ...(r as unknown as AttackChainsResponse),
    chains: records(r.chains).map(normalizeDashboardChain) as unknown as DashboardChain[],
  };
}

export function normalizeRealtimeStatus(raw: unknown): RealtimeStatusResponse {
  const r = asRecord(raw);
  const capture = r.capture;
  return {
    ...(r as unknown as RealtimeStatusResponse),
    degraded_reasons: asStringArray(r.degraded_reasons),
    capture: isRecord(capture)
      ? ({
          ...capture,
          degraded_reasons: asStringArray(capture.degraded_reasons),
          live_tasks: asArray(capture.live_tasks),
        } as unknown as RealtimeStatusCapture)
      : (capture as RealtimeStatusCapture | null | undefined),
  };
}

// ---------- 告警 ----------

export function normalizeAlertRecord(raw: unknown): AlertRecord {
  const r = asRecord(raw);
  return { ...(r as unknown as AlertRecord), tags: asStringArray(r.tags) };
}

export function normalizeAlertPage(raw: unknown): Page<AlertRecord> {
  const page = normalizePage<AlertRecord>(raw);
  return { ...page, items: page.items.map(normalizeAlertRecord) };
}

export function normalizeAlertStats(raw: unknown): AlertStats {
  const r = asRecord(raw);
  return {
    ...(r as unknown as AlertStats),
    timeline: records(r.timeline) as unknown as AlertStats['timeline'],
  };
}

// ---------- 事件 ----------

export function normalizeAttackChain(raw: unknown): AttackChain {
  const r = asRecord(raw);
  return { ...(r as unknown as AttackChain), phases: asStringArray(r.phases) };
}

export function normalizeIncidentRecord(raw: unknown): IncidentRecord {
  const r = asRecord(raw);
  return {
    ...(r as unknown as IncidentRecord),
    kill_chain_phases: asStringArray(r.kill_chain_phases),
    mitre_tactics: asStringArray(r.mitre_tactics),
    affected_asset_ids: numberArray(r.affected_asset_ids),
    alert_ids: numberArray(r.alert_ids),
    tags: asStringArray(r.tags),
    latest_attack_chain: mapRecord(r.latest_attack_chain, normalizeAttackChain),
  };
}

export function normalizeIncidentPage(raw: unknown): Page<IncidentRecord> {
  const page = normalizePage<IncidentRecord>(raw);
  return { ...page, items: page.items.map(normalizeIncidentRecord) };
}

export function normalizeIncidentTimeline(raw: unknown): IncidentTimelineResponse {
  const r = asRecord(raw);
  return {
    ...(r as unknown as IncidentTimelineResponse),
    items: records(r.items) as unknown as IncidentTimelineItem[],
  };
}

export function normalizeIncidentComments(raw: unknown): { items: IncidentComment[]; total?: number } {
  const r = asRecord(raw);
  return { ...(r as { items: IncidentComment[]; total?: number }), items: records(r.items) as unknown as IncidentComment[] };
}

export function normalizeIncidentAlerts(raw: unknown): IncidentAlertsResponse {
  const r = asRecord(raw);
  return {
    ...(r as unknown as IncidentAlertsResponse),
    items: records(r.items).map(normalizeAlertRecord) as unknown as IncidentAlertsResponse['items'],
  };
}

export function normalizeAttackChainResponse(raw: unknown): AttackChainResponse {
  const r = asRecord(raw);
  return {
    ...(r as unknown as AttackChainResponse),
    chain: mapRecord(r.chain, normalizeAttackChain),
    nodes: records(r.nodes) as unknown as AttackChainResponse['nodes'],
    edges: records(r.edges) as unknown as AttackChainResponse['edges'],
  };
}

// ---------- 资产 ----------

export function normalizeAssetRecord(raw: unknown): AssetRecord {
  const r = asRecord(raw);
  return {
    ...(r as unknown as AssetRecord),
    tags: asStringArray(r.tags),
    discovery_sources: asStringArray(r.discovery_sources),
    services: records(r.services) as unknown as AssetRecord['services'],
  };
}

export function normalizeAssetPage(raw: unknown): Page<AssetRecord> {
  const page = normalizePage<AssetRecord>(raw);
  return { ...page, items: page.items.map(normalizeAssetRecord) };
}

export function normalizeAssetStats(raw: unknown): AssetStats {
  const r = asRecord(raw);
  return {
    ...(r as unknown as AssetStats),
    by_device_type: records(r.by_device_type) as unknown as AssetStats['by_device_type'],
    top_risky: records(r.top_risky).map(normalizeAssetRecord) as unknown as AssetStats['top_risky'],
  };
}

export function normalizeAssetProfile(raw: unknown): AssetProfile {
  const r = asRecord(raw);
  const out: AssetProfile = {
    ...(r as unknown as AssetProfile),
    asset: mapRecord(r.asset, normalizeAssetRecord),
    files: records(r.files),
    iocs: records(r.iocs),
    timeline: records(r.timeline) as unknown as AssetProfile['timeline'],
  };
  if (isRecord(r.risk)) out.risk = { ...r.risk, factors: records(r.risk.factors) } as unknown as AssetProfile['risk'];
  if (isRecord(r.alerts)) out.alerts = { ...r.alerts, recent: records(r.alerts.recent).map(normalizeAlertRecord) } as unknown as AssetProfile['alerts'];
  if (isRecord(r.incidents)) out.incidents = { ...r.incidents, recent: records(r.incidents.recent).map(normalizeIncidentRecord) } as unknown as AssetProfile['incidents'];
  if (isRecord(r.flows)) out.flows = { ...r.flows, top_peers: records(r.flows.top_peers), series: records(r.flows.series) } as unknown as AssetProfile['flows'];
  if (isRecord(r.logs)) out.logs = { ...r.logs, recent: records(r.logs.recent) } as unknown as AssetProfile['logs'];
  return out;
}

// ---------- 顶栏：告警中心 / 待播播报 ----------

export function normalizeBroadcastQueue(raw: unknown): BroadcastQueueResponse {
  const r = asRecord(raw);
  return {
    ...(r as unknown as BroadcastQueueResponse),
    items: records(r.items) as unknown as BroadcastOut[],
  };
}