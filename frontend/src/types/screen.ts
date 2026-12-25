// 态势大屏 API 类型（与 docs/API.md 的 /dashboards/* 契约对齐，snake_case）。
// 仅大屏专属结构；AlertOut / AttackChainNode / AttackChainEdge 等复用 @/types/ops 与 @/types/api。
import type { AlertOut, Severity } from '@/types/api';
import type { AttackChain, AttackChainEdge, AttackChainNode } from '@/types/ops';

export type ScreenWindow = 'realtime' | '5m' | '15m' | '30m' | '1h' | '6h' | '24h' | '7d' | '30d';

export const SCREEN_WINDOWS: { key: ScreenWindow; label: string; long: string }[] = [
  { key: 'realtime', label: '实时', long: '实时状态 · 最近60秒' },
  { key: '5m', label: '5M', long: '最近 5 分钟' },
  { key: '15m', label: '15M', long: '最近 15 分钟' },
  { key: '30m', label: '30M', long: '最近 30 分钟' },
  { key: '1h', label: '1H', long: '最近 1 小时' },
  { key: '6h', label: '6H', long: '最近 6 小时' },
  { key: '24h', label: '24H', long: '最近 24 小时' },
  { key: '7d', label: '7D', long: '最近 7 天' },
  { key: '30d', label: '30D', long: '最近 30 天' },
];

export interface DashboardMeta {
  window?: string;
  start?: string | null;
  end?: string | null;
  generated_at?: string | null;
  degraded?: boolean;
  /** 后端长快照命中但已超过有效期；由 dashboards/service.py 在响应顶层附带。 */
  snapshot_stale?: boolean;
  /** 后端测量到的快照年龄（毫秒），不是客户端请求耗时。 */
  snapshot_age_ms?: number | null;
  /** 后端尚无完整快照，当前返回占位数据并在后台重建。 */
  computing?: boolean;
  /** T60：window=realtime 时后端固定最近 60 秒，realtime=true；其他窗口为 false */
  realtime?: boolean;
  /** T60：实时窗口建议刷新间隔（毫秒，实时=3000，其他窗口=null） */
  refresh_after_ms?: number | null;
}

// ---------- GET /dashboards/realtime-status（T60 实时状态快照）----------
export interface RealtimeStatusCapture {
  status?: string | null;
  ready?: boolean | null;
  degraded_reasons?: string[];
  active_task?: { id?: number; name?: string | null; mode?: string | null; status?: string | null; interface?: string | null } | null;
  interface?: string | null;
  last_packet_at?: string | null;
  recent_packets?: number | null;
  receiving?: boolean | null;
  live_tasks?: unknown[];
  [extra: string]: unknown;
}

export interface RealtimeStatusResponse {
  generated_at?: string | null;
  refresh_after_ms?: number | null;
  status?: 'live' | 'degraded' | string;
  degraded_reasons?: string[];
  capture?: RealtimeStatusCapture | null;
  websocket?: { available?: boolean | null; connections?: number | null } | null;
  probes?: { online?: number | null; total?: number | null } | null;
  traffic?: {
    flows?: number | null;
    bytes?: number | null;
    packets?: number | null;
    bytes_per_second?: number | null;
    packets_per_second?: number | null;
    flows_per_minute?: number | null;
  } | null;
  threats?: {
    alerts_new?: number | null;
    alerts_critical_new?: number | null;
    alerts_high_new?: number | null;
    alerts_open_critical?: number | null;
    incidents_active?: number | null;
    incidents_new?: number | null;
  } | null;
  latest_alert_at?: string | null;
  latest_flow_at?: string | null;
}

export interface IncidentLite {
  id: number;
  incident_uid?: string;
  title: string;
  severity: string;
  status: string;
  priority?: string | null;
  risk_score?: number | null;
  attack_type?: string | null;
  attack_stage?: string | null;
  src_ip?: string | null;
  dst_ip?: string | null;
  alert_count?: number;
  first_seen?: string | null;
  last_seen?: string | null;
}

// ---------- GET /dashboards/overview ----------
export interface OverviewKpi {
  alerts_total: number;
  alerts_open: number;
  alerts_critical: number;
  alerts_high: number;
  incidents_active: number;
  incidents_new: number;
  flows_total: number;
  bytes_total: number;
  packets_total: number;
  assets_total: number;
  assets_at_risk: number;
  probes_online: number;
  probes_total: number;
  iocs_active: number;
  iocs_hits: number;
  files_malicious: number;
}

export interface TrendPoint {
  bucket: string;
  alerts: number;
  incidents: number;
}

export interface SourceCount {
  source: string;
  count: number;
}

export interface AlertTypeCount {
  alert_type: string;
  count: number;
  engine?: string | null;
}

export interface RiskyAsset {
  id: number;
  ip: string;
  hostname?: string | null;
  risk_score?: number | null;
  risk_level?: string | null;
  alert_count?: number;
}

export interface HealthState {
  status?: string;
  components?: Record<string, unknown>;
  [extra: string]: unknown;
}

export interface OverviewResponse extends DashboardMeta {
  kpi: OverviewKpi;
  trends: TrendPoint[];
  severity_distribution: { severity: Severity; count: number }[];
  top_sources: SourceCount[];
  top_alert_types: AlertTypeCount[];
  recent_alerts: AlertOut[];
  recent_incidents: IncidentLite[];
  top_risky_assets: RiskyAsset[];
  health: HealthState;
}

// ---------- GET /dashboards/traffic ----------
export interface TrafficKpi {
  flows: number;
  bytes: number;
  packets: number;
  avg_bytes_per_flow: number;
}

export interface TrafficTimelinePoint {
  bucket: string;
  bytes: number;
  packets: number;
  flows: number;
}

export interface TrafficResponse extends DashboardMeta {
  kpi: TrafficKpi;
  timeline: TrafficTimelinePoint[];
  protocol_distribution: { protocol: string; bytes: number; flows: number }[];
  app_protocol_distribution: { app_protocol: string; flows: number }[];
  direction_distribution: { direction: string; flows: number; bytes: number }[];
  top_conversations: { src_ip: string; dst_ip: string; dst_port?: number | null; app_protocol?: string | null; bytes: number; packets: number; flows: number }[];
  top_assets: { asset_id: number; ip: string; hostname?: string | null; bytes_out: number; bytes_in: number; flows: number }[];
  top_ports: { port: number; flows: number }[];
}

// ---------- GET /dashboards/threats ----------
export interface ThreatsKpi {
  alerts_total: number;
  alerts_open: number;
  alerts_critical: number;
  alerts_high: number;
  new_24h: number;
  false_positive_rate?: number | null;
  mttr_seconds?: number | null;
  active_incidents: number;
  ioc_hits: number;
}

export interface ThreatsResponse extends DashboardMeta {
  kpi: ThreatsKpi;
  timeline: { bucket: string; count: number; critical: number; high: number }[];
  severity_distribution: { severity: Severity; count: number }[];
  source_distribution: SourceCount[];
  engine_distribution: { engine: string; count: number }[];
  attack_type_top: { attack_type: string; count: number; severity?: string | null }[];
  mitre_distribution: { tactic: string; technique?: string | null; count: number }[];
  kill_chain_distribution: { phase: string; count: number }[];
  top_attackers: { ip: string; count: number; max_severity?: string | null }[];
  top_targets: { ip: string; asset_id?: number | null; count: number; hostname?: string | null; max_severity?: string | null }[];
  recent_alerts: AlertOut[];
  recent_incidents: IncidentLite[];
}

// ---------- GET /dashboards/topology ----------
export interface TopologyNode {
  id: string;
  kind: 'asset' | 'ip' | 'probe' | string;
  label: string;
  ip?: string | null;
  hostname?: string | null;
  device_type?: string | null;
  risk_score?: number | null;
  risk_level?: string | null;
  alert_count: number;
  status?: string | null;
  importance?: number | null;
  is_internal?: boolean;
  href?: string | null;
}

export interface TopologyEdge {
  source: string;
  target: string;
  bytes: number;
  packets: number;
  flows: number;
  protocol?: string | null;
  app_protocol?: string | null;
  alert_count: number;
  direction?: string | null;
  severity?: string | null;
}

export interface TopologyMeta {
  max_nodes?: number;
  truncated?: boolean;
  scope?: string;
  include_probes?: boolean;
  node_count?: number;
  edge_count?: number;
}

export interface TopologyResponse extends DashboardMeta {
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  meta: TopologyMeta;
}

// ---------- GET /dashboards/geo ----------
export type ThreatLevel = 'malicious' | 'suspicious' | 'normal' | string;

export interface GeoPoint {
  ip: string;
  country_code?: string | null;
  country_name?: string | null;
  city?: string | null;
  latitude?: number | null;
  longitude?: number | null;
  is_internal?: boolean;
  flows: number;
  bytes: number;
  alerts: number;
  threat_level?: ThreatLevel;
  asn?: string | null;
  as_org?: string | null;
  top_attack_types?: string[];
}

export interface GeoArc {
  src_ip: string;
  dst_ip: string;
  src_latitude?: number | null;
  src_longitude?: number | null;
  dst_latitude?: number | null;
  dst_longitude?: number | null;
  src_country?: string | null;
  dst_country?: string | null;
  bytes: number;
  flows: number;
  severity?: string | null;
  threat_level?: ThreatLevel;
  alert_count?: number;
  attack_types?: string[];
  alert_only?: boolean;
}

export interface GeoCountry {
  country_code?: string | null;
  country_name?: string | null;
  flows: number;
  bytes: number;
  alerts: number;
}

export type GeoSource = 'db' | 'demo_seed' | 'none' | string;

export interface GeoipDatasetInfo {
  available?: boolean;
  source?: 'builtin' | 'upgrade' | string | null;
  version?: string | null;
  record_count?: number | null;
  source_name?: string | null;
  updated_at?: string | null;
}

export interface GeoResponse extends DashboardMeta {
  points: GeoPoint[];
  arcs: GeoArc[];
  countries: GeoCountry[];
  internal_assets?: { with_location?: number; total?: number } | null;
  geo_source?: GeoSource;
  geoip?: GeoipDatasetInfo | null;
  has_traffic?: boolean;
  has_public_traffic?: boolean;
  public_ip_count?: number;
  unmatched_public?: number;
}

// ---------- GET /dashboards/attack-chains ----------
export interface DashboardChainPhase {
  phase: string;
  count: number;
  label?: string;
}

export interface DashboardChain extends DashboardMeta {
  id: number;
  chain_uid?: string;
  incident_id?: number;
  incident_uid?: string;
  incident_title?: string;
  title?: string | null;
  summary?: string | null;
  severity?: string;
  algorithm?: string | null;
  confidence?: number | null;
  phases: DashboardChainPhase[];
  raw_phases?: string[];
  node_count?: number;
  edge_count?: number;
  nodes?: AttackChainNode[];
  edges?: AttackChainEdge[];
}

export interface AttackChainsResponse extends DashboardMeta {
  chains: DashboardChain[];
  total: number;
}

// ---------- GET /incidents/{id}/attack-chain（与 /incidents/{id}/timeline）----------
/** 事件详情接口返回的链元数据（raw phase 字符串列表） */
export interface IncidentChainInfo extends AttackChain {
  incident_id?: number;
  incident_uid?: string;
  incident_title?: string;
  severity?: string;
  node_count?: number;
  edge_count?: number;
  raw_phases?: string[] | null;
}

export interface IncidentChainResponse {
  chain: IncidentChainInfo | null;
  nodes: AttackChainNode[];
  edges: AttackChainEdge[];
}

export interface IncidentTimelineEntry {
  id: number;
  incident_id?: number;
  event_time?: string | null;
  event_type?: string | null;
  title: string;
  description?: string | null;
  actor?: string | null;
  ref_type?: string | null;
  ref_id?: number | null;
  detail?: Record<string, unknown> | null;
  created_at: string;
}

export interface IncidentTimelineResponse {
  items: IncidentTimelineEntry[];
  total: number;
  truncated?: boolean;
}
