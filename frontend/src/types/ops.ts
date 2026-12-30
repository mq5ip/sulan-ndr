// 运营控制台 A（t16）数据模型类型：检测中心 / 特征库 / 事件 / 资产 / 检索 / 情报 / 取证。
// 严格对齐 docs/API.md 与 backend/app/models 列定义（snake_case）。
import type { AlertOut } from '@/types/api';

// ---------- 通用 ----------
export interface ImportErrorItem {
  index?: number;
  line?: number;
  field?: string | null;
  message: string;
}

export interface BulkResult {
  updated?: number;
  affected?: number;
  missing_ids?: number[];
  errors?: { id: number; message: string }[];
  [extra: string]: unknown;
}

// ---------- 检测引擎 / IDS 规则 / AV 特征 ----------
export interface EngineInfo {
  name: string;
  display_name: string;
  category?: string;
  enabled: boolean;
  status?: string;
  description?: string;
  rules_count?: number | null;
  last_run_at?: string | null;
  notes?: string | null;
  [extra: string]: unknown;
}

export interface EngineListResponse {
  items: EngineInfo[];
  total?: number;
}

export interface IdsRule {
  id: number;
  sid: string;
  name: string;
  description?: string | null;
  category?: string | null;
  severity: string;
  enabled: boolean;
  action?: string;
  protocol: string;
  pattern_type: string;
  pattern: string;
  match?: Record<string, unknown> | null;
  cve?: string | null;
  mitre_tactic?: string | null;
  mitre_technique?: string | null;
  kill_chain_phase?: string | null;
  alert_type?: string | null;
  confidence?: number;
  tags?: string[] | null;
  references?: string[] | null;
  is_builtin?: boolean;
  source?: string | null;
  version?: string | number | null;
  created_by?: string | number | null;
  created_at?: string;
  updated_at?: string;
  [extra: string]: unknown;
}

export interface AvSignature {
  id: number;
  signature_id: string;
  name: string;
  description?: string | null;
  malware_family?: string | null;
  severity: string;
  enabled: boolean;
  match_type: string;
  pattern: string;
  pattern_encoding?: string | null;
  offset?: number | null;
  case_sensitive?: boolean;
  min_file_size?: number | null;
  max_file_size?: number | null;
  file_types?: string[] | null;
  alert_type?: string | null;
  confidence?: number;
  tags?: string[] | null;
  is_builtin?: boolean;
  source?: string | null;
  version?: string | number | null;
  created_by?: string | number | null;
  created_at?: string;
  updated_at?: string;
  [extra: string]: unknown;
}

export interface RuleImportResult {
  total?: number;
  created?: number;
  updated?: number;
  skipped?: number;
  failed?: number;
  errors?: ImportErrorItem[];
  dry_run?: boolean;
  [extra: string]: unknown;
}

export interface AppSignatureMatch {
  protocols?: string[];
  http_hosts?: string[];
  http_host_suffixes?: string[];
  http_user_agent_contains?: string[];
  http_server_contains?: string[];
  tls_sni?: string[];
  tls_sni_suffixes?: string[];
  tls_ja3?: string[];
  dns_domains?: string[];
  dns_suffixes?: string[];
  dst_ports?: number[];
  [extra: string]: unknown;
}

export interface AppSignature {
  id: number;
  app_id: string;
  name: string;
  description?: string | null;
  category: string;
  protocol: string;
  severity: string;
  enabled: boolean;
  confidence?: number;
  match: AppSignatureMatch;
  tags?: string[] | null;
  is_builtin?: boolean;
  source?: string | null;
  version?: string | number | null;
  created_by?: string | number | null;
  created_at?: string;
  updated_at?: string;
  [extra: string]: unknown;
}

export interface RuleExportResponse {
  items: Record<string, unknown>[];
  total?: number;
}

export interface DetectionSummary {
  ids_rules?: { total: number; enabled: number; builtin: number; custom: number };
  av_signatures?: { total: number; enabled: number; builtin: number; custom: number };
  app_signatures?: { total: number; enabled: number; builtin: number; custom: number };
  engines?: { total?: number; enabled?: number; items?: EngineInfo[] } | EngineInfo[];
  files?: {
    total: number;
    scanned?: number;
    malicious?: number;
    suspicious?: number;
    clean?: number;
    unknown?: number;
    unscanned?: number;
  };
  last_scan_at?: string | null;
  signature_version?: { ids?: string | null; av?: string | null; app?: string | null };
  [extra: string]: unknown;
}

export interface FileScanResult {
  file_id: number;
  filename?: string | null;
  sha256?: string | null;
  verdict?: string;
  av_verdict?: string | null;
  matched?: unknown[];
  alerts_created?: number;
  scanned_at?: string;
  [extra: string]: unknown;
}

export interface RescanRequest {
  scope: 'all' | 'unscanned' | 'since';
  since?: string;
  limit?: number;
  file_ids?: number[];
}

// ---------- 特征库升级中心 ----------
export interface SignatureKindState {
  version?: string | null;
  package_id?: number | null;
  rule_count?: number | null;
  activated_at?: string | null;
  [extra: string]: unknown;
}

export interface SignatureStatus {
  ids?: SignatureKindState;
  av?: SignatureKindState;
  app?: SignatureKindState;
  active_packages?: SignaturePackage[];
  sources?: UpgradeSource[];
  builtin?: { ips?: BuiltinSignatureState; av?: BuiltinSignatureState; app?: BuiltinSignatureState };
  auto_enabled?: boolean;
  interval_minutes?: number;
  next_check?: string | null;
  next_check_source_id?: number | null;
  last_check?: UpgradeLastCheck | null;
  last_source_check?: UpgradeLastSourceCheck | null;
  running_upgrade?: UpgradeRunning | null;
  source_count?: number;
  enabled_source_count?: number;
  auto_source_count?: number;
  builtin_source_count?: number;
  custom_source_count?: number;
  auto_upgrade?: {
    auto_enabled?: boolean;
    interval_minutes?: number;
    next_check?: string | null;
    next_check_source_id?: number | null;
    last_check?: UpgradeLastCheck | null;
    last_source_check?: UpgradeLastSourceCheck | null;
    running_upgrade?: UpgradeRunning | null;
    source_count?: number;
    enabled_source_count?: number;
    auto_source_count?: number;
    sources?: UpgradeSourceSchedule[];
  };
  source_templates?: UpgradeSourceTemplate[];
  [extra: string]: unknown;
}

export interface BuiltinSignatureState {
  kind: 'ips' | 'av' | string;
  source: 'builtin' | string;
  version?: string | null;
  rule_count?: number | null;
  checksum_sha256?: string | null;
  checksum?: string | null;
  active?: boolean;
  status: 'active' | 'superseded' | 'unavailable' | 'missing' | string;
  available?: boolean;
  installed?: boolean;
  package_id?: number | null;
  active_version?: string | null;
  active_source?: string | null;
  active_package_id?: number | null;
  description?: string | null;
  error?: string | null;
  [extra: string]: unknown;
}

export interface UpgradeLastCheck {
  history_id?: number | null;
  status?: string | null;
  action?: string | null;
  kind?: string | null;
  source_id?: number | null;
  from_version?: string | null;
  to_version?: string | null;
  message?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
  [extra: string]: unknown;
}

export interface UpgradeLastSourceCheck {
  source_id?: number | null;
  name?: string | null;
  last_checked_at?: string | null;
  last_status?: string | null;
  last_error?: string | null;
  [extra: string]: unknown;
}

export interface UpgradeRunning {
  history_id?: number | null;
  status?: string | null;
  kind?: string | null;
  source_id?: number | null;
  started_at?: string | null;
  [extra: string]: unknown;
}

export interface UpgradeSourceSchedule {
  source_id?: number | null;
  name?: string | null;
  kind?: string | null;
  enabled?: boolean;
  auto_update?: boolean;
  interval_minutes?: number | null;
  last_checked_at?: string | null;
  last_status?: string | null;
  last_error?: string | null;
  next_check?: string | null;
  due?: boolean;
  [extra: string]: unknown;
}

export interface UpgradeSourceTemplate {
  key: string;
  name: string;
  kind: string;
  url?: string | null;
  mirror_url?: string | null;
  requires_url?: boolean;
  default_enabled?: boolean;
  description?: string | null;
  [extra: string]: unknown;
}

export interface UpgradeSummary {
  ok: boolean;
  status: 'ready' | 'no_sources' | 'running' | string;
  can_upgrade: boolean;
  reason?: string | null;
  message?: string | null;
  auto_enabled?: boolean;
  interval_minutes?: number;
  next_check?: string | null;
  next_check_source_id?: number | null;
  last_check?: UpgradeLastCheck | null;
  last_source_check?: UpgradeLastSourceCheck | null;
  running_upgrade?: UpgradeRunning | null;
  source_count?: number;
  enabled_source_count?: number;
  auto_source_count?: number;
  sources?: UpgradeSourceSchedule[];
  builtin?: { ips?: BuiltinSignatureState; av?: BuiltinSignatureState; app?: BuiltinSignatureState };
  source_templates?: UpgradeSourceTemplate[];
  [extra: string]: unknown;
}

export interface UpgradeCheckSourceResult {
  source_id?: number;
  name?: string;
  enabled?: boolean;
  ok: boolean;
  status?: string;
  http_status?: number | null;
  latency_ms?: number | null;
  message?: string;
  kind?: string;
  checked_at?: string;
  [extra: string]: unknown;
}

export interface UpgradeCheckResponse {
  ok: boolean;
  status: 'ok' | 'partial' | 'failed' | 'no_sources' | string;
  reason?: string | null;
  message?: string | null;
  source_count?: number;
  checked_at?: string | null;
  sources?: UpgradeCheckSourceResult[];
  [extra: string]: unknown;
}

export interface BuiltinRestoreResponse {
  kind: string;
  package?: SignaturePackage;
  ids_version?: string | null;
  av_version?: string | null;
  app_version?: string | null;
  already_active?: boolean;
  builtin?: BuiltinSignatureState;
  [extra: string]: unknown;
}

export interface SignaturePackage {
  id: number;
  kind: 'ips' | 'av' | 'app' | string;
  version: string;
  checksum_sha256?: string | null;
  source?: string | null;
  rule_count?: number | null;
  status: 'active' | 'inactive' | string;
  notes?: string | null;
  imported_by?: string | number | null;
  activated_at?: string | null;
  created_at?: string;
  file_available?: boolean;
  manifest?: Record<string, unknown> | null;
  [extra: string]: unknown;
}

export interface UpgradeSource {
  id: number;
  name: string;
  kind: 'ips' | 'av' | 'app' | 'all' | string;
  url: string;
  mirror_url?: string | null;
  enabled: boolean;
  auto_update?: boolean;
  interval_minutes?: number | null;
  auth_type?: string | null;
  has_auth_token?: boolean;
  proxy?: string | null;
  verify_tls?: boolean;
  last_checked_at?: string | null;
  last_status?: string | null;
  last_error?: string | null;
  next_check?: string | null;
  due?: boolean;
  /** 内置升级源（后端播种、不可删除、仅可改启用/自动/间隔） */
  is_builtin?: boolean;
  builtin_key?: string | null;
  source_kind?: string | null;
  target_kind?: string | null;
  display_name?: string | null;
  adapter?: string | null;
  created_at?: string;
  updated_at?: string;
  [extra: string]: unknown;
}

export interface UpgradeSourceTestResult {
  ok: boolean;
  status?: string;
  http_status?: number | null;
  latency_ms?: number | null;
  message: string;
  kind?: string;
  checked_at?: string;
  [extra: string]: unknown;
}

export interface UpgradeRunResponse {
  history_id: number;
  status: string;
  kind?: string | null;
  source_id?: number | null;
  started_at?: string;
  [extra: string]: unknown;
}

export interface UpgradeHistoryItem {
  id: number;
  source_id?: number | null;
  kind?: string | null;
  action?: string | null;
  status: string;
  from_version?: string | null;
  to_version?: string | null;
  package_id?: number | null;
  checksum?: string | null;
  message?: string | null;
  triggered_by?: string | number | null;
  started_at?: string | null;
  finished_at?: string | null;
  created_at?: string;
  detail?: unknown;
  [extra: string]: unknown;
}

// ---------- 威胁情报 / IOC / 查询 / 情报源 / 沙箱 ----------
export interface IocRecord {
  id: number;
  ioc_type: string;
  value: string;
  normalized_value?: string | null;
  threat_type?: string | null;
  threat_level?: 'malicious' | 'suspicious' | 'benign' | 'unknown' | string;
  confidence?: number | null;
  source?: string | null;
  source_ref?: string | null;
  description?: string | null;
  tags?: string[] | null;
  tlp?: string | null;
  first_seen?: string | null;
  last_seen?: string | null;
  expires_at?: string | null;
  is_active?: boolean;
  hit_count?: number;
  last_hit_at?: string | null;
  created_by?: string | number | null;
  created_at?: string;
  updated_at?: string;
  [extra: string]: unknown;
}

export interface IocStats {
  total: number;
  active: number;
  expired: number;
  by_type?: Record<string, number>;
  by_level?: Record<string, number>;
  by_threat_type?: { threat_type: string; count: number }[];
  hits_total?: number;
  top_hit?: { id: number; ioc_type: string; value: string; threat_type?: string | null; hit_count: number; last_hit_at?: string | null }[];
  updated_at?: string;
}

export interface IntelLookupSource {
  provider: string;
  verdict?: string | null;
  score?: number | null;
  threat_type?: string | null;
  description?: string | null;
  tags?: string[] | null;
  last_seen?: string | null;
  cached?: boolean;
  error?: string | null;
  latency_ms?: number | null;
  [extra: string]: unknown;
}

export interface IntelLookupResult {
  indicator: string;
  indicator_type?: string;
  verdict: 'malicious' | 'suspicious' | 'benign' | 'unknown' | string;
  score?: number | null;
  sources?: IntelLookupSource[];
  local?: {
    matched: boolean;
    ioc_id?: number | null;
    threat_type?: string | null;
    threat_level?: string | null;
    hit_count?: number | null;
  };
  degraded?: boolean;
  notes?: string[];
  duration_ms?: number;
  query_id?: number | null;
  [extra: string]: unknown;
}

export interface IntelQueryRecord {
  id: number;
  provider: string;
  indicator: string;
  indicator_type?: string | null;
  user_id?: string | number | null;
  status: string;
  request_id?: string | null;
  error?: string | null;
  duration_ms?: number | null;
  created_at?: string;
  [extra: string]: unknown;
}

export interface IntelProvider {
  id: number;
  name: string;
  provider: 'threatbook' | 'otx' | 'abuse_ch' | 'generic' | string;
  enabled: boolean;
  has_api_key?: boolean;
  base_url?: string | null;
  timeout_seconds?: number | null;
  rate_limit_per_minute?: number | null;
  cache_ttl_seconds?: number | null;
  config?: Record<string, unknown> | null;
  last_checked_at?: string | null;
  last_status?: string | null;
  last_error?: string | null;
  created_at?: string;
  updated_at?: string;
  [extra: string]: unknown;
}

export interface ProviderTestResult {
  ok: boolean;
  status?: string;
  message: string;
  latency_ms?: number | null;
  checked_at?: string;
  [extra: string]: unknown;
}

export interface SandboxSubmission {
  id: number;
  submission_uid?: string;
  file_id?: number | null;
  filename?: string | null;
  sha256?: string | null;
  md5?: string | null;
  file_size?: number | null;
  status?: string;
  verdict?: 'malicious' | 'suspicious' | 'clean' | 'unknown' | string | null;
  score?: number | null;
  threat_family?: string | null;
  engine?: string | null;
  is_simulated?: boolean;
  report?: SandboxReport | null;
  timeline?: { time?: string; event?: string; title?: string; description?: string; [extra: string]: unknown }[] | null;
  network_indicators?: { ips?: string[]; domains?: string[]; urls?: string[] } | null;
  submitted_by?: string | number | null;
  created_at?: string;
  completed_at?: string | null;
  cached?: boolean;
  [extra: string]: unknown;
}

export interface SandboxReport {
  summary?: string;
  engine?: string;
  is_simulated?: boolean;
  static_analysis?: {
    file_type?: string;
    entropy?: number;
    strings_count?: number;
    suspicious_strings?: string[];
    embedded_iocs?: { ips?: string[]; domains?: string[]; urls?: string[]; hashes?: string[] };
    pe_info?: Record<string, unknown> | null;
    elf_info?: Record<string, unknown> | null;
    heuristics_hits?: string[];
    av_matches?: unknown[];
    [extra: string]: unknown;
  };
  limitations?: string;
  [extra: string]: unknown;
}

// ---------- 告警 / 事件 ----------
export interface AlertRecord extends AlertOut {
  rule_id?: number | string | null;
  rule_sid?: string | null;
  rule_name?: string | null;
  av_signature_id?: number | string | null;
  flow_id?: number | null;
  dns_record_id?: number | null;
  tls_session_id?: number | null;
  file_id?: number | null;
  pcap_file_id?: number | null;
  ioc_id?: number | null;
  probe_id?: number | null;
  dedup_key?: string | null;
  evidence?: Record<string, unknown> | unknown[] | string | null;
  tags?: string[] | null;
  false_positive?: boolean;
  acknowledged_by?: string | number | null;
  acknowledged_at?: string | null;
  resolved_by?: string | number | null;
  resolved_at?: string | null;
  assignee_id?: string | number | null;
  note?: string | null;
}

export interface AlertStats {
  total: number;
  by_severity?: Record<string, number>;
  by_status?: Record<string, number>;
  by_source?: Record<string, number> | { source: string; count: number }[];
  by_engine?: Record<string, number> | { engine: string; count: number }[];
  open?: number;
  unassigned?: number;
  escalated?: number;
  false_positive?: number;
  new_24h?: number;
  resolved_24h?: number;
  mttr_seconds?: number | null;
  timeline?: { time: string; count?: number; [extra: string]: unknown }[];
  [extra: string]: unknown;
}

export interface AlertPatch {
  status?: string;
  assignee_id?: number | string | null;
  severity?: string;
  note?: string | null;
  false_positive?: boolean;
  tags?: string[];
}

export interface AlertBulkUpdate {
  ids: number[];
  status?: string;
  assignee_id?: number | string | null;
  false_positive?: boolean;
  note?: string | null;
}

export interface AlertEscalateResponse {
  alert: AlertRecord;
  incident: IncidentRecord;
  incident_created?: boolean;
  [extra: string]: unknown;
}

export interface AttackChainNode {
  id?: number;
  chain_id?: number;
  node_key: string;
  phase: string;
  label: string;
  kind?: string | null;
  ref_type?: string | null;
  ref_id?: number | null;
  timestamp?: string | null;
  confidence?: number | null;
  is_inferred?: boolean;
  mitre_tactic?: string | null;
  mitre_technique?: string | null;
  evidence?: Record<string, unknown> | null;
  order_index?: number | null;
  [extra: string]: unknown;
}

export interface AttackChainEdge {
  id?: number;
  chain_id?: number;
  src_node_key: string;
  dst_node_key: string;
  label?: string | null;
  relation?: string | null;
  confidence?: number | null;
  evidence?: Record<string, unknown> | null;
  [extra: string]: unknown;
}

export interface AttackChain {
  id: number;
  chain_uid?: string;
  incident_id?: number;
  title?: string | null;
  summary?: string | null;
  algorithm?: string | null;
  confidence?: number | null;
  phases?: string[] | null;
  generated_at?: string | null;
  window_start?: string | null;
  window_end?: string | null;
  node_count?: number | null;
  edge_count?: number | null;
  extra?: Record<string, unknown> | null;
  created_at?: string;
  updated_at?: string;
  [extra: string]: unknown;
}

export interface AttackChainResponse {
  chain: AttackChain | null;
  nodes: AttackChainNode[];
  edges: AttackChainEdge[];
}

export interface IncidentRecord {
  id: number;
  incident_uid: string;
  title: string;
  summary?: string | null;
  severity: string;
  status: 'open' | 'investigating' | 'contained' | 'resolved' | 'closed' | string;
  priority?: 'critical' | 'high' | 'medium' | 'low' | string | null;
  risk_score?: number | null;
  confidence?: number | null;
  attack_type?: string | null;
  attack_stage?: string | null;
  kill_chain_phases?: string[] | null;
  mitre_tactics?: string[] | null;
  src_ip?: string | null;
  dst_ip?: string | null;
  affected_asset_ids?: number[] | null;
  alert_count?: number;
  first_seen?: string | null;
  last_seen?: string | null;
  assignee_id?: string | number | null;
  created_by?: string | number | null;
  resolved_at?: string | null;
  closed_at?: string | null;
  tags?: string[] | null;
  extra?: Record<string, unknown> | null;
  alert_ids?: number[] | null;
  latest_attack_chain?: AttackChain | null;
  comments_count?: number | null;
  created_at?: string;
  updated_at?: string;
  [extra: string]: unknown;
}

export interface IncidentCreatePayload {
  title: string;
  summary?: string;
  severity: string;
  priority?: string;
  attack_type?: string;
  attack_stage?: string;
  status?: string;
  src_ip?: string;
  dst_ip?: string;
  affected_asset_ids?: number[];
  alert_ids?: number[];
  tags?: string[];
  assignee_id?: number | string;
  extra?: Record<string, unknown>;
}

export interface IncidentPatchPayload {
  title?: string;
  summary?: string | null;
  severity?: string;
  priority?: string;
  status?: string;
  attack_type?: string | null;
  attack_stage?: string | null;
  src_ip?: string | null;
  dst_ip?: string | null;
  assignee_id?: number | string | null;
  tags?: string[];
  extra?: Record<string, unknown>;
}

export interface IncidentTimelineItem {
  id: number;
  incident_id?: number;
  event_time?: string;
  event_type?: string;
  title?: string;
  description?: string | null;
  actor?: string | number | null;
  ref_type?: string | null;
  ref_id?: number | null;
  detail?: Record<string, unknown> | string | null;
  created_at?: string;
  [extra: string]: unknown;
}

export interface IncidentTimelineResponse {
  items: IncidentTimelineItem[];
  total?: number;
  truncated?: boolean;
}

export interface IncidentComment {
  id: number;
  incident_id?: number;
  user_id?: string | number | null;
  author?: string | null;
  content: string;
  created_at?: string;
  [extra: string]: unknown;
}

export interface IncidentAlertsResponse {
  items: AlertRecord[];
  total: number;
}

export interface LinkAlertsResult {
  linked?: number;
  skipped?: number;
  alerts?: AlertRecord[];
  [extra: string]: unknown;
}

// ---------- 资产 ----------
export interface AssetService {
  port?: number;
  protocol?: string;
  service?: string;
  name?: string;
  product?: string | null;
  version?: string | null;
  first_seen?: string | null;
  last_seen?: string | null;
  [extra: string]: unknown;
}

export interface AssetRecord {
  id: number;
  ip: string;
  mac?: string | null;
  hostname?: string | null;
  os_guess?: string | null;
  device_type?: string;
  vendor?: string | null;
  model?: string | null;
  importance?: 'critical' | 'high' | 'medium' | 'low' | string;
  owner?: string | null;
  department?: string | null;
  group_name?: string | null;
  tags?: string[] | null;
  is_internal?: boolean;
  status?: 'discovered' | 'confirmed' | 'ignored' | 'merged' | string;
  discovery_sources?: string[] | null;
  services?: AssetService[] | null;
  risk_score?: number | null;
  risk_level?: string | null;
  last_alert_at?: string | null;
  alert_count?: number;
  incident_count?: number;
  merged_into_id?: number | null;
  notes?: string | null;
  extra?: Record<string, unknown> | null;
  first_seen?: string | null;
  last_seen?: string | null;
  created_at?: string;
  updated_at?: string;
  [extra: string]: unknown;
}

export interface AssetSubnetBatchResult {
  cidr?: string;
  host_count?: number;
  created_count?: number;
  skipped_existing?: number;
  skipped_ips?: string[] | null;
  created?: AssetRecord[] | null;
  created_truncated?: boolean;
  [extra: string]: unknown;
}

export interface AssetProfile {
  asset: AssetRecord;
  risk?: {
    risk_score?: number | null;
    risk_level?: string | null;
    factors?: { factor: string; weight?: number; detail?: string; [extra: string]: unknown }[];
  };
  alerts?: { total: number; open?: number; by_severity?: Record<string, number>; recent?: AlertRecord[] };
  incidents?: { total: number; recent?: IncidentRecord[] };
  flows?: {
    total_24h?: number;
    bytes_in_24h?: number;
    bytes_out_24h?: number;
    top_peers?: { ip: string; bytes?: number; count?: number }[];
    series?: { time: string; bytes?: number; packets?: number; flows?: number }[];
  };
  logs?: { total_24h?: number; recent?: Record<string, unknown>[] };
  files?: Record<string, unknown>[];
  iocs?: Record<string, unknown>[];
  timeline?: { time: string; kind?: string; title: string; ref_type?: string | null; ref_id?: number | null }[];
  generated_at?: string;
  [extra: string]: unknown;
}

export interface AssetStats {
  total: number;
  by_status?: Record<string, number>;
  by_device_type?: { device_type: string; count: number }[];
  by_importance?: Record<string, number>;
  by_risk_level?: Record<string, number>;
  internal?: number;
  external?: number;
  new_24h?: number;
  top_risky?: AssetRecord[];
  discovered_candidates_pending?: number;
  [extra: string]: unknown;
}

export interface AssetImportResult {
  total?: number;
  created?: number;
  updated?: number;
  skipped?: number;
  failed?: number;
  errors?: ImportErrorItem[];
  dry_run?: boolean;
  [extra: string]: unknown;
}

export interface DiscoveryCandidate {
  id: number;
  ip?: string | null;
  mac?: string | null;
  hostname?: string | null;
  suggested_fields?: Record<string, unknown> | null;
  source?: string | null;
  status?: string;
  asset_id?: number | null;
  first_seen?: string | null;
  last_seen?: string | null;
  seen_count?: number;
  created_at?: string;
  [extra: string]: unknown;
}

export interface DiscoveryRunResult {
  scanned?: number;
  created?: number;
  updated?: number;
  sources?: string[];
  [extra: string]: unknown;
}

export interface ConfirmCandidateResult {
  candidate?: DiscoveryCandidate;
  asset?: AssetRecord;
  merged?: boolean;
  [extra: string]: unknown;
}

export interface AssetMergeResult {
  asset: AssetRecord;
  merged_ids: number[];
  updated?: number;
}

// ---------- 全流量检索与取证 ----------
export interface FlowSummary {
  id: number;
  flow_key?: string;
  src_ip?: string | null;
  src_port?: number | null;
  dst_ip?: string | null;
  dst_port?: number | null;
  src_mac?: string | null;
  dst_mac?: string | null;
  protocol?: string | null;
  app_protocol?: string | null;
  direction?: string | null;
  start_time?: string | null;
  end_time?: string | null;
  duration_ms?: number | null;
  packets_total?: number | null;
  bytes_total?: number | null;
  src_asset_id?: number | null;
  dst_asset_id?: number | null;
  src_country?: string | null;
  dst_country?: string | null;
  risk_score?: number | null;
  alert_count?: number | null;
  http?: Record<string, unknown> | null;
  metadata?: Record<string, unknown> | null;
  [extra: string]: unknown;
}

export interface FlowDetail extends FlowSummary {
  flow_key: string;
  capture_task_id?: number | null;
  probe_id?: number | null;
  packets_fwd?: number | null;
  packets_rev?: number | null;
  bytes_fwd?: number | null;
  bytes_rev?: number | null;
  src_city?: string | null;
  dst_city?: string | null;
  tcp_state?: string | null;
  pcap_file_id?: number | null;
  created_at?: string;
  updated_at?: string;
}

export interface DnsRecordItem {
  id: number;
  flow_id?: number | null;
  query_time?: string | null;
  src_ip?: string | null;
  src_port?: number | null;
  dst_ip?: string | null;
  query_name?: string | null;
  query_type?: string | null;
  response_code?: string | null;
  answers?: unknown;
  ttl?: number | null;
  latency_ms?: number | null;
  threat_flags?: string[] | null;
  [extra: string]: unknown;
}

export interface TlsSessionItem {
  id: number;
  flow_id?: number | null;
  src_ip?: string | null;
  src_port?: number | null;
  dst_ip?: string | null;
  dst_port?: number | null;
  sni?: string | null;
  tls_version?: string | null;
  cipher_suite?: string | null;
  ja3?: string | null;
  ja3s?: string | null;
  alpn?: string | null;
  cert_subject?: string | null;
  cert_issuer?: string | null;
  cert_not_before?: string | null;
  cert_not_after?: string | null;
  cert_is_self_signed?: boolean;
  cert_is_expired?: boolean;
  risk_flags?: string[] | null;
  created_at?: string;
  [extra: string]: unknown;
}

export interface RecoveredFileItem {
  id: number;
  flow_id?: number | null;
  filename?: string | null;
  size_bytes?: number | null;
  md5?: string | null;
  sha1?: string | null;
  sha256?: string | null;
  mime_type?: string | null;
  file_type?: string | null;
  extension?: string | null;
  source_protocol?: string | null;
  direction?: string | null;
  source_url?: string | null;
  source_ip?: string | null;
  dest_ip?: string | null;
  quarantined?: boolean;
  av_verdict?: string | null;
  av_signature?: string | null;
  malware_family?: string | null;
  first_seen?: string | null;
  created_at?: string;
  [extra: string]: unknown;
}

export interface LogEntryItem {
  id: number;
  event_time?: string | null;
  log_type?: string | null;
  severity?: string | null;
  host?: string | null;
  user_name?: string | null;
  source_ip?: string | null;
  destination_ip?: string | null;
  action?: string | null;
  message?: string | null;
  raw?: string | null;
  source_id?: number | null;
  [extra: string]: unknown;
}

export type SearchScope = 'all' | 'flows' | 'dns' | 'tls' | 'files' | 'logs' | 'alerts' | 'iocs';

export interface SearchGroupResult<T = unknown> {
  total: number;
  items: T[];
  error?: string | null;
  /** true：total 为下界（结果超过计数上限或仅扫描最近 N 行的窗口被截断） */
  total_is_lower_bound?: boolean;
  /** 关键字窗口扫描实际覆盖的最近行数（仅窗口模式返回） */
  scanned_rows?: number | null;
  /** true：时间窗内行数超过关键字扫描上限，仅最近 N 行被检索 */
  window_truncated?: boolean;
}

export interface SearchAllResponse {
  scope: 'all';
  query?: string;
  start?: string;
  end?: string;
  total: number;
  total_is_lower_bound?: boolean;
  took_ms?: number;
  groups: {
    flows?: SearchGroupResult<FlowSummary>;
    dns?: SearchGroupResult<DnsRecordItem>;
    tls?: SearchGroupResult<TlsSessionItem>;
    files?: SearchGroupResult<RecoveredFileItem>;
    logs?: SearchGroupResult<LogEntryItem>;
    alerts?: SearchGroupResult<AlertRecord>;
    iocs?: SearchGroupResult<IocRecord>;
    [extra: string]: SearchGroupResult | undefined;
  };
  degraded?: boolean;
  [extra: string]: unknown;
}

export interface SearchSingleResponse<T = unknown> {
  scope: Exclude<SearchScope, 'all'>;
  query?: string;
  start?: string;
  end?: string;
  total: number;
  total_is_lower_bound?: boolean;
  scanned_rows?: number | null;
  window_truncated?: boolean;
  page: number;
  page_size: number;
  pages: number;
  took_ms?: number;
  items: T[];
  degraded?: boolean;
  [extra: string]: unknown;
}

export interface SavedSearch {
  id: number;
  name: string;
  description?: string | null;
  query: Record<string, unknown>;
  user_id?: string | number | null;
  owner_name?: string | null;
  is_shared?: boolean;
  created_at?: string;
  updated_at?: string;
  [extra: string]: unknown;
}

export interface SavedSearchListResponse {
  items: SavedSearch[];
  total: number;
}

export interface PcapExtractRequest {
  mode: 'flow' | 'alert' | 'incident' | 'window';
  ref_id?: number | string;
  start?: string;
  end?: string;
  bpf_filter?: string;
  name?: string;
  max_packets?: number;
}

export interface PcapExtractResult {
  pcap_file?: {
    id: number;
    filename: string;
    size_bytes?: number;
    packet_count?: number | null;
    sha256?: string | null;
    start_time?: string | null;
    end_time?: string | null;
    [extra: string]: unknown;
  };
  download_url?: string;
  notice?: string;
  [extra: string]: unknown;
}

export interface PcapFileItem {
  id: number;
  filename?: string | null;
  size_bytes?: number | null;
  packet_count?: number | null;
  sha256?: string | null;
  start_time?: string | null;
  end_time?: string | null;
  [extra: string]: unknown;
}

export interface UserOption {
  id: number | string;
  username: string;
  role?: string;
  [extra: string]: unknown;
}

export interface UserListResponse {
  items: UserOption[];
  total?: number;
}
// ---- IOC 情报订阅源（批量订阅入库，区别于 IntelProvider 按指标实时查询） ----
export type IocSourceKind = 'builtin' | 'custom';
export type IocSourceSyncStatus = 'never' | 'success' | 'failed';

export interface IocSourceSyncCounts {
  parsed?: number;
  created?: number;
  updated?: number;
  reactivated?: number;
  deactivated?: number;
  conflicts?: number;
  invalid_lines?: number;
  banned_lines?: number;
  comments?: number;
  duplicates?: number;
  error_code?: string;
  [extra: string]: unknown;
}

export interface IocSource {
  id: number;
  builtin_key?: string | null;
  name?: string | null;
  kind?: IocSourceKind | string;
  builtin?: boolean;
  url?: string | null;
  format?: string | null;
  enabled?: boolean;
  auto_sync?: boolean;
  interval_minutes?: number | null;
  threat_type?: string | null;
  threat_level?: string | null;
  confidence?: number | null;
  tlp?: string | null;
  tags?: string[] | null;
  description?: string | null;
  homepage?: string | null;
  license?: string | null;
  attribution?: string | null;
  parser_config?: Record<string, unknown> | null;
  last_sync_at?: string | null;
  last_sync_status?: IocSourceSyncStatus | string | null;
  last_sync_counts?: IocSourceSyncCounts | null;
  last_http_status?: number | null;
  last_error?: string | null;
  last_duration_ms?: number | null;
  next_due_at?: string | null;
  etag?: string | null;
  last_modified?: string | null;
  created_by?: number | null;
  created_at?: string | null;
  updated_at?: string | null;
  [extra: string]: unknown;
}

export interface IocSourceListResponse {
  items: IocSource[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
  auto_sync_enabled?: boolean;
}

export interface IocSourceTestResult {
  ok: boolean;
  status?: string;
  source_id?: number;
  name?: string;
  http_status?: number | null;
  bytes?: number | null;
  parsed?: number;
  invalid_lines?: number;
  banned_lines?: number;
  comments?: number;
  duplicates?: number;
  duration_ms?: number | null;
  checked_at?: string | null;
  message?: string | null;
  error_code?: string | null;
  details?: unknown;
  [extra: string]: unknown;
}

export interface IocSourceSyncResult {
  ok: boolean;
  status?: string;
  source_id?: number;
  name?: string;
  http_status?: number | null;
  not_modified?: boolean;
  bytes?: number | null;
  parsed?: number;
  created?: number;
  updated?: number;
  reactivated?: number;
  deactivated?: number;
  conflicts?: number;
  invalid_lines?: number;
  banned_lines?: number;
  comments?: number;
  duplicates?: number;
  duration_ms?: number | null;
  error_code?: string | null;
  error?: string | null;
  warning?: string | null;
  [extra: string]: unknown;
}

export interface IocSourceSyncAllItem {
  source_id: number;
  name?: string;
  ok: boolean;
  status?: string;
  http_status?: number | null;
  not_modified?: boolean;
  parsed?: number;
  created?: number;
  updated?: number;
  reactivated?: number;
  deactivated?: number;
  conflicts?: number;
  duration_ms?: number | null;
  error_code?: string | null;
  error?: string | null;
  [extra: string]: unknown;
}

export interface IocSourceSyncAllResult {
  results: IocSourceSyncAllItem[];
  total?: number;
  succeeded?: number;
  failed?: number;
  due_only?: boolean;
  duration_ms?: number | null;
  [extra: string]: unknown;
}
