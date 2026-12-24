// 主机实时监控接口类型（GET /api/v1/system/host/metrics）

// ---------- GeoIP 数据集与联网升级（T34） ----------
export interface GeoipSource {
  id: number;
  name: string;
  url: string;
  format: 'auto' | 'csv' | 'json' | string;
  enabled: boolean;
  verify_tls: boolean;
  sha256?: string | null;
  is_default: boolean;
}

export interface GeoipBuiltinInfo {
  version: string;
  record_count: number;
  attribution: string;
  updated_at?: string | null;
}

export interface GeoipCurrentInfo {
  version: string;
  record_count: number;
  source: 'builtin' | 'upgrade' | string;
  source_id?: number | null;
  source_name?: string | null;
  updated_at?: string | null;
  is_builtin: boolean;
  previous_available: boolean;
}

export interface GeoipStatus {
  builtin: GeoipBuiltinInfo;
  current: GeoipCurrentInfo;
  auto_update_enabled: boolean;
  interval_minutes: number;
  last_check_at?: string | null;
  last_update_at?: string | null;
  last_status?: string | null;
  last_error?: string | null;
  sources: GeoipSource[];
}

export interface GeoipConfig {
  auto_update_enabled?: boolean;
  interval_minutes?: number;
  [extra: string]: unknown;
}

export interface GeoipSourceTestResult {
  ok: boolean;
  record_count: number;
  format: string | null;
  message: string;
}

export interface GeoipUpgradeResult {
  ok: boolean;
  updated: boolean;
  version: string;
  record_count: number;
  source_id?: number | null;
  message: string;
  duration_ms?: number | null;
}

export interface GeoipRollbackResult {
  ok: boolean;
  rolled_back: boolean;
  version: string;
  record_count: number;
  source_id?: number | null;
  source_name?: string | null;
  message: string;
  previous_available: boolean;
}

export interface HostInfo {
  hostname: string | null;
  boot_time: string | null;
  uptime_seconds: number | null;
  os: string | null;
  kernel: string | null;
  arch: string | null;
  cpu_model: string | null;
  cpu_count: number | null;
}

export interface HostCpuMetrics {
  percent: number | null;
  per_core: number[];
  load_avg: number[] | null;
  logical_cores: number | null;
}

export interface HostMemoryMetrics {
  total: number | null;
  used: number | null;
  available: number | null;
  percent: number | null;
  swap_total: number | null;
  swap_used: number | null;
  swap_percent: number | null;
}

export interface HostDiskUsage {
  device: string;
  mountpoint: string;
  fstype: string | null;
  total: number | null;
  used: number | null;
  free: number | null;
  percent: number | null;
}

export interface HostDiskIoMetrics {
  read_bytes_per_sec: number | null;
  write_bytes_per_sec: number | null;
  read_iops: number | null;
  write_iops: number | null;
  read_bytes_total: number | null;
  write_bytes_total: number | null;
}

export interface HostNetworkInterface {
  name: string;
  is_up: boolean;
  speed_mbps: number | null;
  bytes_sent_per_sec: number | null;
  bytes_recv_per_sec: number | null;
  packets_sent_per_sec: number | null;
  packets_recv_per_sec: number | null;
  err: number | null;
  drop: number | null;
  addresses: string[];
}

export interface HostNetworkMetrics {
  interfaces: HostNetworkInterface[];
  total_sent_per_sec: number | null;
  total_recv_per_sec: number | null;
}

export interface HostProcessInfo {
  pid: number;
  name: string;
  username: string | null;
  cpu_percent: number | null;
  memory_percent: number | null;
  rss_bytes: number | null;
}

export interface HostProcessMetrics {
  total: number | null;
  running: number | null;
  top: HostProcessInfo[];
  collected_at?: string | null;
  refreshing?: boolean;
}

export interface HostTemperatureSensor {
  chip: string | null;
  label: string | null;
  current_c: number | null;
  high_c: number | null;
  critical_c: number | null;
}

export interface HostFanSensor {
  chip: string | null;
  label: string | null;
  current_rpm: number | null;
}

export interface HostBatteryInfo {
  percent: number | null;
  power_plugged: boolean | null;
  secsleft_seconds: number | null;
}

export interface HostSensors {
  temperatures: HostTemperatureSensor[];
  fans: HostFanSensor[];
  battery: HostBatteryInfo | null;
}

export interface HostCapabilities {
  psutil_available: boolean;
  psutil_version: string | null;
  cpu: boolean;
  cpu_per_core: boolean;
  load_avg: boolean;
  memory: boolean;
  swap: boolean;
  disks: boolean;
  disk_io: boolean;
  network: boolean;
  network_speed: boolean;
  processes: boolean;
  process_username: boolean;
  sensors_temperature: boolean;
  sensors_fans: boolean;
  sensors_battery: boolean;
  rates_available: boolean;
}

export interface HostHistoryPoint {
  ts: string | null;
  cpu_percent: number | null;
  memory_percent: number | null;
  swap_percent?: number | null;
  net_sent_bps: number | null;
  net_recv_bps: number | null;
  disk_read_bps: number | null;
  disk_write_bps: number | null;
  load_1: number | null;
}

/** Swap 使用率采样点：后端 history 暂未包含 swap_percent，前端按本次会话实时累积并与 history 时间戳对齐 */
export interface HostSwapSample {
  ts: string | null;
  swap_percent: number | null;
}

export type HostMetricsWindow = 60 | 300 | 900;

export interface HostMetricsParams {
  window_seconds?: number;
  top_n?: number;
  include_processes?: boolean;
}

export interface HostMetricsResponse {
  collected_at: string | null;
  sample_interval_seconds: number | null;
  host: HostInfo;
  cpu: HostCpuMetrics;
  memory: HostMemoryMetrics;
  disks: HostDiskUsage[];
  disk_io: HostDiskIoMetrics;
  network: HostNetworkMetrics;
  processes: HostProcessMetrics;
  sensors: HostSensors;
  capabilities: HostCapabilities;
  degraded: boolean;
  limitations: string[];
  notes: string[];
  history: HostHistoryPoint[];
  window_seconds: number;
  top_n: number;
  include_processes: boolean;
}

// ---------------- 离线整机升级（系统内升级，T74 契约） ----------------

export interface OfflineUpgradeCurrent {
  version: string;
  build: string;
  edition?: string | null;
  arch?: string | null;
}

export interface OfflineUpgradePackage {
  filename: string;
  sha256: string;
  version: string;
  build: string;
  arch?: string | null;
  edition?: string | null;
}

export interface OfflineUpgradeLimits {
  max_zip_bytes: number;
  max_uncompressed_bytes: number;
  max_entries: number;
}

export interface OfflineUpgradeJobTarget {
  version: string;
  build: string;
  arch?: string | null;
  edition?: string | null;
}

export interface OfflineUpgradeJobCurrent {
  version: string;
  build: string;
}

export interface OfflineUpgradeJob {
  job_id: string;
  status: string;
  stage: string;
  progress: number;
  message: string;
  error: string | null;
  active: boolean;
  terminal: boolean;
  created_at: string | null;
  updated_at: string | null;
  finished_at: string | null;
  filename: string;
  zip_sha256: string;
  target: OfflineUpgradeJobTarget | null;
  current: OfflineUpgradeJobCurrent | null;
  backup_name: string | null;
  exit_code: number | null;
  log_tail?: string[] | null;
}

export interface OfflineUpgradeStatus {
  supported: boolean;
  reason: string | null;
  guidance: string | null;
  current: OfflineUpgradeCurrent;
  limits: OfflineUpgradeLimits;
  active_job: OfflineUpgradeJob | null;
  deployment?: string | null;
}

export interface OfflineUpgradeSubmitResponse {
  job_id: string;
  status: string;
  package: OfflineUpgradePackage;
  current: OfflineUpgradeCurrent;
}

export interface OfflineUpgradeJobList {
  items: OfflineUpgradeJob[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

// ---------------- 在线自动升级（Gitee Releases，t2 契约 §17.10） ----------------

export type OnlineUpgradeSignatureStatus = 'unchecked' | 'valid' | 'invalid' | 'unavailable' | string;

export interface OnlineUpgradeSource {
  url?: string | null;
  default?: boolean | null;
  override?: boolean | null;
  repository?: string | null;
  host?: string | null;
}

export interface OnlineUpgradeSignature {
  algorithm?: string | null;
  key_configured?: boolean | null;
  key_fingerprint?: string | null;
  status?: OnlineUpgradeSignatureStatus | null;
  message?: string | null;
  checked_at?: string | null;
}

export interface OnlineUpgradeLatestAsset {
  name?: string | null;
  arch?: string | null;
  sha256?: string | null;
  size?: number | null;
}

export interface OnlineUpgradeLatest {
  version?: string | null;
  build?: string | null;
  edition?: string | null;
  product?: string | null;
  tag?: string | null;
  assets?: OnlineUpgradeLatestAsset[] | null;
  asset?: OnlineUpgradeLatestAsset | null;
  /** 更新源若提供发布说明则透传展示（当前后端契约未保证该字段）。 */
  release_notes?: string | null;
  body?: string | null;
}

export interface OnlineUpgradeLimits {
  max_zip_bytes?: number | null;
  max_manifest_bytes?: number | null;
  max_assets?: number | null;
  max_redirects?: number | null;
}

export interface OnlineUpgradeCheckResult {
  ok: boolean;
  checked_at?: string | null;
  reason?: string | null;
  message?: string | null;
  current?: OfflineUpgradeCurrent | null;
  source?: OnlineUpgradeSource | null;
  signature?: OnlineUpgradeSignature | null;
  update_available?: boolean | null;
  latest?: OnlineUpgradeLatest | null;
}

export interface OnlineUpgradeStatus {
  available: boolean;
  reason?: string | null;
  guidance?: string | null;
  current?: OfflineUpgradeCurrent | null;
  source?: OnlineUpgradeSource | null;
  signature?: OnlineUpgradeSignature | null;
  update_available?: boolean | null;
  latest?: OnlineUpgradeLatest | null;
  last_check?: OnlineUpgradeCheckResult | null;
  active_job?: OfflineUpgradeJob | null;
  limits?: OnlineUpgradeLimits | null;
  deployment?: string | null;
}

export interface OnlineUpgradeSubmitResponse {
  job_id: string;
  status?: string | null;
  origin?: string | null;
  package?: OfflineUpgradePackage | null;
  current?: OfflineUpgradeCurrent | null;
}

// ---------- 存储水位与手动清理（/system/storage/*） ----------
export interface StorageDiskUsage {
  total: number;
  used: number;
  free: number;
  percent: number;
  path?: string;
}

export interface StorageJobState {
  name: string;
  interval_seconds: number;
  last_run_at?: string | null;
  last_status?: string | null;
  last_error?: string | null;
  run_count?: number;
}

export interface StorageRetentionConfig {
  flow_days: number;
  pcap_days: number;
  pcap_max_mb: number;
  pcap_disk_max_percent: number;
  log_days: number;
  alert_days: number;
  file_days: number;
  audit_days: number;
  dns_days: number;
  tls_days: number;
  disk_emergency_percent: number;
  disk_target_percent: number;
  disk_guard_enabled: boolean;
}

export interface StorageOverview {
  generated_at: string;
  disk: StorageDiskUsage | null;
  db_size_bytes: number | null;
  pcap_storage_bytes: number;
  pcap_recorded_bytes: number;
  counts: Record<string, number>;
  retention: StorageRetentionConfig;
  job: StorageJobState | null;
}

export interface StorageDiskGuardResult {
  triggered: boolean;
  forced: boolean;
  dry_run: boolean;
  reason?: string;
  usage_before: StorageDiskUsage | null;
  usage_after: StorageDiskUsage | null;
  removed: Record<string, number>;
  actions?: Array<Record<string, unknown>>;
  thresholds?: { emergency_percent: number; target_percent: number; enabled: boolean };
}

export type StoragePurgeTarget = 'flows' | 'dns' | 'tls' | 'logs' | 'alerts' | 'audit' | 'pcap' | 'files';

export interface StoragePurgePreview {
  targets: StoragePurgeTarget[];
  older_than_days: number;
  cutoff: string;
  counts: Record<string, number>;
  estimated_bytes: number;
}

export interface StoragePurgeResult {
  targets: StoragePurgeTarget[];
  older_than_days: number;
  removed: Record<string, number>;
  total_removed: number;
  usage_after: StorageDiskUsage | null;
}
