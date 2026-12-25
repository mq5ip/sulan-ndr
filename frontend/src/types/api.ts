// 溯澜 NDR API 类型（与 docs/API.md 契约对齐，snake_case）。
// 这里只定义壳层/通用组件需要的公共类型；各业务域页面可自行扩展域内类型。

export type Role = 'admin' | 'analyst' | 'viewer';
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type AlertStatus =
  | 'new'
  | 'acknowledged'
  | 'investigating'
  | 'resolved'
  | 'closed'
  | 'false_positive';
export type IocType = 'ip' | 'domain' | 'url' | 'md5' | 'sha1' | 'sha256' | 'ja3' | 'email';

export interface UserOut {
  id: number;
  username: string;
  role: Role;
  is_active: boolean;
  must_change_password: boolean;
  failed_login_count: number;
  locked_until: string | null;
  last_login_at: string | null;
  last_login_ip: string | null;
  created_at: string;
  updated_at: string;
}

export interface LoginRequest {
  username: string;
  password: string;
  captcha_id?: string;
  captcha_code?: string;
}

/** GET /auth/captcha（一次性图形验证码） */
export interface CaptchaOut {
  captcha_id: string;
  image_svg: string;
  expires_in: number;
  length: number;
}

/** POST /auth/login 在账号已启用 2FA 时返回的挑战（不签发令牌） */
export interface TwoFactorChallenge {
  two_factor_required: true;
  two_factor_token: string;
  expires_in: number;
  methods: string[];
}

export type LoginResult = TokenResponse | TwoFactorChallenge;

export interface LoginTwoFactorRequest {
  two_factor_token: string;
  code: string;
}

/** GET /auth/2fa/status */
export interface TwoFactorStatusOut {
  enabled: boolean;
  available: boolean;
  setup_pending: boolean;
  recovery_codes_remaining: number;
  issuer: string;
}

/** POST /auth/2fa/setup */
export interface TwoFactorSetupOut {
  secret: string;
  otpauth_uri: string;
  issuer: string;
  account: string;
  digits: number;
  period: number;
  algorithm: string;
}

/** POST /auth/2fa/enable */
export interface TwoFactorEnableOut {
  enabled: boolean;
  recovery_codes: string[];
  recovery_codes_remaining: number;
  confirmed_at?: string | null;
}

/** POST /auth/2fa/disable */
export interface TwoFactorDisableOut {
  enabled: false;
  disabled: true;
}

/** POST /auth/2fa/recovery-codes/regenerate */
export interface RecoveryCodesOut {
  recovery_codes: string[];
  recovery_codes_remaining: number;
}

export interface TwoFactorActionRequest {
  password: string;
  code: string;
}

/** POST /users/{id}/2fa/reset */
export interface TwoFactorResetOut {
  ok: boolean;
  user_id: number;
  username: string;
  two_factor_enabled: boolean;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  refresh_token: string;
  refresh_expires_in: number;
  must_change_password: boolean;
  user: UserOut;
}

export interface ChangePasswordRequest {
  current_password: string;
  new_password: string;
}

/** 统一分页响应 */
export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
  [extra: string]: unknown;
}

export interface FieldErrorDetail {
  field?: string;
  message: string;
}

export interface ErrorEnvelope {
  error: {
    code: string;
    message: string;
    details?: unknown;
    request_id?: string;
  };
}

// ---------- 公开端点 ----------
/** T47：GET /health → components.capture 真实采集健康（非字符串摘要）。 */
export interface CaptureCapability {
  available?: boolean;
  reason?: string | null;
  platform?: string | null;
  demo_mode?: boolean;
  note?: string | null;
  [extra: string]: unknown;
}

export interface CaptureHealthTask {
  id?: number;
  name?: string;
  mode?: string;
  status?: string;
  interface?: string | null;
  is_simulated?: boolean;
  restart_policy?: string | null;
  started_at?: string | null;
  stopped_at?: string | null;
  packets_captured?: number;
  bytes_captured?: number;
  runner_alive?: boolean;
  recent_packets?: number;
  recent_bytes?: number;
  last_packet_at?: string | null;
  receiving?: boolean;
  [extra: string]: unknown;
}

export interface CaptureHealth {
  status: string;
  ready?: boolean;
  raw_capture?: boolean;
  simulated?: boolean;
  mode?: string;
  reason?: string | null;
  degraded_reasons?: string[];
  capability?: CaptureCapability | null;
  active_task?: CaptureHealthTask | null;
  live_tasks?: CaptureHealthTask[];
  active_tasks?: number;
  running_live_tasks?: number;
  runner_alive?: boolean;
  interface?: string | null;
  last_packet_at?: string | null;
  recent_packets?: number;
  recent_window_seconds?: number;
  receiving?: boolean;
  evaluated_at?: string | null;
  note?: string | null;
  [extra: string]: unknown;
}

export interface HealthStatus {
  status: 'ok' | 'degraded';
  version: string;
  /** 部署形态：release（正式版）| standard（标准/演示版）。 */
  edition?: string;
  uptime_seconds: number;
  components: {
    database?: { status: 'ok' | 'error'; latency_ms?: number };
    scheduler?: { status: 'running' | 'stopped' };
    event_bus?: { status: string; subscribers?: number };
    capture?: CaptureHealth | { status: string; raw_capture?: boolean; simulated?: boolean };
    websocket?: { connections?: number; server?: boolean; status?: string };
    [key: string]: unknown;
  };
  degraded_reasons?: string[];
  timestamp?: string;
  /** 可选扩展字段：后端若返回可据此展示演示提示 */
  demo_mode?: boolean;
}

export interface VersionInfo {
  name: string;
  version: string;
  api_version: string;
  /** 部署形态：release（正式版）| standard（标准/演示版）。 */
  edition?: string;
  build?: string;
  git_commit?: string | null;
  python_version?: string;
  started_at?: string;
}

export interface SystemFeatures {
  /** 是否为正式版（release 后端隐藏演示能力；旧后端缺省视为 false）。 */
  demo_features?: boolean;
  demo_mode: boolean;
  real_capture: boolean;
  simulated_capture: boolean;
  live_response: boolean;
  host_ops: boolean;
  raw_socket: boolean;
  ai_remote: boolean;
  ai_enabled: boolean;
  tts_enabled: boolean;
  notifications_enabled: boolean;
  offline_signature_upgrade: boolean;
  offline_upgrade?: boolean;
  sandbox_dynamic: boolean;
  /** TLS 证书/握手解析能力（/system/info features，T56 增补）。 */
  tls_cert_parse?: boolean;
  /** TLS 会话密钥解密能力（仅支持导入的 TLS 1.2/1.3 key-log；不含静态私钥）。 */
  tls_decrypt?: boolean;
  /** SSH CLI 适配器可用性。 */
  ssh_cli?: boolean;
  /** 需要环境变量 + 设置项双重门控的能力状态（/system/info features，T67 增补）。 */
  env_gates?: Record<string, EnvGate>;
}

/** 环境门控项（env + setting 双门控；effective 仅在两者同时为 true 时成立）。 */
export interface EnvGate {
  gate: string;
  env_name: string;
  env_enabled: boolean;
  setting_key: string;
  setting_value: boolean;
  effective: boolean;
  required_for?: string;
  how_to_enable?: string;
  error_code?: string;
  error_message?: string;
}

export interface SystemInfo {
  /** 部署形态：release（正式版）| standard（标准/演示版）。 */
  edition?: string;
  app: {
    name: string;
    version: string;
    api_version: string;
    edition?: string;
    started_at: string;
    uptime_seconds: number;
  };
  platform: {
    system: string;
    release?: string;
    machine?: string;
    python_version?: string;
    hostname?: string;
    is_linux: boolean;
  };
  host: {
    hostname: string;
    ip_addresses: string[];
    cpu_count: number;
    cpu_percent?: number;
    memory_total_bytes: number;
    memory_used_bytes?: number;
    disk_total_bytes: number;
    disk_used_bytes?: number;
    data_dir: string;
    data_dir_free_bytes?: number;
    load_avg?: [number, number, number] | null;
  };
  features: SystemFeatures;
  limits: {
    page_size_max: number;
    request_body_max_mb: number;
    capture_upload_max_mb?: number;
    probe_batch_max_mb?: number;
    probe_pcap_max_mb?: number;
    pcap_extract_max_packets?: number;
    [key: string]: unknown;
  };
  time: { server_time: string; timezone: string; utc_offset?: string };
}

// ---------- 告警（顶栏告警中心只使用列表子集） ----------
export interface AlertOut {
  id: number;
  alert_uid: string;
  title: string;
  description?: string | null;
  severity: Severity;
  confidence?: number;
  status: AlertStatus;
  source?: string;
  engine?: string;
  alert_type?: string;
  src_ip?: string | null;
  src_port?: number | null;
  dst_ip?: string | null;
  dst_port?: number | null;
  protocol?: string | null;
  app_protocol?: string | null;
  asset_id?: number | null;
  incident_id?: number | null;
  kill_chain_phase?: string | null;
  mitre_tactic?: string | null;
  mitre_technique?: string | null;
  hit_count?: number;
  first_seen?: string | null;
  last_seen?: string | null;
  created_at: string;
  updated_at?: string;
  [extra: string]: unknown;
}

// ---------- 播报队列（顶栏待播指示） ----------
export interface BroadcastOut {
  id: number;
  broadcast_uid: string;
  broadcast_type: string;
  text: string;
  tts_text?: string | null;
  priority: 'low' | 'normal' | 'high' | 'urgent';
  mode: 'tts' | 'text' | 'chime';
  status: 'pending' | 'queued' | 'spoken' | 'suppressed' | 'expired';
  scheduled_at?: string | null;
  expires_at?: string | null;
  created_at: string;
  [extra: string]: unknown;
}

export interface BroadcastQueueResponse {
  items: BroadcastOut[];
  total: number;
  server_time?: string;
}

// ---------- 系统设置 / 确认令牌 / 服务 ----------
export interface SettingItem {
  key: string;
  value: unknown;
  default?: unknown;
  type?: string;
  category?: string;
  description?: string;
  is_secret?: boolean;
  options?: unknown;
  min?: number | null;
  max?: number | null;
  updated_at?: string | null;
  updated_by?: string | null;
  /** 受环境门控时指向 env_gates 中的 gate 键。 */
  env_gate?: string;
}

export interface SettingListResponse {
  items: SettingItem[];
  total: number;
  categories?: string[];
  env_gates?: Record<string, EnvGate>;
}

export type ConfirmAction =
  | 'service.restart'
  | 'host.reboot'
  | 'network.apply'
  | 'host.isolate'
  | 'host.restore'
  | 'dns.apply'
  | 'system.offline_upgrade'
  | 'system.online_upgrade'
  | 'storage.purge';

export interface ConfirmationTokenResponse {
  token: string;
  token_type: 'X-Confirm-Token';
  action: ConfirmAction;
  target: string;
  purpose?: string;
  expires_at: string;
  expires_in_seconds: number;
}

export interface ServiceInfo {
  name: string;
  display_name: string;
  description?: string;
  status: 'running' | 'stopped' | 'degraded' | 'unknown';
  managed: boolean;
  pid?: number | null;
  uptime_seconds?: number | null;
  restartable: boolean;
  requires_confirm: boolean;
  on_linux: boolean;
  simulated: boolean;
  last_checked_at?: string;
  detail?: string | null;
}

export interface ServiceListResponse {
  items: ServiceInfo[];
  platform: { is_linux: boolean; is_docker: boolean; systemd_available: boolean };
}

// ---------- 批量删除（各列表资源通用响应） ----------
export interface BatchDeleteResult {
  deleted: number;
  deleted_ids: number[];
  missing_ids: number[];
  skipped?: { id: number; reason: string }[];
  deleted_entries?: number;
}
