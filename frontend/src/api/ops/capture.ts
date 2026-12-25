import { api } from '@/api/client';
import type { BatchDeleteResult, Page } from '@/types/api';
import type { FlowDetail, RecoveredFileItem } from '@/types/ops';
import { downloadFile, fetchBlob, saveBlob } from './download';

type Params = Record<string, string | number | boolean | null | undefined>;

export interface CaptureStats {
  flows_total: number;
  flows_24h: number;
  dns_24h: number;
  tls_24h: number;
  files_total: number;
  pcap_files_total: number;
  pcap_bytes_total: number;
  active_tasks: number;
  last_flow_at?: string | null;
  last_packet_at?: string | null;
  [extra: string]: unknown;
}

export interface CaptureInterface {
  name: string;
  alias?: string | null;
  mac?: string | null;
  is_up?: boolean;
  speed_mbps?: number | null;
  ipv4_address?: string | null;
  is_management?: boolean;
  is_loopback?: boolean;
  is_virtual?: boolean;
  is_capture_candidate?: boolean;
  capture_enabled?: boolean;
  promiscuous?: boolean;
  mode?: string;
  selected?: boolean;
  [extra: string]: unknown;
}

export interface CaptureTask {
  id: number;
  name: string;
  interface?: string | null;
  mode: string;
  status: string;
  restart_policy?: 'none' | 'on_boot' | string | null;
  bpf_filter?: string | null;
  pcap_path?: string | null;
  replay_speed?: number | null;
  packet_limit?: number | null;
  duration_seconds?: number | null;
  packets_captured?: number;
  bytes_captured?: number;
  flows_parsed?: number;
  alerts_generated?: number;
  is_simulated?: boolean;
  started_at?: string | null;
  stopped_at?: string | null;
  last_error?: string | null;
  created_by?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
  config?: Record<string, unknown> | null;
  [extra: string]: unknown;
}

export interface PcapFile {
  id: number;
  filename: string;
  storage_path?: string | null;
  size_bytes: number;
  sha256?: string | null;
  packet_count?: number | null;
  start_time?: string | null;
  end_time?: string | null;
  capture_task_id?: number | null;
  source?: string | null;
  interface?: string | null;
  link_type?: string | null;
  related_flow_id?: number | null;
  related_alert_id?: number | null;
  related_incident_id?: number | null;
  probe_id?: number | null;
  description?: string | null;
  created_by?: string | null;
  created_at?: string | null;
  [extra: string]: unknown;
}

export interface CaptureFlow {
  id: number;
  flow_key?: string | null;
  capture_task_id?: number | null;
  probe_id?: number | null;
  src_ip?: string | null;
  src_port?: number | null;
  dst_ip?: string | null;
  dst_port?: number | null;
  protocol?: string | null;
  app_protocol?: string | null;
  direction?: string | null;
  start_time?: string | null;
  end_time?: string | null;
  duration_ms?: number | null;
  packets_total?: number;
  bytes_total?: number;
  alert_count?: number;
  risk_score?: number | null;
  src_country?: string | null;
  dst_country?: string | null;
  src_asset_id?: number | null;
  dst_asset_id?: number | null;
  pcap_file_id?: number | null;
  tcp_state?: string | null;
  [extra: string]: unknown;
}

export interface CaptureDnsRecord {
  id: number;
  flow_id?: number | null;
  query_time?: string | null;
  src_ip?: string | null;
  src_port?: number | null;
  dst_ip?: string | null;
  dst_port?: number | null;
  query_name?: string | null;
  query_type?: string | null;
  response_code?: string | null;
  answers?: unknown;
  ttl?: number | null;
  latency_ms?: number | null;
  threat_flags?: string[] | null;
  created_at?: string | null;
  [extra: string]: unknown;
}

export interface CaptureTlsSession {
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
  ja4?: string | null;
  ja4s?: string | null;
  alpn?: string | null;
  cert_subject?: string | null;
  cert_issuer?: string | null;
  cert_sha256?: string | null;
  cert_not_before?: string | null;
  cert_not_after?: string | null;
  cert_is_self_signed?: boolean;
  cert_is_expired?: boolean;
  handshake_time?: string | null;
  client_bytes?: number | null;
  server_bytes?: number | null;
  risk_flags?: string[] | null;
  /** T56：TLS 会话密钥解密状态（默认 not_attempted）。 */
  decrypt_status?: string | null;
  /** T56：成功解密后的应用层协议（如 HTTP）。 */
  decrypted_protocol?: string | null;
  /** T56：解密失败/未解密的错误码（不含任何密钥材料）。 */
  decrypt_error?: string | null;
  cert_serial?: string | null;
  probe_id?: number | null;
  asset_id?: number | null;
  created_at?: string | null;
  [extra: string]: unknown;
}

/** T56：TLS 解密密钥元数据（接口永不返回密钥材料）。 */
export interface TlsKeyItem {
  id: number;
  label: string;
  client_random: string;
  source?: string | null;
  created_by?: number | string | null;
  created_at?: string | null;
  last_used_at?: string | null;
  [extra: string]: unknown;
}

/** T56：key-log 导入时被拒绝的单行（line + 稳定 reason 码，不含密钥）。 */
export interface TlsKeyImportRejectedLine {
  line: number;
  reason: string;
}

/** T56：POST /capture/tls/keys/import 返回。 */
export interface TlsKeyImportResult {
  imported: number;
  updated: number;
  duplicates: number;
  rejected: number;
  total_lines: number;
  valid: number;
  blank_lines: number;
  comment_lines: number;
  rejected_lines: TlsKeyImportRejectedLine[];
  [extra: string]: unknown;
}

export type RestartPolicy = 'none' | 'on_boot';

export interface TaskCreateBody {
  name: string;
  interface?: string;
  mode?: 'live' | 'replay' | 'demo';
  bpf_filter?: string;
  pcap_path?: string;
  pcap_file_id?: number;
  replay_speed?: number;
  packet_limit?: number;
  duration_seconds?: number;
  auto_start?: boolean;
  restart_policy?: RestartPolicy;
  config?: Record<string, unknown>;
  [extra: string]: unknown;
}

/** PATCH /capture/tasks/{id}（T47）：活跃任务（pending/running/paused）仅允许 restart_policy。 */
export interface TaskUpdateBody {
  name?: string;
  interface?: string;
  bpf_filter?: string;
  packet_limit?: number;
  duration_seconds?: number;
  config?: Record<string, unknown>;
  restart_policy?: RestartPolicy;
}

export interface ReplayBody {
  pcap_file_id?: number;
  pcap_path?: string;
  speed?: number;
  loop?: boolean;
  bpf_filter?: string;
  packet_limit?: number;
  duration_seconds?: number;
  name?: string;
  [extra: string]: unknown;
}

export const captureApi = {
  stats(): Promise<CaptureStats> {
    return api.get<CaptureStats>('/capture/stats');
  },
  interfaces(): Promise<{ items: CaptureInterface[] }> {
    return api.get<{ items: CaptureInterface[] }>('/capture/interfaces');
  },
  tasks(params: Params = {}): Promise<Page<CaptureTask>> {
    return api.get<Page<CaptureTask>>('/capture/tasks', { page: 1, page_size: 20, sort: '-created_at', ...params });
  },
  task(id: number | string): Promise<CaptureTask> {
    return api.get<CaptureTask>(`/capture/tasks/${id}`);
  },
  createTask(body: TaskCreateBody): Promise<CaptureTask> {
    return api.post<CaptureTask>('/capture/tasks', body);
  },
  updateTask(id: number | string, body: TaskUpdateBody): Promise<CaptureTask> {
    return api.patch<CaptureTask>(`/capture/tasks/${id}`, body);
  },
  startTask(id: number | string): Promise<CaptureTask> {
    return api.post<CaptureTask>(`/capture/tasks/${id}/start`, {});
  },
  pauseTask(id: number | string): Promise<CaptureTask> {
    return api.post<CaptureTask>(`/capture/tasks/${id}/pause`, {});
  },
  resumeTask(id: number | string): Promise<CaptureTask> {
    return api.post<CaptureTask>(`/capture/tasks/${id}/resume`, {});
  },
  stopTask(id: number | string): Promise<CaptureTask> {
    return api.post<CaptureTask>(`/capture/tasks/${id}/stop`, {});
  },
  deleteTask(id: number | string): Promise<void> {
    return api.delete<void>(`/capture/tasks/${id}`);
  },
  batchDeleteTasks(ids: number[]): Promise<BatchDeleteResult> {
    return api.post<BatchDeleteResult>('/capture/tasks/batch-delete', { ids });
  },
  replay(body: ReplayBody): Promise<CaptureTask> {
    return api.post<CaptureTask>('/capture/replay', body);
  },
  pcaps(params: Params = {}): Promise<Page<PcapFile>> {
    return api.get<Page<PcapFile>>('/capture/pcaps', { page: 1, page_size: 20, sort: '-created_at', ...params });
  },
  pcap(id: number | string): Promise<PcapFile> {
    return api.get<PcapFile>(`/capture/pcaps/${id}`);
  },
  uploadPcap(file: File, meta: { description?: string; interface?: string } = {}): Promise<PcapFile & { duplicate?: boolean }> {
    const fd = new FormData();
    fd.append('file', file);
    if (meta.description) fd.append('description', meta.description);
    if (meta.interface) fd.append('interface', meta.interface);
    return api.post<PcapFile & { duplicate?: boolean }>('/capture/pcaps', fd);
  },
  deletePcap(id: number | string): Promise<void> {
    return api.delete<void>(`/capture/pcaps/${id}`);
  },
  batchDeletePcaps(ids: number[]): Promise<BatchDeleteResult> {
    return api.post<BatchDeleteResult>('/capture/pcaps/batch-delete', { ids });
  },
  flows(params: Params = {}): Promise<Page<CaptureFlow>> {
    return api.get<Page<CaptureFlow>>('/capture/flows', { page: 1, page_size: 20, sort: '-start_time', ...params });
  },
  flow(id: number | string): Promise<FlowDetail> {
    return api.get<FlowDetail>(`/capture/flows/${id}`);
  },
  /** 提取并下载单个 flow 的 PCAP（后端 409 PCAP_UNAVAILABLE 时抛出 ApiError） */
  async downloadFlowPcap(id: number | string): Promise<string> {
    const { blob, filename } = await fetchBlob(`/capture/flows/${id}/pcap`);
    const name = filename || `flow-${id}.pcap`;
    saveBlob(blob, name);
    return name;
  },
  downloadPcapFile(id: number | string, fallbackName = `capture-${id}.pcap`): Promise<string> {
    return downloadFile(`/capture/pcaps/${id}/download`, undefined, fallbackName);
  },
  dns(params: Params = {}): Promise<Page<CaptureDnsRecord>> {
    return api.get<Page<CaptureDnsRecord>>('/capture/dns', { page: 1, page_size: 20, sort: '-query_time', ...params });
  },
  dnsRecord(id: number | string): Promise<CaptureDnsRecord> {
    return api.get<CaptureDnsRecord>(`/capture/dns/${id}`);
  },
  tls(params: Params = {}): Promise<Page<CaptureTlsSession>> {
    return api.get<Page<CaptureTlsSession>>('/capture/tls', { page: 1, page_size: 20, sort: '-handshake_time', ...params });
  },
  tlsSession(id: number | string): Promise<CaptureTlsSession> {
    return api.get<CaptureTlsSession>(`/capture/tls/${id}`);
  },
  /** T56：TLS 会话密钥列表（viewer+；仅元数据，不含密钥）。 */
  tlsKeys(params: Params = {}): Promise<Page<TlsKeyItem>> {
    return api.get<Page<TlsKeyItem>>('/capture/tls/keys', { page: 1, page_size: 20, ...params });
  },
  /** T56：multipart 上传 NSS key-log 文件（admin）。 */
  importTlsKeyFile(file: File): Promise<TlsKeyImportResult> {
    const fd = new FormData();
    fd.append('file', file);
    return api.post<TlsKeyImportResult>('/capture/tls/keys/import', fd);
  },
  /** T56：以 text/plain 原始文本提交 key-log（admin；source 记为 api:text）。 */
  importTlsKeyText(text: string): Promise<TlsKeyImportResult> {
    const blob = new Blob([text], { type: 'text/plain; charset=utf-8' });
    return api.post<TlsKeyImportResult>('/capture/tls/keys/import', blob, { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
  },
  /** T56：删除单个 TLS 密钥（admin；204）。 */
  deleteTlsKey(id: number | string): Promise<void> {
    return api.delete<void>(`/capture/tls/keys/${id}`);
  },
  /** T56：清空全部 TLS 密钥（admin）。 */
  clearTlsKeys(): Promise<{ deleted: number }> {
    return api.delete<{ deleted: number }>('/capture/tls/keys');
  },
  files(params: Params = {}): Promise<Page<RecoveredFileItem>> {
    return api.get<Page<RecoveredFileItem>>('/capture/files', { page: 1, page_size: 20, sort: '-first_seen', ...params });
  },
  file(id: number | string): Promise<RecoveredFileItem> {
    return api.get<RecoveredFileItem>(`/capture/files/${id}`);
  },
  downloadFileSample(id: number | string, fallbackName = `file-${id}.bin`): Promise<string> {
    return downloadFile(`/capture/files/${id}/download`, undefined, fallbackName);
  },
};
