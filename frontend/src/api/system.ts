import { apiFetch } from './client';
import type {
  ConfirmationTokenResponse,
  ConfirmAction,
  HealthStatus,
  ServiceListResponse,
  SettingListResponse,
  SystemInfo,
  VersionInfo,
} from '@/types/api';

// 系统/公开端点（docs/API.md §17、§19）。/health 与 /version 由 core 直接挂在根路径（不在 /api/v1 下）。
export const systemApi = {
  health(): Promise<HealthStatus> {
    return apiFetch<HealthStatus>('/health', { base: 'root', auth: false, retryOn401: false });
  },
  version(): Promise<VersionInfo> {
    return apiFetch<VersionInfo>('/version', { base: 'root', auth: false, retryOn401: false });
  },
  info(): Promise<SystemInfo> {
    return apiFetch<SystemInfo>('/system/info');
  },
  services(): Promise<ServiceListResponse> {
    return apiFetch<ServiceListResponse>('/system/services');
  },
  settings(category?: string): Promise<SettingListResponse> {
    return apiFetch<SettingListResponse>('/system/settings', { query: { category } });
  },
  issueConfirmation(body: { action: ConfirmAction; target: string; purpose?: string }): Promise<ConfirmationTokenResponse> {
    return apiFetch<ConfirmationTokenResponse>('/system/confirmations', { method: 'POST', body });
  },
};
