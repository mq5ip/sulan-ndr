import { REALTIME_STATUS_QUERY_KEY } from '@/pages/screen/components/RealtimeStatusBar';
import { REALTIME_WINDOW } from '@/pages/screen/realtime';

/**
 * WS 事件只失效真正需要立即更新的数据域：
 * - 实时窗口：总览快照 + 实时状态；
 * - 非实时窗口：仅实时状态（总览按 30s 轮询，不再被 stats.tick 拉快）。
 * 服务列表等低频查询不再随 3s stats.tick 重取。
 */
export function dashboardInvalidationKeys(window: string): readonly (readonly unknown[])[] {
  const keys: (readonly unknown[])[] = [REALTIME_STATUS_QUERY_KEY];
  if (window === REALTIME_WINDOW) keys.unshift(['screen', 'dashboard', 'overview']);
  return keys;
}
