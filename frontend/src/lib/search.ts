// 顶栏全局搜索：把自由输入解析为最合适的路由目标。
// 修饰语法：alert:<id> incident:/event:<id> asset:<id> ip:/domain:/hash:/file:/user:/http:
// 普通数字 → 告警详情；纯 IPv4 → 回溯检索；其余 → 全流量回溯。
export interface SearchIntent {
  to: string;
  label: string;
  hint: string;
}

const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const PURE_INT = /^\d+$/;
const TRACE_PREFIXES = new Set(['ip', 'domain', 'hash', 'file', 'user', 'http']);

export function resolveSearchTarget(raw: string): SearchIntent | null {
  const q = raw.trim();
  if (!q) return null;

  const m = /^(alert|incident|event|asset|ip|domain|hash|file|user|http)\s*[:：]\s*(.+)$/i.exec(q);
  const kind = m?.[1]?.toLowerCase();
  const value = (m?.[2] ?? q).trim();
  if (!value) return null;

  if (kind === 'alert') {
    return { to: `/alerts/${encodeURIComponent(value)}`, label: '打开告警详情', hint: `告警 ${value}` };
  }
  if (kind === 'incident' || kind === 'event') {
    return { to: `/events/${encodeURIComponent(value)}`, label: '打开事件详情', hint: `事件 ${value}` };
  }
  if (kind === 'asset') {
    return { to: `/assets/${encodeURIComponent(value)}`, label: '打开资产详情', hint: `资产 ${value}` };
  }
  if (kind && TRACE_PREFIXES.has(kind)) {
    const modifier = kind === 'http' ? value : `${kind}:${value}`;
    return {
      to: `/search?q=${encodeURIComponent(modifier)}`,
      label: '全流量回溯检索',
      hint: `${kind} · ${value}`,
    };
  }

  if (PURE_INT.test(q)) {
    return { to: `/alerts/${q}`, label: '打开告警详情', hint: `告警 #${q}（或在检索中按数字查找）` };
  }
  if (IPV4.test(q)) {
    return { to: `/search?q=${encodeURIComponent('ip:' + q)}`, label: '检索该 IP 的全流量', hint: `IP ${q}` };
  }
  return { to: `/search?q=${encodeURIComponent(q)}`, label: '全流量回溯检索', hint: `“${q}”` };
}

/** 仅允许站内跳转的 next 参数 */
export function sanitizeNext(next: string | null | undefined, fallback = '/dashboard'): string {
  if (!next) return fallback;
  if (!next.startsWith('/') || next.startsWith('//') || next.startsWith('/login') || next.startsWith('/\\')) return fallback;
  return next;
}
