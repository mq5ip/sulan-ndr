// 响应处置 · 厂商预设工具：排序、能力归一化、成功判定文案
import { ACTION_LABEL, REQUIRED_VENDORS } from './constants';
import { asStringArray } from '@/lib/arrays';

export function asRec(v: unknown): Record<string, any> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, any>) : {};
}

export function vendorOrder(key: string): number {
  const i = (REQUIRED_VENDORS as readonly string[]).indexOf(key);
  return i < 0 ? REQUIRED_VENDORS.length + 1 : i;
}

/** 将六家重点国产厂商置顶，其余保持后端原始相对顺序 */
export function sortVendorPresets<T extends { vendor?: unknown }>(items: T[]): T[] {
  return [...items].sort((a, b) => vendorOrder(String(a.vendor ?? '')) - vendorOrder(String(b.vendor ?? '')));
}

export function actionLabel(a: unknown): string {
  const key = String(a ?? '');
  return ACTION_LABEL[key] ?? key;
}

export function responseCheckText(rc: unknown): string | null {
  const o = asRec(rc);
  if (!Object.keys(o).length) return null;
  const parts: string[] = [];
  const mode = String(o.mode ?? '');
  if (mode === 'success_field') {
    parts.push(`成功判定：响应 JSON 字段 ${String(o.field ?? 'code')} == ${String(o.value ?? 0)}`);
  } else if (mode) {
    parts.push(`成功判定：${mode}`);
  }
  if (o.fallback) parts.push(`回退：${o.fallback === 'http_status' ? 'HTTP 状态码' : String(o.fallback)}`);
  if (Array.isArray(o.success_codes) && o.success_codes.length) parts.push(`成功状态码：${o.success_codes.join('/')}`);
  return parts.length ? parts.join(' · ') : null;
}

export function fieldName(f: unknown): string {
  if (typeof f === 'string') return f;
  const o = asRec(f);
  return String(o.label ?? o.key ?? o.name ?? o.field ?? '');
}

export function fieldLabel(f: unknown): string {
  if (typeof f === 'string') return f;
  const o = asRec(f);
  const label = o.label ?? o.key ?? o.name ?? o.field;
  return label != null ? String(label) : JSON.stringify(o);
}

export function fieldRequired(f: unknown): boolean {
  return Boolean(f && typeof f === 'object' && asRec(f).required);
}

export function supportedActionList(value: unknown): string[] {
  return asStringArray(value);
}

export function unsupportedActionList(value: unknown): { action: string; reason: string }[] {
  if (!Array.isArray(value)) return [];
  return value.map((x) => {
    const o = asRec(x);
    return { action: String(o.action ?? ''), reason: String(o.reason ?? '该厂商预设不支持此动作') };
  });
}
