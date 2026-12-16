import { useCallback } from 'react';
import { useSearchParams } from 'react-router-dom';

export type UrlParamSetter = (value: string) => void;

/**
 * 将筛选状态同步到 URL query（replace，不产生历史垃圾）。
 *  - 值为 '' 或等于 defaultValue 时从 URL 中移除，保持地址干净
 *  - 支持函数式更新（基于当前 URL 值）
 */
export function useUrlParam(key: string, defaultValue = ''): [string, (value: string | ((prev: string) => string)) => void] {
  const [params, setParams] = useSearchParams();
  const value = params.get(key) ?? defaultValue;
  const set = useCallback(
    (next: string | ((prev: string) => string)) => {
      setParams(
        (prev) => {
          const p = new URLSearchParams(prev);
          const prevValue = p.get(key) ?? defaultValue;
          const resolved = typeof next === 'function' ? next(prevValue) : next;
          if (resolved === '' || resolved === defaultValue) p.delete(key);
          else p.set(key, resolved);
          return p;
        },
        { replace: true },
      );
    },
    [key, defaultValue, setParams],
  );
  return [value, set];
}

/** 数字型 URL 参数（页码等）：非法值回退默认值并下限钳制 */
export function useUrlNumber(key: string, defaultValue = 1, min = 1): [number, (value: number) => void] {
  const [raw, setRaw] = useUrlParam(key, String(defaultValue));
  const parsed = Number.parseInt(raw, 10);
  const value = Number.isFinite(parsed) && parsed >= min ? parsed : defaultValue;
  const set = useCallback(
    (next: number) => {
      const safe = Number.isFinite(next) ? Math.max(min, Math.floor(next)) : defaultValue;
      setRaw(String(safe));
    },
    [setRaw, min, defaultValue],
  );
  return [value, set];
}

/** Tab 参数：?tab= */
export function useTabParam(defaultTab: string, key = 'tab'): [string, UrlParamSetter] {
  const [value, setValue] = useUrlParam(key, defaultTab);
  return [value, setValue];
}

export interface DrawerParamState {
  /** 形如 "alert"（来自 ?drawer=alert:123） */
  kind: string | null;
  /** 形如 "123" */
  id: string | null;
  /** 原始值 "alert:123" */
  value: string | null;
  open: boolean;
  openDrawer: (kind: string, id: string | number) => void;
  closeDrawer: () => void;
}

/**
 * 抽屉深链：?drawer=alert:{id}。
 * 打开详情抽屉时同步 URL，复制链接可直达；关闭时移除该参数。
 */
export function useDrawerParam(param = 'drawer'): DrawerParamState {
  const [params, setParams] = useSearchParams();
  const raw = params.get(param);
  let kind: string | null = null;
  let id: string | null = null;
  if (raw) {
    const idx = raw.indexOf(':');
    if (idx > 0) {
      kind = raw.slice(0, idx);
      id = raw.slice(idx + 1) || null;
    } else {
      kind = raw;
    }
  }
  const openDrawer = useCallback(
    (nextKind: string, nextId: string | number) => {
      setParams(
        (prev) => {
          const p = new URLSearchParams(prev);
          p.set(param, `${nextKind}:${nextId}`);
          return p;
        },
        { replace: true },
      );
    },
    [param, setParams],
  );
  const closeDrawer = useCallback(() => {
    setParams(
      (prev) => {
        const p = new URLSearchParams(prev);
        p.delete(param);
        return p;
      },
      { replace: true },
    );
  }, [param, setParams]);
  return { kind, id, value: raw, open: Boolean(raw), openDrawer, closeDrawer };
}
