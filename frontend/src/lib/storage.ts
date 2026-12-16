// localStorage 安全封装：隐私模式/配额异常时不抛出。
const PREFIX = 'tj.';

function keyOf(key: string): string {
  return key.startsWith(PREFIX) ? key : PREFIX + key;
}

export function readStorage<T>(key: string, fallback: T): T {
  try {
    if (typeof localStorage === 'undefined') return fallback;
    const raw = localStorage.getItem(keyOf(key));
    if (raw == null) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function writeStorage<T>(key: string, value: T): void {
  try {
    if (typeof localStorage === 'undefined') return;
    localStorage.setItem(keyOf(key), JSON.stringify(value));
  } catch {
    /* ignore quota / privacy errors */
  }
}

export function removeStorage(key: string): void {
  try {
    if (typeof localStorage === 'undefined') return;
    localStorage.removeItem(keyOf(key));
  } catch {
    /* ignore */
  }
}

/** 简单字符串存储（不带 JSON 引号），用于记住用户名等 */
export function readString(key: string, fallback = ''): string {
  try {
    if (typeof localStorage === 'undefined') return fallback;
    return localStorage.getItem(keyOf(key)) ?? fallback;
  } catch {
    return fallback;
  }
}

export function writeString(key: string, value: string): void {
  try {
    if (typeof localStorage === 'undefined') return;
    if (value) localStorage.setItem(keyOf(key), value);
    else localStorage.removeItem(keyOf(key));
  } catch {
    /* ignore */
  }
}
