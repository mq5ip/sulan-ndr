// 会话令牌存储（localStorage 持久化 + 订阅）与跨模块会话事件。
// 单独成模块以避免 client.ts 与 stores/auth.ts 循环依赖。
import type { TokenResponse } from '@/types/api';

export interface SessionTokens {
  accessToken: string;
  refreshToken: string;
  mustChangePassword: boolean;
}

const STORAGE_KEY = 'tj.auth.tokens';

function readInitial(): SessionTokens | null {
  try {
    if (typeof localStorage === 'undefined') return null;
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const d = JSON.parse(raw) as Partial<SessionTokens>;
    if (typeof d.accessToken === 'string' && typeof d.refreshToken === 'string' && d.accessToken && d.refreshToken) {
      return {
        accessToken: d.accessToken,
        refreshToken: d.refreshToken,
        mustChangePassword: Boolean(d.mustChangePassword),
      };
    }
  } catch {
    /* ignore corrupted storage */
  }
  return null;
}

let tokens: SessionTokens | null = readInitial();
const tokenListeners = new Set<() => void>();

function persist(): void {
  try {
    if (typeof localStorage === 'undefined') return;
    if (tokens) localStorage.setItem(STORAGE_KEY, JSON.stringify(tokens));
    else localStorage.removeItem(STORAGE_KEY);
  } catch {
    /* ignore */
  }
}

function notifyToken(): void {
  tokenListeners.forEach((fn) => {
    try {
      fn();
    } catch {
      /* listener errors must not break auth flow */
    }
  });
}

export const tokenStore = {
  get(): SessionTokens | null {
    return tokens;
  },
  getAccessToken(): string | null {
    return tokens?.accessToken ?? null;
  },
  getRefreshToken(): string | null {
    return tokens?.refreshToken ?? null;
  },
  getMustChangePassword(): boolean {
    return tokens?.mustChangePassword ?? false;
  },
  setFromResponse(res: Pick<TokenResponse, 'access_token' | 'refresh_token' | 'must_change_password'>): void {
    tokens = {
      accessToken: res.access_token,
      refreshToken: res.refresh_token,
      mustChangePassword: Boolean(res.must_change_password),
    };
    persist();
    notifyToken();
  },
  setMustChangePassword(value: boolean): void {
    if (!tokens) return;
    if (tokens.mustChangePassword === value) return;
    tokens = { ...tokens, mustChangePassword: value };
    persist();
    notifyToken();
  },
  clear(): void {
    if (tokens === null) return;
    tokens = null;
    persist();
    notifyToken();
  },
  subscribe(fn: () => void): () => void {
    tokenListeners.add(fn);
    return () => {
      tokenListeners.delete(fn);
    };
  },
  /** 仅测试使用：从 localStorage 重新加载 */
  _reloadForTest(): void {
    tokens = readInitial();
  },
};

export type SessionEvent =
  | { type: 'expired' } // 刷新失败/登录失效 → 回到登录页
  | { type: 'password_required' } // 403 PASSWORD_CHANGE_REQUIRED → 强制改密
  | { type: 'refreshed' }; // access token 已轮换 → 实时层可重连

const eventListeners = new Set<(e: SessionEvent) => void>();

export function emitSessionEvent(event: SessionEvent): void {
  eventListeners.forEach((fn) => {
    try {
      fn(event);
    } catch {
      /* ignore */
    }
  });
}

export function onSessionEvent(fn: (event: SessionEvent) => void): () => void {
  eventListeners.add(fn);
  return () => {
    eventListeners.delete(fn);
  };
}
