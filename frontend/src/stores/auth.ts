import { create } from 'zustand';
import { authApi } from '@/api/auth';
import { errorMessage, refreshSession } from '@/api/client';
import { emitSessionEvent, onSessionEvent, tokenStore } from '@/api/session';
import { isTwoFactorChallenge } from '@/lib/twoFactor';
import type { LoginResult, Role, TokenResponse, UserOut } from '@/types/api';

// 认证状态机：
//   loading      启动时 /auth/me 引导中
//   anonymous    未登录（无令牌或令牌失效）
//   authenticated 已登录
//   error        后端不可达/5xx（保留令牌，可重试）
export type AuthStatus = 'loading' | 'anonymous' | 'authenticated' | 'error';

/** 图形验证码（登录失败达到阈值后由服务端要求） */
export interface LoginCaptchaPayload {
  captcha_id: string;
  captcha_code: string;
}

/** 密码登录结果：已登录，或需要进入二次身份验证步骤（挑战令牌仅保存在内存中，不持久化） */
export type LoginOutcome =
  | { status: 'authenticated'; user: UserOut }
  | { status: 'two_factor_required'; token: string; expiresIn: number; methods: string[] };

interface AuthState {
  status: AuthStatus;
  user: UserOut | null;
  bootError: string | null;
  bootstrap: () => Promise<void>;
  retryBootstrap: () => Promise<void>;
  login: (username: string, password: string, captcha?: LoginCaptchaPayload) => Promise<LoginOutcome>;
  /** 二次身份验证：凭挑战令牌 + TOTP 6 位码或恢复码换取令牌 */
  loginTwoFactor: (token: string, code: string) => Promise<UserOut>;
  logout: () => Promise<void>;
  setUser: (user: UserOut) => void;
  clearSession: () => void;
}

// 单飞：StrictMode 双挂载 / 多处同时触发 bootstrap 时只发一次 /auth/me
let bootPromise: Promise<void> | null = null;

function statusOf(err: unknown): number | null {
  const s = (err as { status?: unknown } | null)?.status;
  return typeof s === 'number' ? s : null;
}

async function runBootstrap(
  set: (partial: Partial<AuthState>) => void,
): Promise<void> {
  if (!tokenStore.getAccessToken()) {
    set({ status: 'anonymous', user: null, bootError: null });
    return;
  }
  set({ status: 'loading', bootError: null });
  try {
    const user = await authApi.me();
    set({ status: 'authenticated', user, bootError: null });
    return;
  } catch (err) {
    // access token 已过期但 refresh token 仍有效：先尝试单飞刷新一次并重试 /auth/me，
    // 避免刷新页面时误落入「无法连接后端服务」启动失败页。
    if (statusOf(err) === 401) {
      const refreshed = await refreshSession();
      if (refreshed) {
        try {
          const user = await authApi.me();
          set({ status: 'authenticated', user, bootError: null });
          return;
        } catch (err2) {
          if (statusOf(err2) === 401) {
            tokenStore.clear();
            emitSessionEvent({ type: 'expired' });
            set({ status: 'anonymous', user: null, bootError: null });
            return;
          }
          set({ status: 'error', user: null, bootError: errorMessage(err2, '无法连接后端服务，请确认服务已启动') });
          return;
        }
      }
      // 刷新失败：401/403 已清空令牌（→ 登录页）；网络异常保留令牌（→ 启动失败页可重试）
      if (!tokenStore.getAccessToken()) {
        set({ status: 'anonymous', user: null, bootError: null });
        return;
      }
      set({ status: 'error', user: null, bootError: '无法连接后端服务，请确认服务已启动' });
      return;
    }
    if (tokenStore.getAccessToken() === null) {
      set({ status: 'anonymous', user: null, bootError: null });
      return;
    }
    set({ status: 'error', user: null, bootError: errorMessage(err, '无法连接后端服务，请确认服务已启动') });
  }
}

export const useAuthStore = create<AuthState>((set, get) => ({
  status: tokenStore.getAccessToken() ? 'loading' : 'anonymous',
  user: null,
  bootError: null,

  bootstrap: async () => {
    if (bootPromise) return bootPromise;
    bootPromise = runBootstrap(set).finally(() => {
      bootPromise = null;
    });
    return bootPromise;
  },

  retryBootstrap: async () => {
    await get().bootstrap();
  },

  login: async (username, password, captcha) => {
    const res: LoginResult = await authApi.login(
      captcha
        ? { username, password, captcha_id: captcha.captcha_id, captcha_code: captcha.captcha_code }
        : { username, password },
    );
    if (isTwoFactorChallenge(res)) {
      // 不写入令牌，也不持久化挑战令牌；由登录页在内存中完成第二步
      return {
        status: 'two_factor_required',
        token: res.two_factor_token,
        expiresIn: typeof res.expires_in === 'number' && res.expires_in > 0 ? res.expires_in : 300,
        methods: Array.isArray(res.methods) ? res.methods : ['totp', 'recovery_code'],
      };
    }
    tokenStore.setFromResponse(res);
    set({ status: 'authenticated', user: res.user, bootError: null });
    return { status: 'authenticated', user: res.user };
  },

  loginTwoFactor: async (token, code) => {
    const res: TokenResponse = await authApi.loginTwoFactor({ two_factor_token: token, code });
    tokenStore.setFromResponse(res);
    set({ status: 'authenticated', user: res.user, bootError: null });
    return res.user;
  },

  logout: async () => {
    const refreshToken = tokenStore.getRefreshToken();
    try {
      await authApi.logout(refreshToken);
    } catch {
      /* 登出失败不阻塞本地清理（令牌可能已过期） */
    } finally {
      tokenStore.clear();
      set({ status: 'anonymous', user: null, bootError: null });
    }
  },

  setUser: (user) => set({ user, status: 'authenticated' }),

  clearSession: () => {
    tokenStore.clear();
    set({ status: 'anonymous', user: null, bootError: null });
  },
}));

// 会话事件 → 状态同步：
//  expired           刷新失败/令牌失效 → 清空用户（路由守卫跳转登录）
//  password_required 403 PASSWORD_CHANGE_REQUIRED → 标记 must_change_password（路由强制去改密页）
onSessionEvent((event) => {
  if (event.type === 'expired') {
    tokenStore.clear();
    useAuthStore.setState({ status: 'anonymous', user: null, bootError: null });
  } else if (event.type === 'password_required') {
    const { user } = useAuthStore.getState();
    if (user && !user.must_change_password) {
      useAuthStore.setState({ user: { ...user, must_change_password: true } });
    }
    tokenStore.setMustChangePassword(true);
  }
});

/** 当前用户角色（未登录为 null） */
export function selectRole(state: Pick<AuthState, 'user'>): Role | null {
  return state.user?.role ?? null;
}
