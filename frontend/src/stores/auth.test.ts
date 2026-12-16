import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { _resetRefreshStateForTest } from '@/api/client';
import { tokenStore } from '@/api/session';
import { useAuthStore } from './auth';

function jsonRes(status: number, body: unknown): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (k: string) => (k.toLowerCase() === 'content-type' ? 'application/json' : null) },
    json: async () => body,
    text: async () => JSON.stringify(body),
  } as unknown as Response;
}

const errBody = (code: string, message: string) => ({ error: { code, message, details: null, request_id: 'req_1' } });
const tokens = (access: string, refresh: string) => ({
  access_token: access, refresh_token: refresh, token_type: 'bearer', expires_in: 900, refresh_expires_in: 604800, must_change_password: false,
});
const user = { id: 1, username: 'admin', role: 'admin', must_change_password: false };

let fetchMock: ReturnType<typeof vi.fn>;

beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal('fetch', fetchMock);
  tokenStore.clear();
  _resetRefreshStateForTest();
  useAuthStore.setState({ status: 'anonymous', user: null, bootError: null });
});

afterEach(() => {
  vi.unstubAllGlobals();
  tokenStore.clear();
  _resetRefreshStateForTest();
});

describe('auth bootstrap', () => {
  it('access token 过期时自动刷新并完成引导', async () => {
    tokenStore.setFromResponse({ access_token: 'old-access', refresh_token: 'refresh-1', must_change_password: false });
    fetchMock
      .mockResolvedValueOnce(jsonRes(401, errBody('UNAUTHENTICATED', '令牌已过期')))
      .mockResolvedValueOnce(jsonRes(200, tokens('new-access', 'refresh-2')))
      .mockResolvedValueOnce(jsonRes(200, user));
    await useAuthStore.getState().bootstrap();
    expect(useAuthStore.getState().status).toBe('authenticated');
    expect(useAuthStore.getState().user?.username).toBe('admin');
    expect(tokenStore.getAccessToken()).toBe('new-access');
    expect(tokenStore.getRefreshToken()).toBe('refresh-2');
    const urls = fetchMock.mock.calls.map((c) => String(c[0]));
    expect(urls[0]).toContain('/auth/me');
    expect(urls[1]).toContain('/auth/refresh');
    expect(urls[2]).toContain('/auth/me');
  });

  it('刷新失败（401）时清空令牌并回到匿名状态', async () => {
    tokenStore.setFromResponse({ access_token: 'bad-access', refresh_token: 'bad-refresh', must_change_password: false });
    fetchMock
      .mockResolvedValueOnce(jsonRes(401, errBody('UNAUTHENTICATED', '令牌无效')))
      .mockResolvedValueOnce(jsonRes(401, errBody('UNAUTHENTICATED', '刷新令牌无效')));
    await useAuthStore.getState().bootstrap();
    expect(useAuthStore.getState().status).toBe('anonymous');
    expect(useAuthStore.getState().user).toBeNull();
    expect(tokenStore.getAccessToken()).toBeNull();
  });

  it('后端 5xx 时保留令牌并进入 error 状态', async () => {
    tokenStore.setFromResponse({ access_token: 'access-1', refresh_token: 'refresh-1', must_change_password: false });
    fetchMock.mockResolvedValueOnce(jsonRes(503, errBody('SERVICE_UNAVAILABLE', '服务暂不可用')));
    await useAuthStore.getState().bootstrap();
    expect(useAuthStore.getState().status).toBe('error');
    expect(tokenStore.getAccessToken()).toBe('access-1');
    expect(useAuthStore.getState().bootError).toBeTruthy();
  });

  it('刷新时网络异常保留令牌并进入 error 状态', async () => {
    tokenStore.setFromResponse({ access_token: 'access-1', refresh_token: 'refresh-1', must_change_password: false });
    fetchMock
      .mockResolvedValueOnce(jsonRes(401, errBody('UNAUTHENTICATED', '令牌已过期')))
      .mockRejectedValueOnce(new TypeError('Failed to fetch'));
    await useAuthStore.getState().bootstrap();
    expect(useAuthStore.getState().status).toBe('error');
    expect(tokenStore.getAccessToken()).toBe('access-1');
  });
});

function bodyOf(call: unknown[]): Record<string, unknown> {
  const init = call[1] as RequestInit | undefined;
  return JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
}

describe('auth login（验证码与两步验证）', () => {
  it('携带 captcha_id/captcha_code 提交登录并写入令牌', async () => {
    fetchMock.mockResolvedValueOnce(jsonRes(200, {
      ...tokens('access-1', 'refresh-1'),
      user: { ...user, role: 'viewer', username: 'alice' },
    }));
    const outcome = await useAuthStore.getState().login('alice', 'pw-123456', { captcha_id: 'cap-1', captcha_code: 'AB2CD' });
    expect(outcome.status).toBe('authenticated');
    const call = fetchMock.mock.calls[0];
    expect(String(call[0])).toContain('/auth/login');
    expect(bodyOf(call)).toEqual({ username: 'alice', password: 'pw-123456', captcha_id: 'cap-1', captcha_code: 'AB2CD' });
    expect(tokenStore.getAccessToken()).toBe('access-1');
    expect(useAuthStore.getState().status).toBe('authenticated');
    expect(useAuthStore.getState().user?.username).toBe('alice');
  });

  it('不传验证码时不携带 captcha 字段', async () => {
    fetchMock.mockResolvedValueOnce(jsonRes(200, { ...tokens('access-1', 'refresh-1'), user }));
    await useAuthStore.getState().login('admin', 'pw-123456');
    expect(bodyOf(fetchMock.mock.calls[0])).toEqual({ username: 'admin', password: 'pw-123456' });
  });

  it('返回 two_factor_required 时不写入令牌、不进入已登录状态', async () => {
    fetchMock.mockResolvedValueOnce(jsonRes(200, {
      two_factor_required: true, two_factor_token: 'tf_token_1', expires_in: 300, methods: ['totp', 'recovery_code'],
    }));
    const outcome = await useAuthStore.getState().login('alice', 'pw-123456', { captcha_id: 'cap-9', captcha_code: 'ZZZZZ' });
    expect(outcome).toEqual({ status: 'two_factor_required', token: 'tf_token_1', expiresIn: 300, methods: ['totp', 'recovery_code'] });
    expect(tokenStore.getAccessToken()).toBeNull();
    expect(useAuthStore.getState().status).toBe('anonymous');
    expect(useAuthStore.getState().user).toBeNull();
  });

  it('两步验证成功后写入令牌并进入已登录状态', async () => {
    fetchMock.mockResolvedValueOnce(jsonRes(200, { ...tokens('access-2', 'refresh-2'), user: { ...user, username: 'alice' } }));
    const signedIn = await useAuthStore.getState().loginTwoFactor('tf_token_1', '123456');
    const call = fetchMock.mock.calls[0];
    expect(String(call[0])).toContain('/auth/login/2fa');
    expect(bodyOf(call)).toEqual({ two_factor_token: 'tf_token_1', code: '123456' });
    expect(signedIn.username).toBe('alice');
    expect(tokenStore.getAccessToken()).toBe('access-2');
    expect(useAuthStore.getState().status).toBe('authenticated');
  });

  it('两步验证失败（401 invalid_two_factor）保持匿名且不写入令牌', async () => {
    fetchMock.mockResolvedValueOnce(jsonRes(401, {
      error: { code: 'UNAUTHENTICATED', message: '二次验证失败', details: { reason: 'invalid_two_factor' }, request_id: 'req_2' },
    }));
    await expect(useAuthStore.getState().loginTwoFactor('tf_token_1', '000000')).rejects.toMatchObject({
      status: 401, code: 'UNAUTHENTICATED', details: { reason: 'invalid_two_factor' },
    });
    expect(tokenStore.getAccessToken()).toBeNull();
    expect(useAuthStore.getState().status).toBe('anonymous');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('登录失败（401 需要验证码）不写入令牌且不触发刷新', async () => {
    fetchMock.mockResolvedValueOnce(jsonRes(401, {
      error: { code: 'UNAUTHENTICATED', message: '用户名或密码错误', details: { reason: 'invalid_credentials', captcha_required: true }, request_id: 'req_3' },
    }));
    await expect(useAuthStore.getState().login('alice', 'wrong')).rejects.toMatchObject({
      status: 401, details: { captcha_required: true, reason: 'invalid_credentials' },
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(tokenStore.getAccessToken()).toBeNull();
    expect(useAuthStore.getState().status).toBe('anonymous');
  });
});
