import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, _resetRefreshStateForTest, apiFetch, buildQuery, errorMessage, refreshSession } from './client';
import { onSessionEvent, tokenStore, type SessionEvent } from './session';

function jsonRes(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  const merged: Record<string, string> = { 'content-type': 'application/json', ...headers };
  const map = new Map(Object.entries(merged).map(([k, v]) => [k.toLowerCase(), v]));
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (k: string) => map.get(k.toLowerCase()) ?? null },
    json: async () => body,
    text: async () => (typeof body === 'string' ? body : JSON.stringify(body)),
  } as unknown as Response;
}

const errBody = (code: string, message: string, details?: unknown) => ({
  error: { code, message, details, request_id: 'req_srv_1' },
});

const tokenBody = (access: string, refresh: string, must = false) => ({
  access_token: access,
  refresh_token: refresh,
  token_type: 'bearer',
  expires_in: 900,
  refresh_expires_in: 604800,
  must_change_password: must,
});

function headerOf(init: RequestInit | undefined, name: string): string | undefined {
  return (init?.headers as Record<string, string> | undefined)?.[name];
}

async function captureError(p: Promise<unknown>): Promise<ApiError> {
  try {
    await p;
  } catch (e) {
    if (e instanceof ApiError) return e;
    throw e;
  }
  throw new Error('期望请求失败，但实际成功');
}

let fetchMock: ReturnType<typeof vi.fn>;

beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal('fetch', fetchMock);
  tokenStore.clear();
  _resetRefreshStateForTest();
});

afterEach(() => {
  vi.unstubAllGlobals();
  tokenStore.clear();
  _resetRefreshStateForTest();
});

describe('buildQuery', () => {
  it('跳过空值并用逗号连接数组', () => {
    expect(buildQuery({ page: 1, q: '', severity: ['high', 'critical'], empty: null, flag: false })).toBe(
      '?page=1&severity=high%2Ccritical&flag=false',
    );
    expect(buildQuery()).toBe('');
    expect(buildQuery({ a: [] })).toBe('');
  });
});

describe('apiFetch 请求与鉴权', () => {
  it('自动附带 Bearer token 与 X-Request-ID', async () => {
    tokenStore.setFromResponse({ access_token: 'at-1', refresh_token: 'rt-1', must_change_password: false });
    fetchMock.mockResolvedValue(jsonRes(200, { items: [], total: 0 }));
    const data = await apiFetch<{ total: number }>('/alerts', { query: { page: 1, severity: ['high', 'low'] } });
    expect(data.total).toBe(0);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(String(url)).toBe('/api/v1/alerts?page=1&severity=high%2Clow');
    expect(init.method).toBe('GET');
    expect(headerOf(init, 'Authorization')).toBe('Bearer at-1');
    expect(headerOf(init, 'X-Request-ID')).toMatch(/^req_web_/);
  });

  it('base=root 走根路径且不带鉴权头（/health）', async () => {
    tokenStore.setFromResponse({ access_token: 'at-1', refresh_token: 'rt-1', must_change_password: false });
    fetchMock.mockResolvedValue(jsonRes(200, { status: 'ok' }));
    await apiFetch('/health', { base: 'root', auth: false, retryOn401: false });
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(String(url)).toBe('/health');
    expect(headerOf(init, 'Authorization')).toBeUndefined();
  });

  it('POST 请求序列化 JSON 并设置 Content-Type', async () => {
    fetchMock.mockResolvedValue(jsonRes(200, { ok: true }));
    await apiFetch('/auth/login', { method: 'POST', body: { username: 'admin', password: 'x' }, auth: false });
    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(init.method).toBe('POST');
    expect(JSON.parse(String(init.body))).toEqual({ username: 'admin', password: 'x' });
    expect(headerOf(init, 'Content-Type')).toBe('application/json');
  });

  it('204 返回 undefined', async () => {
    fetchMock.mockResolvedValue(jsonRes(204, null));
    await expect(apiFetch('/auth/logout', { method: 'POST' })).resolves.toBeUndefined();
  });

  it('网络异常 → NETWORK_ERROR（status 0）', async () => {
    fetchMock.mockRejectedValue(new TypeError('Failed to fetch'));
    const err = await captureError(apiFetch('/alerts'));
    expect(err.status).toBe(0);
    expect(err.code).toBe('NETWORK_ERROR');
    expect(err.isNetworkError).toBe(true);
    expect(err.message).toContain('无法连接服务器');
  });

  it('AbortError 原样抛出', async () => {
    const abort = new DOMException('Aborted', 'AbortError');
    fetchMock.mockRejectedValue(abort);
    await expect(apiFetch('/alerts')).rejects.toBe(abort);
  });
});

describe('apiFetch 错误处理', () => {
  it('解析统一错误体为 ApiError', async () => {
    fetchMock.mockResolvedValue(jsonRes(404, errBody('NOT_FOUND', '告警不存在'), { 'x-request-id': 'hdr-id' }));
    const err = await captureError(apiFetch('/alerts/1'));
    expect(err.status).toBe(404);
    expect(err.code).toBe('NOT_FOUND');
    expect(err.message).toBe('告警不存在');
    expect(err.requestId).toBe('req_srv_1');
    expect(err.isNotFound).toBe(true);
  });

  it('非 JSON 错误体回退为状态码默认值', async () => {
    fetchMock.mockResolvedValue({
      ok: false,
      status: 502,
      headers: { get: () => null },
      json: async () => {
        throw new Error('not json');
      },
      text: async () => 'Bad Gateway',
    } as unknown as Response);
    const err = await captureError(apiFetch('/alerts'));
    expect(err.status).toBe(502);
    expect(err.code).toBe('HTTP_502');
    expect(err.message).toContain('502');
  });

  it('422 字段错误映射（同字段取第一条）', async () => {
    fetchMock.mockResolvedValue(
      jsonRes(
        422,
        errBody('VALIDATION_ERROR', '参数校验失败', [
          { field: 'new_password', message: '密码强度不足' },
          { field: 'new_password', message: '重复的提示' },
          { field: 'current_password', message: '当前密码错误' },
        ]),
      ),
    );
    const err = await captureError(apiFetch('/auth/change-password', { method: 'POST', body: {} }));
    expect(err.status).toBe(422);
    expect(err.fieldErrors).toEqual({ new_password: '密码强度不足', current_password: '当前密码错误' });
  });

  it('429 解析 Retry-After', async () => {
    fetchMock.mockResolvedValue(jsonRes(429, errBody('RATE_LIMITED', '尝试过于频繁，请稍后再试'), { 'retry-after': '12' }));
    const err = await captureError(apiFetch('/auth/login', { method: 'POST', body: {}, auth: false, retryOn401: false }));
    expect(err.status).toBe(429);
    expect(err.code).toBe('RATE_LIMITED');
    expect(err.retryAfter).toBe(12);
  });

  it('428 二次确认错误保留 isConfirmationRequired 与 reason', async () => {
    fetchMock.mockResolvedValue(jsonRes(428, errBody('CONFIRMATION_REQUIRED', '该操作需要二次确认', { reason: 'missing' })));
    const err = await captureError(apiFetch('/system/services/ndr-core/restart', { method: 'POST' }));
    expect(err.isConfirmationRequired).toBe(true);
    expect(err.reason).toBe('missing');
    expect(err.status).toBe(428);
  });

  it('403 PASSWORD_CHANGE_REQUIRED 广播 password_required 并标记会话', async () => {
    tokenStore.setFromResponse({ access_token: 'at-1', refresh_token: 'rt-1', must_change_password: false });
    fetchMock.mockResolvedValue(jsonRes(403, errBody('FORBIDDEN', '必须先修改密码', { reason: 'PASSWORD_CHANGE_REQUIRED' })));
    const events: SessionEvent[] = [];
    const off = onSessionEvent((e) => events.push(e));
    try {
      const err = await captureError(apiFetch('/alerts'));
      expect(err.status).toBe(403);
      expect(err.isPasswordChangeRequired).toBe(true);
      expect(err.isForbidden).toBe(true);
      expect(events.map((e) => e.type)).toContain('password_required');
      expect(tokenStore.getMustChangePassword()).toBe(true);
    } finally {
      off();
    }
  });
});

describe('401 单飞刷新与重试', () => {
  it('并发 401 共享一次 /auth/refresh，各自只重试一次', async () => {
    tokenStore.setFromResponse({ access_token: 'at-old', refresh_token: 'rt-1', must_change_password: false });
    let refreshCalls = 0;
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      const auth = headerOf(init, 'Authorization');
      if (String(url).endsWith('/auth/refresh')) {
        refreshCalls += 1;
        await new Promise((r) => setTimeout(r, 10));
        return jsonRes(200, tokenBody('at-new', 'rt-2'));
      }
      if (auth === 'Bearer at-new') return jsonRes(200, { ok: true, url: String(url) });
      return jsonRes(401, errBody('UNAUTHENTICATED', '未登录或登录已过期'));
    });
    const [a, b] = await Promise.all([
      apiFetch<{ ok: boolean; url: string }>('/alerts'),
      apiFetch<{ ok: boolean; url: string }>('/incidents'),
    ]);
    expect(a.ok).toBe(true);
    expect(b.ok).toBe(true);
    expect(refreshCalls).toBe(1);
    expect(tokenStore.getAccessToken()).toBe('at-new');
    expect(tokenStore.getRefreshToken()).toBe('rt-2');
    const refreshCall = fetchMock.mock.calls.find(([u]) => String(u).endsWith('/auth/refresh'));
    expect(JSON.parse(String((refreshCall?.[1] as RequestInit).body))).toEqual({ refresh_token: 'rt-1' });
  });

  it('刷新失败（401）清空会话并广播 expired，原请求抛 401', async () => {
    tokenStore.setFromResponse({ access_token: 'at-old', refresh_token: 'rt-bad', must_change_password: false });
    fetchMock.mockImplementation(async (url: string) => {
      if (String(url).endsWith('/auth/refresh')) return jsonRes(401, errBody('UNAUTHENTICATED', 'refresh token 无效'));
      return jsonRes(401, errBody('UNAUTHENTICATED', '未登录或登录已过期'));
    });
    const events: SessionEvent[] = [];
    const off = onSessionEvent((e) => events.push(e));
    try {
      const err = await captureError(apiFetch('/alerts'));
      expect(err.status).toBe(401);
      expect(err.isUnauthenticated).toBe(true);
      expect(tokenStore.getAccessToken()).toBeNull();
      expect(events.map((e) => e.type)).toContain('expired');
      const refreshCalls = fetchMock.mock.calls.filter(([u]) => String(u).endsWith('/auth/refresh')).length;
      expect(refreshCalls).toBe(1);
      // 刷新失败时不重放原请求：仅 原请求 1 次 + /auth/refresh 1 次
      expect(fetchMock.mock.calls.filter(([u]) => String(u) === '/api/v1/alerts').length).toBe(1);
    } finally {
      off();
    }
  });

  it('/auth/* 接口的 401 不触发刷新', async () => {
    fetchMock.mockResolvedValue(jsonRes(401, errBody('UNAUTHENTICATED', '用户名或密码错误')));
    const err = await captureError(apiFetch('/auth/login', { method: 'POST', body: { username: 'a', password: 'b' }, auth: false, retryOn401: false }));
    expect(err.status).toBe(401);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('retryOn401=false 的请求 401 直接抛错', async () => {
    fetchMock.mockResolvedValue(jsonRes(401, errBody('UNAUTHENTICATED', '未登录')));
    await captureError(apiFetch('/auth/me', { retryOn401: false }));
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('refreshSession 无 refresh_token 时立即失败并清理会话', async () => {
    const events: SessionEvent[] = [];
    const off = onSessionEvent((e) => events.push(e));
    try {
      await expect(refreshSession()).resolves.toBe(false);
      expect(events.map((e) => e.type)).toContain('expired');
    } finally {
      off();
    }
  });
});

describe('errorMessage', () => {
  it('优先返回 ApiError.message，其次 Error.message，最后回退文案', () => {
    expect(errorMessage(new ApiError({ status: 403, code: 'FORBIDDEN', message: '无权操作' }), '回退')).toBe('无权操作');
    expect(errorMessage(new Error('出错了'), '回退')).toBe('出错了');
    expect(errorMessage('未知', '回退')).toBe('回退');
  });
});
