import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const h = vi.hoisted(() => ({
  token: 'test-access-token',
  sessionListener: vi.fn(),
  refresh: vi.fn(),
}));

vi.mock('@/lib/backoff', () => ({ backoffDelay: () => 1000, WS_PING_INTERVAL_MS: 25000 }));
vi.mock('@/api/session', () => ({
  onSessionEvent: h.sessionListener,
  tokenStore: { getAccessToken: () => h.token },
}));
vi.mock('@/api/client', () => ({ API_BASE: '/api/v1', refreshSession: h.refresh }));

import { RealtimeClient } from './ws';

class FakeSocket {
  static OPEN = 1;
  static instances: FakeSocket[] = [];
  readyState = 0;
  url: string;
  sent: string[] = [];
  close = vi.fn();
  onopen: ((event: Event) => void) | null = null;
  onmessage: ((event: MessageEvent) => void) | null = null;
  onclose: ((event: CloseEvent) => void) | null = null;
  onerror: ((event: Event) => void) | null = null;
  constructor(url: string) {
    this.url = url;
    FakeSocket.instances.push(this);
  }
  send(data: string) { this.sent.push(data); }
  open() { this.readyState = 1; this.onopen?.(new Event('open')); }
  drop(code = 1006) { this.readyState = 3; this.onclose?.({ code } as CloseEvent); }
}

function ticketResponse(status = 200, ticket = 'ticket-fixture') {
  return { status, ok: status >= 200 && status < 300, json: async () => ({ ticket }) } as unknown as Response;
}

const NativeWebSocket = globalThis.WebSocket;
let client: RealtimeClient;

beforeEach(() => {
  vi.useFakeTimers();
  vi.clearAllMocks();
  h.token = 'test-access-token';
  h.refresh.mockResolvedValue(true);
  FakeSocket.instances = [];
  vi.stubGlobal('WebSocket', FakeSocket);
  client = new RealtimeClient();
});

afterEach(() => {
  client.stop();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});
afterAll(() => { if (NativeWebSocket) vi.stubGlobal('WebSocket', NativeWebSocket); });

describe('RealtimeClient 票据失败与连接恢复', () => {
  it('ticket 503 进入带原因的退避，重复 start 不重发票据、不重复建连', async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(ticketResponse(503))
      .mockResolvedValue(ticketResponse(200));
    vi.stubGlobal('fetch', fetchMock);
    client.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(client.getConnectionSnapshot()).toEqual({ status: 'reconnecting', issue: 'ticket' });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(FakeSocket.instances).toHaveLength(0);
    client.start();
    client.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(1000);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(FakeSocket.instances).toHaveLength(1);
    expect(client.getConnectionSnapshot()).toEqual({ status: 'reconnecting', issue: null });
    const onReconnected = vi.fn();
    client.onReconnected = onReconnected;
    FakeSocket.instances[0].open();
    expect(client.getConnectionSnapshot()).toEqual({ status: 'connected', issue: null });
    expect(onReconnected).not.toHaveBeenCalled();
    expect(FakeSocket.instances[0].url).toContain('ticket=ticket-fixture');
  });

  it('auth 失败不重试刷新循环；无令牌直接 disconnected/auth', async () => {
    const fetchMock = vi.fn().mockResolvedValue(ticketResponse(401));
    vi.stubGlobal('fetch', fetchMock);
    h.refresh.mockResolvedValue(false);
    client.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(h.refresh).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(client.getConnectionSnapshot()).toEqual({ status: 'reconnecting', issue: 'auth' });
    client.stop();
    expect(client.getConnectionSnapshot()).toEqual({ status: 'idle', issue: null });
    h.token = '';
    fetchMock.mockClear();
    client.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(client.getConnectionSnapshot()).toEqual({ status: 'disconnected', issue: 'auth' });
  });

  it('断开重连单飞：重复 start/旧 socket close 不追加请求，恢复后回调一次', async () => {
    const fetchMock = vi.fn().mockResolvedValue(ticketResponse());
    vi.stubGlobal('fetch', fetchMock);
    const onReconnected = vi.fn();
    client.onReconnected = onReconnected;
    client.start();
    await vi.advanceTimersByTimeAsync(0);
    const first = FakeSocket.instances[0];
    first.open();
    expect(client.getConnectionSnapshot()).toEqual({ status: 'connected', issue: null });
    first.drop(1006);
    expect(client.getConnectionSnapshot()).toEqual({ status: 'reconnecting', issue: 'connection' });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    client.start();
    client.start();
    first.drop(1006);
    await vi.advanceTimersByTimeAsync(500);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(500);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(FakeSocket.instances).toHaveLength(2);
    FakeSocket.instances[1].open();
    expect(client.getConnectionSnapshot()).toEqual({ status: 'connected', issue: null });
    expect(onReconnected).toHaveBeenCalledTimes(1);
    client.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(FakeSocket.instances).toHaveLength(2);
  });

  it('stop 使在途票据失效，回包不再创建 socket', async () => {
    let resolveTicket: (response: Response) => void = () => undefined;
    const pending = new Promise<Response>((resolve) => { resolveTicket = resolve; });
    const fetchMock = vi.fn().mockReturnValueOnce(pending).mockResolvedValue(ticketResponse());
    vi.stubGlobal('fetch', fetchMock);
    client.start();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    client.stop();
    resolveTicket(ticketResponse());
    await vi.advanceTimersByTimeAsync(0);
    expect(FakeSocket.instances).toHaveLength(0);
    expect(client.getConnectionSnapshot()).toEqual({ status: 'idle', issue: null });
  });

  it('4401 刷新失败提示 auth 且保持退避重连', async () => {
    const fetchMock = vi.fn().mockResolvedValue(ticketResponse());
    vi.stubGlobal('fetch', fetchMock);
    client.start();
    await vi.advanceTimersByTimeAsync(0);
    const first = FakeSocket.instances[0];
    first.open();
    h.refresh.mockResolvedValue(false);
    first.drop(4401);
    await vi.advanceTimersByTimeAsync(0);
    expect(h.refresh).toHaveBeenCalledTimes(1);
    expect(client.getConnectionSnapshot()).toEqual({ status: 'reconnecting', issue: 'auth' });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(1000);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(FakeSocket.instances).toHaveLength(2);
  });
});
