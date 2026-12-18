// 溯澜 NDR WebSocket 单例（docs/API.md §19）
// - 先 POST /api/v1/auth/ws-ticket 换取一次性票据（30s、单次），再连接 /api/v1/ws?ticket=<ticket>
//   （不把长期 access token 放进 URL：URL 会落入代理/访问日志与浏览器历史）
// - 25s 心跳 {"action":"ping"}；断线指数退避 1s→2s→…→30s（±20% 抖动）
// - 4401（凭据失效）：单飞 refresh 后立即重连；刷新失败则广播 expired（回登录页）
// - 重连成功后回调 onReconnected（由 RealtimeBridge 触发快照重取）
import { backoffDelay, WS_PING_INTERVAL_MS } from '@/lib/backoff';
import { onSessionEvent, tokenStore } from '@/api/session';
import { API_BASE, refreshSession } from '@/api/client';

export type WsStatus = 'idle' | 'connecting' | 'connected' | 'reconnecting' | 'disconnected';
/** 实时推送降级原因：ticket=取票据失败/网络或5xx；auth=未登录或凭据失效；connection=已获票据但通道中断。 */
export type WsIssue = 'ticket' | 'auth' | 'connection' | null;
export interface WsConnectionSnapshot { status: WsStatus; issue: WsIssue }

export const WS_TOPICS = [
  'alerts',
  'incidents',
  'broadcasts',
  'probes',
  'capture',
  'responses',
  'notifications',
  'ai',
  'stats',
  'signatures',
  'logs',
] as const;

export type WsTopic = (typeof WS_TOPICS)[number];

export interface WsEvent<T = unknown> {
  type: string;
  event_id?: string;
  topic?: string;
  timestamp?: string;
  data?: T;
  [key: string]: unknown;
}

export type WsEventListener = (event: WsEvent) => void;
export type WsStatusListener = (status: WsStatus) => void;

function wsUrl(ticket: string): string {
  const proto = typeof window !== 'undefined' && window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const host = typeof window !== 'undefined' ? window.location.host : '127.0.0.1:8000';
  return `${proto}//${host}/api/v1/ws?ticket=${encodeURIComponent(ticket)}`;
}

export class RealtimeClient {
  private ws: WebSocket | null = null;
  private status: WsStatus = 'idle';
  private shouldRun = false;
  private attempt = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private pingTimer: ReturnType<typeof setInterval> | null = null;
  private topics: string[] = [...WS_TOPICS];
  private eventListeners = new Set<WsEventListener>();
  private statusListeners = new Set<WsStatusListener>();
  private everConnected = false;
  private disposed = false;
  private connectSeq = 0;
  private ticketInFlight = false;
  private issue: WsIssue = null;
  private snapshot: WsConnectionSnapshot = { status: 'idle', issue: null };

  constructor() {
    // 任意 API 调用的刷新成功后：若正在退避等待，立即重连
    onSessionEvent((event) => {
      if (event.type === 'refreshed' && this.shouldRun && this.ws === null && this.reconnectTimer !== null) {
        this.clearReconnectTimer();
        this.open();
      }
      if (event.type === 'expired') {
        this.stop();
        this.setIssue('auth');
        this.setStatus('disconnected');
      }
    });
  }

  getStatus(): WsStatus {
    return this.status;
  }

  /** 开始（幂等）：登录成功后调用 */
  start(): void {
    if (this.disposed) return;
    // 幂等：重连退避/票据请求/握手进行中再次 start（例如鉴权状态刷新）不得重置退避或再发票据。
    if (this.shouldRun && (this.ws || this.ticketInFlight || this.reconnectTimer !== null
      || this.status === 'connected' || this.status === 'connecting' || this.status === 'reconnecting')) return;
    this.shouldRun = true;
    this.attempt = 0;
    this.clearReconnectTimer();
    this.setIssue(null);
    this.open();
  }

  /** 停止并清理（登出/未登录） */
  stop(): void {
    this.shouldRun = false;
    this.connectSeq += 1;
    this.ticketInFlight = false;
    this.clearTimers();
    this.attempt = 0;
    this.setIssue(null);
    if (this.ws) {
      const ws = this.ws;
      this.ws = null;
      this.detach(ws);
      try {
        ws.close(1000, 'client_stop');
      } catch {
        /* ignore */
      }
    }
    if (this.status !== 'idle') this.setStatus('idle');
  }

  /** 替换订阅主题并发送 subscribe 帧（服务端语义：替换集合） */
  subscribeTopics(topics: readonly string[]): void {
    this.topics = [...topics];
    this.sendJson({ action: 'subscribe', topics: this.topics });
  }

  onEvent(listener: WsEventListener): () => void {
    this.eventListeners.add(listener);
    return () => {
      this.eventListeners.delete(listener);
    };
  }

  onStatus(listener: WsStatusListener): () => void {
    this.statusListeners.add(listener);
    return () => {
      this.statusListeners.delete(listener);
    };
  }

  /** React useSyncExternalStore 需要稳定引用 */
  subscribeStatus = (listener: () => void): (() => void) => {
    return this.onStatus(listener);
  };

  getStatusSnapshot = (): WsStatus => this.status;

  /** 稳定的连接快照，供 useWsConnection 显示票据/连接降级。 */
  getConnectionSnapshot = (): WsConnectionSnapshot => this.snapshot;
  subscribeConnection = (listener: () => void): (() => void) => this.onStatus(listener as WsStatusListener);

  /** 标记：重连成功（供 RealtimeBridge 订阅） */
  onReconnected?: () => void;

  private setStatus(next: WsStatus): void {
    if (this.status === next) return;
    this.status = next;
    this.publish();
  }

  private setIssue(next: WsIssue): void {
    if (this.issue === next) return;
    this.issue = next;
    this.publish();
  }

  private publish(): void {
    if (this.snapshot.status === this.status && this.snapshot.issue === this.issue) return;
    this.snapshot = { status: this.status, issue: this.issue };
    this.statusListeners.forEach((fn) => {
      try {
        fn(this.status);
      } catch {
        /* ignore */
      }
    });
  }

  private open(): void {
    if (!this.shouldRun) return;
    const token = tokenStore.getAccessToken();
    if (!token) {
      this.shouldRun = false;
      this.setIssue('auth');
      this.setStatus('disconnected');
      return;
    }
    if (this.ticketInFlight) return;
    this.setStatus(this.everConnected || this.attempt > 0 ? 'reconnecting' : 'connecting');
    const seq = ++this.connectSeq;
    this.ticketInFlight = true;
    void this.openWithTicket(seq).finally(() => {
      if (seq === this.connectSeq) this.ticketInFlight = false;
    });
  }

  /** 换取一次性 WS 票据；网络失败或票据无效返回 null；401 时单飞刷新后重试一次。 */
  private async fetchWsTicket(retryOn401: boolean): Promise<{ ticket: string | null; issue: WsIssue }> {
    const doFetch = (): Promise<Response> =>
      fetch(`${API_BASE}/auth/ws-ticket`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${tokenStore.getAccessToken() ?? ''}` },
      });
    let res: Response;
    try {
      res = await doFetch();
      if (res.status === 401 && retryOn401) {
        const refreshed = await refreshSession();
        if (!refreshed) return { ticket: null, issue: 'auth' };
        res = await doFetch();
      }
      if (!res.ok) return { ticket: null, issue: res.status === 401 || res.status === 403 ? 'auth' : 'ticket' };
      const body = (await res.json()) as { ticket?: unknown };
      return typeof body.ticket === 'string' && body.ticket ? { ticket: body.ticket, issue: null } : { ticket: null, issue: 'ticket' };
    } catch {
      return { ticket: null, issue: 'ticket' };
    }
  }

  private async openWithTicket(seq: number): Promise<void> {
    const { ticket, issue } = await this.fetchWsTicket(true);
    if (!this.shouldRun || seq !== this.connectSeq) return;
    if (!ticket) {
      this.setIssue(issue ?? 'ticket');
      this.scheduleReconnect();
      return;
    }
    this.setIssue(null);
    this.ticketInFlight = false;
    let ws: WebSocket;
    try {
      ws = new WebSocket(wsUrl(ticket));
    } catch {
      this.setIssue('connection');
      this.scheduleReconnect();
      return;
    }
    this.ws = ws;

    ws.onopen = () => {
      if (this.ws !== ws) return;
      this.attempt = 0;
      this.clearReconnectTimer();
      const wasReconnect = this.everConnected;
      this.everConnected = true;
      this.setIssue(null);
      this.setStatus('connected');
      // 默认订阅全部主题；服务端同样默认全部，但显式发送以支持重连后恢复子集
      this.sendJson({ action: 'subscribe', topics: this.topics });
      this.startPing();
      if (wasReconnect && this.onReconnected) {
        try {
          this.onReconnected();
        } catch {
          /* ignore */
        }
      }
    };

    ws.onmessage = (ev: MessageEvent) => {
      if (this.ws !== ws) return;
      if (typeof ev.data !== 'string') return;
      let msg: unknown;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }
      if (!msg || typeof msg !== 'object') return;
      const event = msg as WsEvent;
      if (typeof event.type !== 'string') return;
      if (event.type === 'pong') return;
      this.eventListeners.forEach((fn) => {
        try {
          fn(event);
        } catch {
          /* 单个监听器异常不影响其他订阅者 */
        }
      });
    };

    ws.onclose = (ev: CloseEvent) => {
      if (this.ws !== ws) return;
      this.ws = null;
      this.clearPing();
      if (!this.shouldRun) {
        this.setStatus('idle');
        return;
      }
      if (ev.code === 4401) {
        void this.handleUnauthorized();
        return;
      }
      this.setIssue('connection');
      this.scheduleReconnect();
    };

    ws.onerror = () => {
      // 错误后浏览器会触发 onclose，这里不重复处理
    };
  }

  private async handleUnauthorized(): Promise<void> {
    // 凭据失效：先单飞刷新，再立即重连；网络原因失败则退避重试
    this.setStatus('reconnecting');
    const ok = await refreshSession();
    if (!this.shouldRun) return;
    if (ok) {
      this.open();
      return;
    }
    // 若 refreshSession 因 401/403 失败，会广播 expired → 上面的订阅已 stop 本客户端
    if (!this.shouldRun) return;
    this.setIssue('auth');
    this.scheduleReconnect();
  }

  private scheduleReconnect(): void {
    if (!this.shouldRun) return;
    // 同一时刻只保留一个退避定时器，重复 close/error 不重置退避次数。
    if (this.reconnectTimer !== null) return;
    this.setStatus('reconnecting');
    const delay = backoffDelay(this.attempt);
    this.attempt += 1;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.open();
    }, delay);
  }

  private startPing(): void {
    this.clearPing();
    this.pingTimer = setInterval(() => {
      this.sendJson({ action: 'ping' });
    }, WS_PING_INTERVAL_MS);
  }

  private clearPing(): void {
    if (this.pingTimer !== null) {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private clearTimers(): void {
    this.clearPing();
    this.clearReconnectTimer();
  }

  private sendJson(payload: Record<string, unknown>): void {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    try {
      this.ws.send(JSON.stringify(payload));
    } catch {
      /* 发送失败由 onclose 处理 */
    }
  }

  private detach(ws: WebSocket): void {
    ws.onopen = null;
    ws.onmessage = null;
    ws.onclose = null;
    ws.onerror = null;
  }
}

export const realtime = new RealtimeClient();
