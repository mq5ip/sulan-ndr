import { useEffect, useRef, useSyncExternalStore } from 'react';
import { realtime, type WsEvent, type WsStatus } from './ws';

/** 当前实时连接状态（connected / reconnecting / idle …） */
export function useWsStatus(): WsStatus {
  return useSyncExternalStore(realtime.subscribeStatus, realtime.getStatusSnapshot, realtime.getStatusSnapshot);
}

/** 订阅指定类型（或 '*' 全部）的 WS 事件；handler 始终读取最新引用 */
export function useWsEvent(types: string | string[] | '*', handler: (event: WsEvent) => void): void {
  const handlerRef = useRef(handler);
  handlerRef.current = handler;
  const key = Array.isArray(types) ? types.join('|') : types;
  useEffect(() => {
    const list = key === '*' ? null : key.split('|');
    return realtime.onEvent((event) => {
      if (!list || list.includes(event.type)) handlerRef.current(event);
    });
  }, [key]);
}
