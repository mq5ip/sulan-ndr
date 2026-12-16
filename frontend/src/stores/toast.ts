import { create } from 'zustand';

export type ToastKind = 'success' | 'error' | 'info' | 'warning';

export interface ToastItem {
  id: string;
  kind: ToastKind;
  title?: string;
  message: string;
  /** 毫秒；null 表示常驻（错误类默认常驻，需手动关闭） */
  duration: number | null;
  createdAt: number;
}

export interface ToastInput {
  kind?: ToastKind;
  title?: string;
  message: string;
  duration?: number | null;
}

interface ToastState {
  toasts: ToastItem[];
  push: (input: ToastInput) => string;
  dismiss: (id: string) => void;
  clear: () => void;
}

const DEFAULT_DURATION: Record<ToastKind, number | null> = {
  success: 3500,
  info: 4000,
  warning: 5000,
  error: null, // 错误常驻，需手动关闭
};

let seq = 0;

export const useToastStore = create<ToastState>((set) => ({
  toasts: [],
  push: (input) => {
    const id = `toast-${Date.now().toString(36)}-${++seq}`;
    const item: ToastItem = {
      id,
      kind: input.kind ?? 'info',
      title: input.title,
      message: input.message,
      duration: input.duration === undefined ? DEFAULT_DURATION[input.kind ?? 'info'] : input.duration,
      createdAt: Date.now(),
    };
    set((s) => ({ toasts: [...s.toasts.slice(-4), item] }));
    return id;
  },
  dismiss: (id) => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),
  clear: () => set({ toasts: [] }),
}));

// 800ms 内相同文案去重，避免批量失败刷屏
let lastKey = '';
let lastAt = 0;

function emit(input: ToastInput): string {
  const key = `${input.kind ?? 'info'}|${input.title ?? ''}|${input.message}`;
  const now = Date.now();
  if (key === lastKey && now - lastAt < 800) {
    const existing = useToastStore.getState().toasts;
    return existing.length ? existing[existing.length - 1].id : '';
  }
  lastKey = key;
  lastAt = now;
  return useToastStore.getState().push(input);
}

type ToastOpts = Omit<ToastInput, 'kind' | 'message'>;

/** 全局 Toast 命令式 API：可在任何模块（含非组件代码）中调用 */
export const toast = {
  success(message: string, opts: ToastOpts = {}): string {
    return emit({ ...opts, kind: 'success', message });
  },
  error(message: string, opts: ToastOpts = {}): string {
    return emit({ ...opts, kind: 'error', message });
  },
  info(message: string, opts: ToastOpts = {}): string {
    return emit({ ...opts, kind: 'info', message });
  },
  warning(message: string, opts: ToastOpts = {}): string {
    return emit({ ...opts, kind: 'warning', message });
  },
  custom(input: ToastInput): string {
    return emit(input);
  },
};
