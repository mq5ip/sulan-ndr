// 版本形态（edition）判定：release（正式发行版）隐藏全部演示入口；standard（标准/演示版）保持演示能力。
// 判定优先级：后端 /version（或 /health）或 /system/info 的 edition > 构建期 VITE_EDITION > import.meta.env.PROD（正式构建默认 release）。
import { create } from 'zustand';
import { systemApi } from '@/api/system';
import type { SystemInfo } from '@/types/api';

export type Edition = 'release' | 'standard';

export interface EditionBuildEnv {
  PROD?: boolean;
  VITE_EDITION?: string;
}

/** 归一化 edition 取值；未知值返回 null（交由下一优先级判定）。 */
export function normalizeEdition(raw: unknown): Edition | null {
  if (typeof raw !== 'string') return null;
  const v = raw.trim().toLowerCase();
  if (!v) return null;
  if (v === 'release' || v === 'prod' || v === 'production') return 'release';
  if (v === 'standard' || v === 'demo' || v === 'dev' || v === 'development') return 'standard';
  return null;
}

/** 构建期默认形态：VITE_EDITION 显式指定优先；否则正式构建（import.meta.env.PROD）默认 release，开发/测试默认 standard。 */
export function buildEditionFromEnv(env?: EditionBuildEnv): Edition {
  const explicit = normalizeEdition(env?.VITE_EDITION ?? (import.meta.env.VITE_EDITION as string | undefined));
  if (explicit) return explicit;
  const prod = env && env.PROD !== undefined ? env.PROD : Boolean(import.meta.env.PROD);
  return prod ? 'release' : 'standard';
}

/** 综合判定：服务端 edition 优先，缺失时回退构建期默认值。 */
export function resolveEdition(args: { serverEdition?: unknown; env?: EditionBuildEnv } = {}): Edition {
  return normalizeEdition(args.serverEdition) ?? buildEditionFromEnv(args.env);
}

/** 从 /system/info 响应中提取 edition（兼容顶层与 app.edition）。 */
export function editionFromSystemInfo(info?: Pick<SystemInfo, 'edition' | 'app'> | null): Edition | null {
  if (!info) return null;
  return normalizeEdition(info.edition) ?? normalizeEdition((info.app as { edition?: unknown } | undefined)?.edition);
}

export function editionLabel(edition: Edition): string {
  return edition === 'release' ? '正式版' : '标准版';
}

interface EditionState {
  edition: Edition;
  serverEdition: Edition | null;
  loaded: boolean;
  setServerEdition: (raw: unknown) => void;
  markLoaded: () => void;
  reset: () => void;
}

const initialEdition = resolveEdition();

export const useEditionStore = create<EditionState>((set) => ({
  edition: initialEdition,
  serverEdition: null,
  loaded: false,
  setServerEdition: (raw) => {
    const normalized = normalizeEdition(raw);
    if (normalized) set({ edition: normalized, serverEdition: normalized, loaded: true });
    else set({ loaded: true });
  },
  markLoaded: () => set({ loaded: true }),
  reset: () => set({ edition: initialEdition, serverEdition: null, loaded: false }),
}));

let inflight: Promise<Edition> | null = null;

/**
 * 启动时拉取公共 /version（缺失 edition 时再试 /health）以确定运行形态。
 * 失败时保留构建期默认值；可在后续调用中重试。
 */
export function loadEdition(opts: { force?: boolean } = {}): Promise<Edition> {
  if (inflight && !opts.force) return inflight;
  const run = (async (): Promise<Edition> => {
    const apply = (raw: unknown) => {
      const normalized = normalizeEdition(raw);
      if (normalized) {
        useEditionStore.getState().setServerEdition(normalized);
        return normalized;
      }
      return null;
    };
    let resolved: Edition | null = null;
    try {
      const v = await systemApi.version();
      resolved = apply(v?.edition) ?? apply((v as { app?: { edition?: unknown } } | undefined)?.app?.edition);
    } catch {
      // 忽略：继续尝试 /health 或回退构建期默认形态
    }
    if (!resolved) {
      try {
        const h = await systemApi.health();
        resolved = apply(h?.edition);
      } catch {
        // 忽略：保留构建期默认形态
      }
    }
    if (!resolved) useEditionStore.getState().markLoaded();
    return useEditionStore.getState().edition;
  })();
  inflight = run;
  void run.finally(() => {
    if (inflight === run) inflight = null;
  });
  return run;
}

/** 消费受保护接口 /system/info 的 edition 字段（可选同步）。 */
export function applyEditionFromSystemInfo(info?: Pick<SystemInfo, 'edition' | 'app'> | null): void {
  const ed = editionFromSystemInfo(info);
  if (ed) useEditionStore.getState().setServerEdition(ed);
}

/** React hook：当前版本形态（release 时隐藏全部演示入口）。 */
export function useEdition(): { edition: Edition; isRelease: boolean; loaded: boolean } {
  const edition = useEditionStore((s) => s.edition);
  const loaded = useEditionStore((s) => s.loaded);
  return { edition, isRelease: edition === 'release', loaded };
}

export function useIsReleaseEdition(): boolean {
  return useEditionStore((s) => s.edition === 'release');
}
