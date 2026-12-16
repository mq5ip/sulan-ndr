import { useQuery } from '@tanstack/react-query';
import { systemApi } from '@/api/system';
import type { SystemFeatures, SystemInfo } from '@/types/api';
import { applyEditionFromSystemInfo, useIsReleaseEdition } from '@/lib/edition';

export const SYSTEM_INFO_KEY = ['system', 'info'] as const;

/**
 * 系统能力/特性（GET /system/info，viewer+）：demo_mode、tts_enabled 等。
 * 60s 内复用缓存；接口不可用时静默降级（features 为 null）。
 */
export function useSystemInfo() {
  const isRelease = useIsReleaseEdition();
  const query = useQuery<SystemInfo>({
    queryKey: SYSTEM_INFO_KEY,
    queryFn: async () => {
      const info = await systemApi.info();
      applyEditionFromSystemInfo(info);
      return info;
    },
    staleTime: 60_000,
    retry: 1,
    refetchOnWindowFocus: false,
  });
  const features: SystemFeatures | null = query.data?.features ?? null;
  return {
    info: query.data ?? null,
    features,
    // release 形态下永不展示演示标识（即使旧后端仍返回 demo_mode=true）
    demoMode: !isRelease && features?.demo_mode === true,
    ttsEnabled: features?.tts_enabled === true,
    isLoading: query.isLoading,
    isError: query.isError,
  };
}

/** 演示模式全局标记（登录页 / 壳层横幅共用） */
export const DEMO_BANNER_TEXT = '演示模式 · 数据为合成/模拟';
