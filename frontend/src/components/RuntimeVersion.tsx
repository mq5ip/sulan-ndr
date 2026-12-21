import { useQuery } from '@tanstack/react-query';
import { systemApi } from '@/api/system';
import { APP_NAME_EN, resolveRuntimeVersion } from '@/lib/version';
import { cn } from '@/lib/cn';
import type { VersionInfo } from '@/types/api';

/** 与 AboutPage 共享的公开 /version 查询键。 */
export const RUNTIME_VERSION_KEY = ['public', 'version'] as const;

export function useRuntimeVersion() {
  const query = useQuery<VersionInfo>({
    queryKey: RUNTIME_VERSION_KEY,
    queryFn: () => systemApi.version(),
    staleTime: 5 * 60_000,
    retry: 1,
    refetchOnWindowFocus: false,
  });
  const resolved = resolveRuntimeVersion(query.data);
  return {
    ...resolved,
    isLoading: query.isLoading,
    isError: query.isError,
    error: query.error,
    query,
  };
}

export interface RuntimeVersionLabelProps {
  layout?: 'inline' | 'stacked';
  /** @deprecated 构建号不再在界面展示；保留此 prop 以兼容既有调用方。 */
  showBuild?: boolean;
  testId?: string;
  className?: string;
}

/**
 * 运行时版本标签：只展示 GET /version 返回的短版本号（如 v1.0.15），不在界面渲染构建号；
 * build 仍保留在 data-build 与 useRuntimeVersion 中供诊断使用。接口不可达或字段缺失时回退到前端版本，
 * 并通过 data-version-source 标明来源。
 */
export function RuntimeVersionLabel({ layout = 'inline', testId = 'runtime-version', className }: RuntimeVersionLabelProps) {
  const { version, build, source, isLoading } = useRuntimeVersion();
  const title =
    source === 'runtime'
      ? `运行时版本 v${version}（来自 GET /version）`
      : isLoading
        ? '正在读取运行时版本（/version）…'
        : `后端 /version 暂不可用，显示前端版本 v${version}`;
  if (layout === 'stacked') {
    return (
      <span
        data-testid={testId}
        data-version-source={source}
        data-build={build ?? ''}
        title={title}
        className={cn('flex min-w-0 flex-col gap-0.5 whitespace-nowrap', className)}
      >
        <span className="flex items-center justify-between gap-3">
          <span>{APP_NAME_EN}</span>
          <span className="text-ink-2">v{version}</span>
        </span>
      </span>
    );
  }
  return (
    <span
      data-testid={testId}
      data-version-source={source}
      data-build={build ?? ''}
      title={title}
      className={cn('inline-flex min-w-0 items-center gap-1.5 whitespace-nowrap', className)}
    >
      <span>v{version}</span>
    </span>
  );
}
