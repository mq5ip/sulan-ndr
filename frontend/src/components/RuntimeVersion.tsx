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
  showBuild?: boolean;
  testId?: string;
  className?: string;
}

/**
 * 运行时版本标签：优先展示 GET /version 返回的后端版本与构建编号；
 * 接口不可达或字段缺失时回退到前端构建版本，并通过 data-version-source 标明来源。
 */
export function RuntimeVersionLabel({ layout = 'inline', showBuild = true, testId = 'runtime-version', className }: RuntimeVersionLabelProps) {
  const { version, build, source, isLoading } = useRuntimeVersion();
  const title =
    source === 'runtime'
      ? `运行时版本 v${version}${build ? ` · build ${build}` : ''}（来自 GET /version）`
      : isLoading
        ? '正在读取运行时版本（/version）…'
        : `后端 /version 暂不可用，显示前端构建版本 v${version}`;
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
        <span className="flex items-center justify-between gap-3 text-ink-4">
          <span>build</span>
          <span>{build ?? '—'}</span>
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
      {showBuild && build ? <span className="text-ink-4">build {build}</span> : null}
    </span>
  );
}