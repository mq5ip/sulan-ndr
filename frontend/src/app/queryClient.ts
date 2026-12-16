import { QueryClient } from '@tanstack/react-query';
import { ApiError } from '@/api/client';

/**
 * 查询重试策略：
 * - 428 CONFIRMATION_REQUIRED / 4xx（除 429）不重试；
 * - 网络错误与 5xx 最多重试 1 次。
 */
export function shouldRetryQuery(failureCount: number, error: unknown): boolean {
  if (failureCount >= 1) return false;
  if (error instanceof ApiError) {
    if (error.isConfirmationRequired) return false;
    if (error.status >= 400 && error.status < 500 && error.status !== 429) return false;
  }
  return true;
}

export function createQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        retry: shouldRetryQuery,
        retryDelay: (attempt) => Math.min(800 * 2 ** attempt, 4000),
        refetchOnWindowFocus: false,
        staleTime: 10_000,
      },
      mutations: { retry: false },
    },
  });
}

/** 应用级 QueryClient 单例 */
export const queryClient = createQueryClient();
