import { useEffect } from 'react';
import { RouterProvider } from 'react-router-dom';
import { QueryClientProvider } from '@tanstack/react-query';
import { TooltipProvider } from '@/components/ui/Tooltip';
import { Toaster } from '@/components/ui/Toaster';
import { RealtimeBridge } from '@/app/RealtimeBridge';
import { queryClient } from '@/app/queryClient';
import { useAuthStore } from '@/stores/auth';
import { initAppearance } from '@/stores/appearance';
import { router } from '@/router';

/** 外观引导：应用持久化的主题/密度/字号/动效偏好，并监听系统主题与跨标签同步 */
function AppearanceBootstrap() {
  useEffect(() => initAppearance(), []);
  return null;
}

/** 启动引导：有令牌时调用 /auth/me 恢复会话（store 内部单飞，StrictMode 双挂载只发一次） */
function SessionBootstrap() {
  const bootstrap = useAuthStore((s) => s.bootstrap);
  useEffect(() => {
    void bootstrap();
  }, [bootstrap]);
  return null;
}

/**
 * 应用根：查询缓存 → 提示层 → 会话引导 → 实时桥 → 路由 → 全局 Toast。
 * Toaster 放在路由之外，登录页/改密页/大屏同样可收到通知。
 */
export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <TooltipProvider delayDuration={200}>
        <AppearanceBootstrap />
        <SessionBootstrap />
        <RealtimeBridge />
        <RouterProvider router={router} />
        <Toaster />
      </TooltipProvider>
    </QueryClientProvider>
  );
}
