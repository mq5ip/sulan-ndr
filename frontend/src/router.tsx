import { createBrowserRouter, Navigate, type RouteObject } from 'react-router-dom';
import AppLayout from '@/layouts/AppLayout';
import ScreenLayout from '@/layouts/ScreenLayout';
import LoginPage from '@/pages/login/LoginPage';
import ChangePasswordPage from '@/pages/login/ChangePasswordPage';
import NotFoundPage from '@/pages/errors/NotFoundPage';
import RouteErrorPage from '@/pages/errors/RouteErrorPage';
import { AuthGate, PublicOnly, RequireRole } from '@/app/guards';
import { allRoutes, screenNavRoutes, type RouteDef } from '@/app/routes';

function gated(route: RouteDef) {
  return (
    <RequireRole key={route.path} minRole={route.minRole}>
      {route.element}
    </RequireRole>
  );
}

function toRouteObject(route: RouteDef): RouteObject {
  return { path: route.path, element: gated(route) };
}

const screenPaths = new Set(screenNavRoutes.map((r) => r.path));
/** 控制台路由（20 个侧栏页面 + 4 个隐藏页：3 个详情页与账户安全） */
const consoleRoutes = allRoutes.filter((r) => !screenPaths.has(r.path));

/**
 * 路由表（与 src/app/routes.tsx 同一来源，顺序 = 侧栏顺序）：
 *  - /login          公开（已登录则回到 next / 控制台）
 *  - /change-password 需登录，允许 must_change_password 停留
 *  - 控制台            AuthGate + AppLayout（含 403 原地页、404 公开）
 *  - /screen/*         AuthGate + ScreenLayout（响应式视口，弹性重排）
 *  - /broadcasts       → /notifications?tab=broadcasts
 */
export const routes: RouteObject[] = [
  {
    path: '/login',
    element: (
      <PublicOnly>
        <LoginPage />
      </PublicOnly>
    ),
    errorElement: <RouteErrorPage />,
  },
  {
    path: '/change-password',
    element: (
      <AuthGate allowPasswordChange>
        <ChangePasswordPage />
      </AuthGate>
    ),
    errorElement: <RouteErrorPage />,
  },
  {
    element: (
      <AuthGate>
        <AppLayout />
      </AuthGate>
    ),
    errorElement: <RouteErrorPage />,
    children: [
      { index: true, element: <Navigate to="/dashboard" replace /> },
      ...consoleRoutes.map(toRouteObject),
      { path: '/broadcasts', element: <Navigate to="/notifications?tab=broadcasts" replace /> },
      { path: '/traffic', element: <Navigate to="/search?scope=flows" replace /> },
    ],
  },
  {
    element: (
      <AuthGate>
        <ScreenLayout />
      </AuthGate>
    ),
    errorElement: <RouteErrorPage />,
    children: screenNavRoutes.map(toRouteObject),
  },
  {
    path: '*',
    element: <NotFoundPage />,
    errorElement: <RouteErrorPage />,
  },
];

export const router = createBrowserRouter(routes);
export default router;
