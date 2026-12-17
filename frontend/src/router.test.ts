import { describe, expect, it } from 'vitest';
import { routes } from './router';

describe('console redirects', () => {
  it('/traffic 兼容跳转到全流量检索页', () => {
    const layout = routes.find((r) => Array.isArray(r.children) && r.children.some((c) => c.path === '/broadcasts'));
    const redirect = layout?.children?.find((c) => c.path === '/traffic');
    expect(redirect).toBeTruthy();
    const element = redirect?.element as { props?: { to?: string; replace?: boolean } } | undefined;
    expect(element?.props?.to).toBe('/search?scope=flows');
    expect(element?.props?.replace).toBe(true);
  });
});
