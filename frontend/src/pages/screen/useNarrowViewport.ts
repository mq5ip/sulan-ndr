import { useEffect, useState } from 'react';

/** 与 Tailwind xl 断点一致：小于 1280px 的布局不允许浮动卡片遮住 3D 主体。 */
export const NARROW_SCREEN_QUERY = '(max-width: 1279px)';

export function matchesNarrowViewport(query: string = NARROW_SCREEN_QUERY): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  try {
    return window.matchMedia(query).matches;
  } catch {
    return false;
  }
}

/** 响应式媒体查询订阅；纯布局提示，不替代 CSS，也不参与 3D 相机状态。 */
export function useNarrowViewport(query: string = NARROW_SCREEN_QUERY): boolean {
  const [narrow, setNarrow] = useState(() => matchesNarrowViewport(query));
  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    let mq: MediaQueryList;
    try {
      mq = window.matchMedia(query);
    } catch {
      return;
    }
    const update = () => setNarrow(mq.matches);
    update();
    if (typeof mq.addEventListener === 'function') {
      mq.addEventListener('change', update);
      return () => mq.removeEventListener('change', update);
    }
    mq.addListener(update);
    return () => mq.removeListener(update);
  }, [query]);
  return narrow;
}
