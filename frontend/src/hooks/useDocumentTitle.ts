import { useEffect } from 'react';
import { APP_NAME } from '@/lib/version';

/** 设置浏览器标题："{title} · 溯澜 NDR" */
export function useDocumentTitle(title: string | null | undefined): void {
  useEffect(() => {
    const prev = document.title;
    document.title = title ? `${title} · ${APP_NAME}` : APP_NAME;
    return () => {
      document.title = prev;
    };
  }, [title]);
}
