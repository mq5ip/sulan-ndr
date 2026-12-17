import { Component, type ReactNode } from 'react';
import { RotateCcw } from 'lucide-react';
import { Button } from '@/components/ui/Button';
import { Spinner } from '@/components/ui/Skeleton';

/** 路由懒加载占位：保留布局框架（侧栏/顶栏/大屏外壳），只在内容区显示加载态，避免切页闪白。 */
export function RouteLoading({ label = '页面加载中…' }: { label?: string }) {
  return (
    <div
      role="status"
      aria-live="polite"
      data-testid="route-loading"
      className="flex min-h-[45vh] w-full flex-1 flex-col items-center justify-center gap-3 bg-bg-0/40 text-ink-3"
    >
      <Spinner size={22} />
      <span className="font-mono text-caption tracking-[0.18em]">{label}</span>
      <span className="sr-only">正在加载页面资源</span>
    </div>
  );
}

/** 不同浏览器对 dynamic import 失败的报错文案不同（Chrome/Firefox/Safari/Vite CSS 预加载）。 */
const CHUNK_ERROR_PATTERN =
  /Failed to fetch dynamically imported module|error loading dynamically imported module|Importing a module script failed|Unable to preload CSS|Loading chunk [\w-]+ failed|ChunkLoadError/i;

export function isChunkLoadError(error: unknown): boolean {
  if (error == null) return false;
  const message = error instanceof Error ? error.message : typeof error === 'string' ? error : '';
  return CHUNK_ERROR_PATTERN.test(message);
}

interface Props {
  children: ReactNode;
  /** 仅用于测试注入；默认整页刷新，取回最新 index.html 及其引用的新 chunk hash。 */
  onReload?: () => void;
  /** 路由变化（location.pathname）时清除错误态，避免导航到其他页面仍显示旧错误。 */
  resetKey?: string;
}

interface State {
  error: Error | null;
  resetKey?: string;
}

/**
 * 路由分包加载失败兜底：发布后旧 chunk 被替换 / 弱网抖动时，dynamic import 会 reject。
 * 只有 chunk 加载类错误会落到「页面资源加载失败」并给「重新加载」按钮；
 * 其他渲染错误原样抛回 React Router 的 errorElement（RouteErrorPage），不改变既有错误页契约。
 */
export class RouteChunkErrorBoundary extends Component<Props, State> {
  state: State = { error: null, resetKey: this.props.resetKey };

  static getDerivedStateFromProps(nextProps: Props, prevState: State): Partial<State> | null {
    if (nextProps.resetKey !== prevState.resetKey) {
      return { error: null, resetKey: nextProps.resetKey };
    }
    return null;
  }

  static getDerivedStateFromError(error: unknown): State {
    // 保留当前 resetKey：否则下一次 getDerivedStateFromProps 会误判路由变化并把错误态清掉。
    return { error: error instanceof Error ? error : new Error(String(error)) };
  }

  componentDidCatch(error: unknown): void {
    if (isChunkLoadError(error)) console.warn('[RouteChunk] 页面资源加载失败:', error);
  }

  private handleReload = (): void => {
    if (this.props.onReload) this.props.onReload();
    else window.location.reload();
  };

  render(): ReactNode {
    const { error } = this.state;
    if (!error) return this.props.children;
    if (!isChunkLoadError(error)) throw error;
    return (
      <div
        role="alert"
        data-testid="route-chunk-error"
        className="mx-auto mt-10 flex max-w-[560px] flex-col items-center rounded-lg border border-line-1 bg-bg-2 px-8 py-10 text-center"
      >
        <p className="font-mono text-caption tracking-[0.24em] text-ink-4">RESOURCE LOAD FAILED</p>
        <h2 className="mt-2 text-h1 text-ink-1">页面资源加载失败</h2>
        <p className="mt-3 text-body text-ink-2">
          版本更新或网络波动可能导致页面资源未加载完成，请重新加载以获取最新页面。
        </p>
        <div className="mt-6 flex items-center gap-2">
          <Button variant="primary" icon={<RotateCcw size={14} />} onClick={this.handleReload}>
            重新加载
          </Button>
        </div>
      </div>
    );
  }
}

export default RouteChunkErrorBoundary;
