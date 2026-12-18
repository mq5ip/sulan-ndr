import { Component, Fragment, type ErrorInfo, type ReactNode } from 'react';
import { RotateCcw, TriangleAlert } from 'lucide-react';
import { Button } from '@/components/ui/Button';

interface Props {
  children: ReactNode;
  /** 路由/页面标识：变化时自动清除错误并重新挂载子树（例如 location.pathname） */
  resetKey?: string | number;
  /** 是否展示折叠的错误详情；默认仅开发环境展示，生产环境不泄露内部错误信息 */
  showDetails?: boolean;
}

interface State {
  error: Error | null;
  componentStack: string;
  /** 每次重试或 resetKey 变化递增，强制卸载并重新挂载内容子树 */
  renderKey: number;
  resetKey: string | number | undefined;
}

/**
 * 内容区错误边界：渲染异常时保留侧栏 / 顶栏，仅内容区降级为错误面板。
 * 路由切换通过 resetKey 自动复位；「重试渲染」递增 renderKey 真正重新挂载子树。
 */
export class PageErrorBoundary extends Component<Props, State> {
  constructor(props: Props) {
    super(props);
    this.state = { error: null, componentStack: '', renderKey: 0, resetKey: props.resetKey };
  }

  static getDerivedStateFromError(error: Error): Partial<State> {
    return { error, componentStack: '' };
  }

  static getDerivedStateFromProps(nextProps: Props, prevState: State): Partial<State> | null {
    if (nextProps.resetKey !== prevState.resetKey) {
      return {
        error: null,
        componentStack: '',
        renderKey: prevState.renderKey + 1,
        resetKey: nextProps.resetKey,
      };
    }
    return null;
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    // 仅记录到控制台，供开发/运维排查；不吞掉错误
    console.error('[PageErrorBoundary] 渲染异常:', error, info.componentStack);
    if (this.state.error) {
      this.setState({ componentStack: info.componentStack || '' });
    }
  }

  private handleRetry = (): void => {
    this.setState((prev) => ({ error: null, componentStack: '', renderKey: prev.renderKey + 1 }));
  };

  render(): ReactNode {
    const { error, componentStack, renderKey } = this.state;
    if (!error) {
      return <Fragment key={renderKey}>{this.props.children}</Fragment>;
    }
    const showDetails = this.props.showDetails ?? Boolean(import.meta.env.DEV);
    const errorName = error.name || 'Error';
    const errorMessage = error.message || String(error);
    return (
      <div
        role="alert"
        data-testid="page-error-boundary"
        className="mx-auto mt-10 flex max-w-[560px] flex-col items-center rounded-lg border border-line-1 bg-bg-2 px-8 py-10 text-center"
      >
        <div className="flex h-12 w-12 items-center justify-center rounded-full border border-[color-mix(in_srgb,var(--tj-danger)_40%,transparent)] bg-cinnabar-soft text-cinnabar-400">
          <TriangleAlert size={22} aria-hidden />
        </div>
        <p className="mt-4 font-mono text-caption tracking-[0.24em] text-ink-4">COMPONENT FAULT</p>
        <h2 className="mt-2 text-h1 text-ink-1">页面内容渲染出错</h2>
        <p className="mt-3 text-body text-ink-2">该区域被错误边界隔离，侧栏与导航仍可正常使用。可尝试重试渲染或刷新页面。</p>
        {showDetails ? (
          <details
            className="mt-4 w-full rounded-md border border-line-1 bg-bg-0 px-3 py-2 text-left"
            data-testid="page-error-details"
          >
            <summary className="cursor-pointer select-none text-caption text-ink-3">错误详情（仅开发环境）</summary>
            <div className="mt-2 space-y-1 font-mono text-small text-ink-2">
              <div className="break-all" data-testid="page-error-name">错误类型：{errorName}</div>
              <div className="break-all" data-testid="page-error-message">错误信息：{errorMessage}</div>
            </div>
            {componentStack ? (
              <pre
                className="mt-2 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded border border-line-1 bg-bg-1 p-2 font-mono text-[11px] leading-5 text-ink-4"
                data-testid="page-error-stack"
              >
                {componentStack}
              </pre>
            ) : null}
          </details>
        ) : (
          <p className="mt-4 text-small text-ink-3">如需进一步排查，请联系管理员查看服务端日志。</p>
        )}
        <div className="mt-6 flex items-center gap-2">
          <Button variant="primary" icon={<RotateCcw size={14} />} onClick={this.handleRetry}>
            重试渲染
          </Button>
          <Button variant="secondary" onClick={() => window.location.reload()}>
            刷新页面
          </Button>
        </div>
      </div>
    );
  }
}

export default PageErrorBoundary;
