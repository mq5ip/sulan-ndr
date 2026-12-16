import { useMemo, type ReactNode } from 'react';
import { cn } from '@/lib/cn';
import { CopyButton } from './CopyButton';

const JSON_TOKEN_RE = /("(?:\\u[a-fA-F0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g;

function looksLikeJson(code: string): boolean {
  const t = code.trim();
  if (!(t.startsWith('{') || t.startsWith('['))) return false;
  try {
    JSON.parse(t);
    return true;
  } catch {
    return false;
  }
}

function highlightJsonLine(line: string): ReactNode[] {
  const out: ReactNode[] = [];
  let last = 0;
  let i = 0;
  let m: RegExpExecArray | null;
  JSON_TOKEN_RE.lastIndex = 0;
  while ((m = JSON_TOKEN_RE.exec(line)) !== null) {
    if (m.index > last) out.push(line.slice(last, m.index));
    const text = m[0];
    let cls = 'text-ink-1';
    if (text.startsWith('"')) {
      cls = /:\s*$/.test(text) ? 'text-cyan-400' : 'text-gold-500';
    } else if (text === 'true' || text === 'false') {
      cls = 'text-simulated';
    } else if (text === 'null') {
      cls = 'text-ink-4';
    } else {
      cls = 'text-sev-high';
    }
    out.push(
      <span key={i++} className={cls}>
        {text}
      </span>,
    );
    last = JSON_TOKEN_RE.lastIndex;
  }
  if (last < line.length) out.push(line.slice(last));
  return out;
}

export interface CodeBlockProps {
  code: string;
  /** 文件/字段名，显示在头部左侧 */
  filename?: string;
  language?: string;
  highlight?: 'auto' | 'json' | 'none';
  lineNumbers?: boolean;
  copyable?: boolean;
  maxHeight?: number | string;
  wrap?: boolean;
  className?: string;
}

/** TjCodeBlock / CodeViewer：等宽 12px、可复制、JSON 语法高亮、可选行号、默认最大高 320 */
export function CodeBlock({
  code,
  filename,
  language = 'json',
  highlight = 'auto',
  lineNumbers = false,
  copyable = true,
  maxHeight = 320,
  wrap = false,
  className,
}: CodeBlockProps) {
  const source = useMemo(() => (typeof code === 'string' ? code : code == null ? '' : String(code)), [code]);
  const lines = useMemo(() => source.replace(/\r\n/g, '\n').split('\n'), [source]);
  const json = highlight === 'json' || (highlight === 'auto' && looksLikeJson(source));
  const showHeader = Boolean(filename) || copyable;
  const maxH = typeof maxHeight === 'number' ? `${maxHeight}px` : maxHeight;

  return (
    <div className={cn('overflow-hidden rounded-md border border-line-1 bg-bg-0', className)}>
      {showHeader ? (
        <div className="flex h-8 items-center justify-between gap-2 border-b border-line-1 bg-bg-2 px-3">
          <span className="truncate font-mono text-caption text-ink-3">
            {filename ?? language}
            {filename ? <span className="ml-2 text-ink-4">{language}</span> : null}
          </span>
          {copyable ? <CopyButton text={source} label="复制内容" /> : null}
        </div>
      ) : null}
      <div className="tj-scroll overflow-auto" style={{ maxHeight: maxH }}>
        <pre className={cn('m-0 p-3 font-mono text-small leading-5 text-ink-2', wrap ? 'whitespace-pre-wrap break-all' : 'whitespace-pre')}>
          {lineNumbers ? (
            <code className="grid grid-cols-[auto_1fr] gap-x-4">
              {lines.map((line, i) => (
                <span key={i} className="contents">
                  <span className="select-none text-right text-ink-4" aria-hidden>
                    {i + 1}
                  </span>
                  <span>{json ? highlightJsonLine(line) : line || ' '}</span>
                </span>
              ))}
            </code>
          ) : (
            <code>{json ? lines.map((line, i) => <span key={i}>{highlightJsonLine(line)}{i < lines.length - 1 ? '\n' : ''}</span>) : source}</code>
          )}
        </pre>
      </div>
    </div>
  );
}

export { CodeBlock as CodeViewer };
