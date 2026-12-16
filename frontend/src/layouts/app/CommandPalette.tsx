import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import * as Dialog from '@radix-ui/react-dialog';
import { BellRing, CornerDownLeft, Radar, Search, SearchCode, Zap } from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { hasRole } from '@/lib/permissions';
import type { Role } from '@/types/api';
import { resolveSearchTarget } from '@/lib/search';
import { cn } from '@/lib/cn';
import { groupLabel, navRoutes } from '@/app/routes';
import { selectRole, useAuthStore } from '@/stores/auth';
import { useUiStore } from '@/stores/ui';

interface CommandItem {
  id: string;
  section: string;
  icon: LucideIcon;
  label: string;
  hint?: string;
  to: string;
  locked?: boolean;
}

/** 根据输入构建命令面板条目：意图解析（IP/域名/哈希/告警 UID…）+ 页面跳转 + 快捷入口 */
export function buildCommandItems(raw: string, role: Role | null | undefined): CommandItem[] {
  const q = raw.trim();
  if (!q) {
    return [
      { id: 'quick-screen', section: '快捷入口', icon: Radar, label: '进入态势大屏', hint: '/screen/overview', to: '/screen/overview' },
      { id: 'quick-search', section: '快捷入口', icon: SearchCode, label: '新建全流量回溯检索', hint: '/search', to: '/search' },
      { id: 'quick-alerts', section: '快捷入口', icon: BellRing, label: '打开告警中心', hint: '/alerts', to: '/alerts' },
      { id: 'quick-response', section: '快捷入口', icon: Zap, label: '响应处置', hint: '/response', to: '/response' },
    ];
  }
  const out: CommandItem[] = [];
  const target = resolveSearchTarget(q);
  if (target) {
    out.push({ id: 'intent', section: '检索', icon: SearchCode, label: `${target.label}`, hint: target.hint, to: target.to });
  }
  const lower = q.toLowerCase();
  const pages = navRoutes
    .filter((r) => {
      const label = (r.navLabel ?? r.title).toLowerCase();
      return (
        label.includes(lower) ||
        r.title.toLowerCase().includes(lower) ||
        r.path.toLowerCase().includes(lower) ||
        (r.keywords ?? '').toLowerCase().includes(lower) ||
        r.description.toLowerCase().includes(lower)
      );
    })
    .slice(0, 8);
  for (const r of pages) {
    out.push({
      id: `page:${r.path}`,
      section: '页面',
      icon: r.icon,
      label: r.navLabel ?? r.title,
      hint: `${groupLabel(r.group)} · ${r.path}`,
      to: r.path,
      locked: !hasRole(role, r.minRole),
    });
  }
  if (pages.length === 0) {
    out.push({
      id: 'fallback-search',
      section: '全流量回溯',
      icon: Search,
      label: `以「${q}」检索全流量`,
      hint: `/search?q=${encodeURIComponent(q)}`,
      to: `/search?q=${encodeURIComponent(q)}`,
    });
  }
  return out;
}

/**
 * 全局搜索命令面板（⌘K / Ctrl-K）：
 * 输入 IP / 域名 / 哈希 / URL / 告警 UID 等按意图直达；也支持按名称/关键字搜索页面。
 */
export function CommandPalette() {
  const open = useUiStore((s) => s.commandOpen);
  const setOpen = useUiStore((s) => s.setCommandOpen);
  const navigate = useNavigate();
  const role = useAuthStore(selectRole);
  const [query, setQuery] = useState('');
  const [index, setIndex] = useState(0);
  const listId = useId();
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setQuery('');
      setIndex(0);
    }
  }, [open]);

  const items = useMemo(() => buildCommandItems(query, role), [query, role]);

  useEffect(() => {
    setIndex(0);
  }, [query]);

  const safeIndex = items.length > 0 ? Math.min(index, items.length - 1) : 0;

  const run = (item: CommandItem | undefined) => {
    if (!item) return;
    setOpen(false);
    navigate(item.to);
  };

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (items.length === 0) return;
      setIndex((safeIndex + 1) % items.length);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (items.length === 0) return;
      setIndex((safeIndex - 1 + items.length) % items.length);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      run(items[safeIndex]);
    }
  };

  // 分组渲染
  const sections = useMemo(() => {
    const map = new Map<string, { item: CommandItem; idx: number }[]>();
    items.forEach((item, idx) => {
      const arr = map.get(item.section) ?? [];
      arr.push({ item, idx });
      map.set(item.section, arr);
    });
    return Array.from(map.entries());
  }, [items]);

  return (
    <Dialog.Root open={open} onOpenChange={setOpen}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-modal animate-tj-fade-in bg-scrim backdrop-blur-[3px]" />
        <Dialog.Content
          className="fixed left-1/2 top-[12vh] z-modal w-[min(660px,calc(100vw-32px))] -translate-x-1/2 animate-tj-pop-in overflow-hidden rounded-lg border border-line-2 bg-bg-1 shadow-overlay focus:outline-none"
          aria-label="全局搜索"
          aria-describedby={undefined}
          onKeyDown={onKeyDown}
        >
          <Dialog.Title className="sr-only">全局搜索</Dialog.Title>
          <Dialog.Description className="sr-only">
            输入 IP、域名、哈希、URL 或告警 UID 进行检索，或跳转到指定页面。
          </Dialog.Description>

          <div className="flex h-12 items-center gap-2.5 border-b border-line-1 px-4">
            <Search size={16} className="shrink-0 text-cyan-400" aria-hidden />
            <input
              ref={inputRef}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="输入 IP / 域名 / 哈希 / URL / 告警 UID，或搜索页面…"
              className="h-full min-w-0 flex-1 bg-transparent text-body text-ink-1 caret-cyan-400 placeholder:text-ink-4 focus:outline-none"
              role="combobox"
              aria-expanded="true"
              aria-controls={listId}
              aria-autocomplete="list"
              aria-activedescendant={items.length > 0 ? `${listId}-${safeIndex}` : undefined}
              spellCheck={false}
              autoComplete="off"
            />
            <kbd className="shrink-0 rounded-sm border border-line-1 px-1.5 py-0.5 font-mono text-[10px] leading-none text-ink-4">ESC</kbd>
          </div>

          <div id={listId} role="listbox" aria-label="搜索结果" className="tj-scroll max-h-[54vh] overflow-y-auto p-2">
            {items.length === 0 ? (
              <div className="px-3 py-10 text-center text-body text-ink-3">未找到匹配项</div>
            ) : (
              sections.map(([section, entries]) => (
                <div key={section} className="mb-1.5 last:mb-0">
                  <div className="px-2.5 pb-1 pt-1.5 text-[11px] font-medium tracking-[0.12em] text-ink-4">{section}</div>
                  <div role="group" aria-label={section} className="space-y-0.5">
                    {entries.map(({ item, idx }) => {
                      const Icon = item.icon;
                      const selected = idx === safeIndex;
                      return (
                        <div
                          key={item.id}
                          id={`${listId}-${idx}`}
                          role="option"
                          aria-selected={selected}
                          onMouseEnter={() => setIndex(idx)}
                          onMouseDown={(e) => e.preventDefault()}
                          onClick={() => run(item)}
                          className={cn(
                            'flex cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 transition-colors',
                            selected ? 'bg-[color-mix(in_srgb,var(--tj-cyan-500)_14%,transparent)]' : 'hover:bg-bg-2',
                          )}
                        >
                          <Icon size={15} className={cn('shrink-0', selected ? 'text-cyan-400' : 'text-ink-3')} aria-hidden />
                          <span className={cn('tj-truncate flex-1 text-body', selected ? 'text-ink-1' : 'text-ink-2')}>{item.label}</span>
                          {item.locked && <span className="shrink-0 rounded-sm bg-bg-3 px-1.5 py-0.5 text-[10px] text-ink-4">需管理员</span>}
                          {item.hint && <span className="hidden max-w-[220px] shrink-0 truncate font-mono text-[10px] text-ink-4 sm:block">{item.hint}</span>}
                          {selected && <CornerDownLeft size={13} className="shrink-0 text-cyan-400" aria-hidden />}
                        </div>
                      );
                    })}
                  </div>
                </div>
              ))
            )}
          </div>

          <div className="flex items-center justify-between gap-3 border-t border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-0)_60%,transparent)] px-4 py-2 text-caption text-ink-4">
            <div className="flex items-center gap-3">
              <span className="inline-flex items-center gap-1">
                <kbd className="rounded-sm border border-line-1 px-1 font-mono text-[10px]">↑</kbd>
                <kbd className="rounded-sm border border-line-1 px-1 font-mono text-[10px]">↓</kbd> 选择
              </span>
              <span className="inline-flex items-center gap-1">
                <kbd className="rounded-sm border border-line-1 px-1 font-mono text-[10px]">↵</kbd> 跳转
              </span>
              <span className="inline-flex items-center gap-1">
                <kbd className="rounded-sm border border-line-1 px-1 font-mono text-[10px]">esc</kbd> 关闭
              </span>
            </div>
            <span className="hidden sm:inline">支持 ip: / domain: / hash: / alert: / event: 等前缀</span>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
