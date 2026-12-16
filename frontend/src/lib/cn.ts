import { clsx, type ClassValue } from 'clsx';
import { extendTailwindMerge } from 'tailwind-merge';

/**
 * tailwind-merge 需要知道本项目自定义的 fontSize token，
 * 否则会把 text-body / text-caption 等误判为「文字颜色」并在与 text-ink-* 合并时丢弃。
 * 与 tailwind.config.js 的 fontSize 扩展保持同步。
 */
const FONT_SIZES = [
  'caption',
  'small',
  'body',
  'h2',
  'h1',
  'display',
  'kpi',
  'screen-body',
  'screen-h2',
  'screen-h1',
  'screen-display',
  'screen-kpi',
  'screen-small',
];

const twMerge = extendTailwindMerge({
  extend: {
    classGroups: {
      'font-size': [{ text: FONT_SIZES }],
    },
  },
});

/** 合并 Tailwind 类名（条件类 + 冲突消解） */
export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}
