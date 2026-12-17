import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const baseCss = readFileSync(resolve(__dirname, 'base.css'), 'utf-8');

describe('scroll container styles', () => {
  it('global .tj-scroll never blocks wheel chaining to the page scroller', () => {
    const block = baseCss.match(/\.tj-scroll\s*\{[^}]*\}/)?.[0] ?? '';
    expect(block).toContain('overflow: auto');
    expect(block).not.toMatch(/overscroll-behavior\s*:\s*contain/);
    expect(block).toMatch(/overscroll-behavior\s*:\s*auto/);
  });
});
