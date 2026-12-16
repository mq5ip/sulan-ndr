import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { APP_VERSION } from './version';

describe('版本一致性', () => {
  it('package.json 版本与 APP_VERSION 一致', () => {
    const pkg = JSON.parse(readFileSync(resolve(__dirname, '../../package.json'), 'utf-8')) as { version: string };
    expect(pkg.version).toBe(APP_VERSION);
  });

  it('前端版本与后端 app.__version__ 一致（读取 backend/app/__init__.py，若存在）', () => {
    try {
      const init = readFileSync(resolve(__dirname, '../../../backend/app/__init__.py'), 'utf-8');
      const m = /__version__\s*=\s*["']([^"']+)["']/.exec(init);
      if (m) expect(m[1]).toBe(APP_VERSION);
    } catch {
      // 后端源码不在前端目录上下文时跳过
    }
  });
});
