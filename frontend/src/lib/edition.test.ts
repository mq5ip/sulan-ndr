import { beforeEach, describe, expect, it, vi } from 'vitest';
import { systemApi } from '@/api/system';
import {
  applyEditionFromSystemInfo,
  buildEditionFromEnv,
  editionFromSystemInfo,
  editionLabel,
  loadEdition,
  normalizeEdition,
  resolveEdition,
  useEditionStore,
} from './edition';

vi.mock('@/api/system', () => ({
  systemApi: { version: vi.fn(), health: vi.fn() },
}));

const versionMock = vi.mocked(systemApi.version);
const healthMock = vi.mocked(systemApi.health);

beforeEach(() => {
  versionMock.mockReset();
  healthMock.mockReset();
  useEditionStore.setState({ edition: 'standard', serverEdition: null, loaded: false });
});

describe('edition 归一化与判定', () => {
  it('normalizeEdition 识别 release / standard 别名，未知返回 null', () => {
    expect(normalizeEdition('release')).toBe('release');
    expect(normalizeEdition(' PROD ')).toBe('release');
    expect(normalizeEdition('production')).toBe('release');
    expect(normalizeEdition('standard')).toBe('standard');
    expect(normalizeEdition('demo')).toBe('standard');
    expect(normalizeEdition('development')).toBe('standard');
    expect(normalizeEdition('')).toBeNull();
    expect(normalizeEdition('enterprise')).toBeNull();
    expect(normalizeEdition(null)).toBeNull();
    expect(normalizeEdition(42)).toBeNull();
  });

  it('buildEditionFromEnv：显式 VITE_EDITION 优先，否则 PROD 默认 release / 非 PROD 默认 standard', () => {
    expect(buildEditionFromEnv({ VITE_EDITION: 'release', PROD: false })).toBe('release');
    expect(buildEditionFromEnv({ VITE_EDITION: 'demo', PROD: true })).toBe('standard');
    expect(buildEditionFromEnv({ VITE_EDITION: 'unknown', PROD: true })).toBe('release');
    expect(buildEditionFromEnv({ PROD: false })).toBe('standard');
    expect(buildEditionFromEnv({})).toBe('standard');
  });

  it('resolveEdition：服务端 edition 覆盖构建期默认，缺失或未知时回退', () => {
    expect(resolveEdition({ serverEdition: 'standard', env: { PROD: true } })).toBe('standard');
    expect(resolveEdition({ serverEdition: 'release', env: { PROD: false } })).toBe('release');
    expect(resolveEdition({ serverEdition: 'weird', env: { PROD: true } })).toBe('release');
    expect(resolveEdition({ serverEdition: null, env: { PROD: false } })).toBe('standard');
  });

  it('editionFromSystemInfo 兼容顶层与 app.edition', () => {
    expect(editionFromSystemInfo({ edition: 'release' } as never)).toBe('release');
    expect(editionFromSystemInfo({ app: { edition: 'standard' } } as never)).toBe('standard');
    expect(editionFromSystemInfo(null)).toBeNull();
    expect(editionFromSystemInfo({} as never)).toBeNull();
  });

  it('editionLabel 中文标签', () => {
    expect(editionLabel('release')).toBe('正式版');
    expect(editionLabel('standard')).toBe('标准版');
  });
});

describe('loadEdition', () => {
  it('优先使用 /version 的 edition，命中后不再请求 /health', async () => {
    versionMock.mockResolvedValue({ edition: 'release' } as never);
    await expect(loadEdition({ force: true })).resolves.toBe('release');
    expect(healthMock).not.toHaveBeenCalled();
    expect(useEditionStore.getState()).toMatchObject({ edition: 'release', serverEdition: 'release', loaded: true });
  });

  it('/version 缺少 edition 时回退 /health', async () => {
    versionMock.mockResolvedValue({ app: { edition: '' } } as never);
    healthMock.mockResolvedValue({ edition: 'standard' } as never);
    await expect(loadEdition({ force: true })).resolves.toBe('standard');
    expect(healthMock).toHaveBeenCalledTimes(1);
    expect(useEditionStore.getState()).toMatchObject({ edition: 'standard', serverEdition: 'standard', loaded: true });
  });

  it('两个接口均失败时保留构建期默认 edition 并标记 loaded', async () => {
    versionMock.mockRejectedValue(new Error('version down'));
    healthMock.mockRejectedValue(new Error('health down'));
    await expect(loadEdition({ force: true })).resolves.toBe('standard');
    expect(useEditionStore.getState()).toMatchObject({ edition: 'standard', serverEdition: null, loaded: true });
  });

  it('applyEditionFromSystemInfo 同步服务端 edition，忽略无 edition 的响应', () => {
    applyEditionFromSystemInfo({ edition: 'release' } as never);
    expect(useEditionStore.getState().edition).toBe('release');
    useEditionStore.setState({ edition: 'standard', serverEdition: null, loaded: false });
    applyEditionFromSystemInfo({ app: {} } as never);
    expect(useEditionStore.getState().edition).toBe('standard');
    expect(useEditionStore.getState().loaded).toBe(false);
  });
});