import { describe, expect, it } from 'vitest';
import {
  DEFAULT_HASH_CHUNK_BYTES,
  HashAbortError,
  Sha256Stream,
  WEB_CRYPTO_MAX_BYTES,
  computeFileSha256,
  sha256Hex,
} from './sha256';

const EMPTY = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
const ABC = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
const FOX = 'd7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592';
const MILLION_A = 'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0';

function bytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 1) out[i] = (i * 31 + 7) & 0xff;
  return out;
}

describe('sha256 增量实现', () => {
  it('匹配标准测试向量（空串 / abc / 长句 / 1,000,000 个 a）', () => {
    expect(sha256Hex('')).toBe(EMPTY);
    expect(sha256Hex('abc')).toBe(ABC);
    expect(sha256Hex('The quick brown fox jumps over the lazy dog')).toBe(FOX);
    expect(sha256Hex(new Uint8Array(0))).toBe(EMPTY);
    const million = new Uint8Array(1_000_000).fill(97);
    expect(sha256Hex(million)).toBe(MILLION_A);
  });

  it('stream.update 分片与一次性摘要一致（覆盖 55/56/63/64/65/127/128/129 边界）', () => {
    for (const size of [1, 55, 56, 63, 64, 65, 127, 128, 129, 1000]) {
      const data = bytes(size);
      const whole = sha256Hex(data);
      for (const split of [1, 7, 32]) {
        const stream = new Sha256Stream();
        for (let i = 0; i < data.length; i += split) {
          stream.update(data.slice(i, i + split));
        }
        expect(stream.digestHex()).toBe(whole);
      }
    }
  });

  it('digestBytes 后再 digestHex 不改变状态外的结果', () => {
    const stream = new Sha256Stream();
    stream.update(new TextEncoder().encode('abc'));
    const hexBefore = stream.digestHex();
    const stream2 = new Sha256Stream();
    stream2.update(new TextEncoder().encode('abc'));
    const digest = stream2.digestBytes();
    expect(digest).toBeInstanceOf(Uint8Array);
    expect(digest).toHaveLength(32);
    expect(Array.from(digest).map((b) => b.toString(16).padStart(2, '0')).join('')).toBe(hexBefore);
    expect(hexBefore).toBe(ABC);
  });

  it('导出计算常量', () => {
    expect(DEFAULT_HASH_CHUNK_BYTES).toBe(1024 * 1024);
    expect(WEB_CRYPTO_MAX_BYTES).toBe(32 * 1024 * 1024);
  });
});

describe('computeFileSha256', () => {
  it('空 Blob 返回空摘要并上报 100%', async () => {
    const progress: number[] = [];
    const hex = await computeFileSha256(new Blob([]), { preferWebCrypto: false, onProgress: (p) => progress.push(p.percent) });
    expect(hex).toBe(EMPTY);
    expect(progress).toEqual([100]);
  });

  it('分片增量路径（preferWebCrypto:false）与标准摘要一致并逐片上报进度', async () => {
    const blob = new Blob([new Uint8Array(2000)]);
    const progress: { loaded: number; total: number; percent: number }[] = [];
    const hex = await computeFileSha256(blob, {
      preferWebCrypto: false,
      chunkSize: 300,
      yieldBetweenChunks: false,
      onProgress: (p) => progress.push(p),
    });
    expect(hex).toMatch(/^[0-9a-f]{64}$/);
    expect(hex).toBe(sha256Hex(new Uint8Array(2000)));
    expect(progress.length).toBeGreaterThan(1);
    expect(progress[progress.length - 1]).toEqual({ loaded: 2000, total: 2000, percent: 100 });
    for (let i = 1; i < progress.length; i += 1) {
      expect(progress[i].loaded).toBeGreaterThanOrEqual(progress[i - 1].loaded);
    }
  });

  it('默认路径（Web Crypto 可用时）与增量实现结果一致', async () => {
    const blob = new Blob([new TextEncoder().encode('abc')]);
    const hex = await computeFileSha256(blob);
    expect(hex).toBe(ABC);
  });

  it('已中止的 AbortSignal 抛出 AbortError', async () => {
    const controller = new AbortController();
    controller.abort();
    await expect(computeFileSha256(new Blob(['hello']), { preferWebCrypto: false, signal: controller.signal })).rejects.toMatchObject({
      name: 'AbortError',
    });
    await expect(computeFileSha256(new Blob(['hello']), { preferWebCrypto: false, signal: controller.signal })).rejects.toBeInstanceOf(HashAbortError);
  });

  it('分片读取中途取消会抛 AbortError', async () => {
    const controller = new AbortController();
    let aborted = false;
    await expect(
      computeFileSha256(new Blob([new Uint8Array(1200)]), {
        preferWebCrypto: false,
        chunkSize: 256,
        yieldBetweenChunks: false,
        signal: controller.signal,
        onProgress: () => {
          if (!aborted) {
            aborted = true;
            controller.abort();
          }
        },
      }),
    ).rejects.toMatchObject({ name: 'AbortError' });
  });
});
