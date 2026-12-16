// 浏览器端 SHA-256：小文件使用 Web Crypto SubtleCrypto，大文件（>32 MiB）使用分片增量实现，
// 避免一次性读取整个升级包阻塞/占满内存；计算在后台异步进行并上报进度，不替代服务端校验。

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** 小文件优先使用 Web Crypto 的阈值（字节）。 */
export const WEB_CRYPTO_MAX_BYTES = 32 * 1024 * 1024;
export const DEFAULT_HASH_CHUNK_BYTES = 1024 * 1024;

function rotr(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

function toHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

/** 增量 SHA-256 流（FIPS 180-4），支持任意长度输入与分片 update。 */
export class Sha256Stream {
  private readonly h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  private readonly buffer = new Uint8Array(64);
  private readonly w = new Uint32Array(64);
  private bufferLen = 0;
  private totalBytes = 0;
  private finalized = false;

  private compress(block: Uint8Array): void {
    const w = this.w;
    for (let i = 0; i < 16; i += 1) {
      const j = i * 4;
      w[i] = ((block[j] << 24) | (block[j + 1] << 16) | (block[j + 2] << 8) | block[j + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i += 1) {
      const w15 = w[i - 15];
      const w2 = w[i - 2];
      const s0 = (rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >>> 3)) >>> 0;
      const s1 = (rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = this.h[0];
    let b = this.h[1];
    let c = this.h[2];
    let d = this.h[3];
    let e = this.h[4];
    let f = this.h[5];
    let g = this.h[6];
    let h = this.h[7];
    for (let i = 0; i < 64; i += 1) {
      const S1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const temp1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const temp2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    this.h[0] = (this.h[0] + a) >>> 0;
    this.h[1] = (this.h[1] + b) >>> 0;
    this.h[2] = (this.h[2] + c) >>> 0;
    this.h[3] = (this.h[3] + d) >>> 0;
    this.h[4] = (this.h[4] + e) >>> 0;
    this.h[5] = (this.h[5] + f) >>> 0;
    this.h[6] = (this.h[6] + g) >>> 0;
    this.h[7] = (this.h[7] + h) >>> 0;
  }

  update(data: Uint8Array): this {
    if (this.finalized) throw new Error('Sha256Stream 已完成，不能继续写入');
    let offset = 0;
    if (this.bufferLen > 0) {
      const take = Math.min(64 - this.bufferLen, data.length);
      this.buffer.set(data.subarray(0, take), this.bufferLen);
      this.bufferLen += take;
      offset += take;
      if (this.bufferLen === 64) {
        this.compress(this.buffer);
        this.bufferLen = 0;
      }
    }
    while (offset + 64 <= data.length) {
      this.compress(data.subarray(offset, offset + 64));
      offset += 64;
    }
    if (offset < data.length) {
      this.buffer.set(data.subarray(offset), this.bufferLen);
      this.bufferLen = data.length - offset;
    }
    this.totalBytes += data.length;
    return this;
  }

  digestBytes(): Uint8Array {
    if (this.finalized) throw new Error('Sha256Stream 已完成，不能重复摘要');
    const bitLen = this.totalBytes * 8;
    const high = Math.floor(bitLen / 0x100000000) >>> 0;
    const low = bitLen >>> 0;
    const padLen = this.bufferLen < 56 ? 56 - this.bufferLen : 120 - this.bufferLen;
    const pad = new Uint8Array(padLen + 8);
    pad[0] = 0x80;
    pad[padLen] = (high >>> 24) & 0xff;
    pad[padLen + 1] = (high >>> 16) & 0xff;
    pad[padLen + 2] = (high >>> 8) & 0xff;
    pad[padLen + 3] = high & 0xff;
    pad[padLen + 4] = (low >>> 24) & 0xff;
    pad[padLen + 5] = (low >>> 16) & 0xff;
    pad[padLen + 6] = (low >>> 8) & 0xff;
    pad[padLen + 7] = low & 0xff;
    this.update(pad);
    this.finalized = true;
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i += 1) {
      const v = this.h[i];
      out[i * 4] = (v >>> 24) & 0xff;
      out[i * 4 + 1] = (v >>> 16) & 0xff;
      out[i * 4 + 2] = (v >>> 8) & 0xff;
      out[i * 4 + 3] = v & 0xff;
    }
    return out;
  }

  digestHex(): string {
    return toHex(this.digestBytes());
  }
}

export function sha256Hex(input: Uint8Array | string): string {
  const data = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  return new Sha256Stream().update(data).digestHex();
}

export class HashAbortError extends Error {
  constructor() {
    super('SHA256 计算已取消');
    this.name = 'AbortError';
  }
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) throw new HashAbortError();
}

async function readSlice(blob: Blob): Promise<ArrayBuffer> {
  if (typeof (blob as Blob).arrayBuffer === 'function') {
    return blob.arrayBuffer();
  }
  return new Promise<ArrayBuffer>((resolve, reject) => {
    const fr = new FileReader();
    fr.onload = () => resolve(fr.result as ArrayBuffer);
    fr.onerror = () => reject(fr.error ?? new Error('读取文件分片失败'));
    fr.readAsArrayBuffer(blob);
  });
}

function yieldToMain(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

function bufferToHex(buffer: ArrayBuffer): string {
  return toHex(new Uint8Array(buffer));
}

export interface Sha256Progress {
  loaded: number;
  total: number;
  /** 0–100 */
  percent: number;
}

export interface FileSha256Options {
  chunkSize?: number;
  onProgress?: (progress: Sha256Progress) => void;
  signal?: AbortSignal;
  /** false 强制使用分片增量实现（测试/无 SubtleCrypto 环境） */
  preferWebCrypto?: boolean;
  /** 分片之间让出主线程（默认仅大于 4 MiB 且存在多分片时启用） */
  yieldBetweenChunks?: boolean;
}

/**
 * 计算 Blob/File 的实际 SHA-256 十六进制摘要。
 * - ≤32 MiB 且存在 crypto.subtle：分片读取收集后调用 Web Crypto digest；
 * - 大文件：分片读取 + 增量 SHA-256，逐片上报进度并让出主线程，可被 AbortSignal 取消。
 */
export async function computeFileSha256(file: Blob, options: FileSha256Options = {}): Promise<string> {
  const chunkSize = Math.max(1, Math.floor(options.chunkSize ?? DEFAULT_HASH_CHUNK_BYTES));
  const total = file.size;
  const report = (loaded: number, percentOverride?: number) => {
    if (!options.onProgress) return;
    const percent = percentOverride ?? (total > 0 ? Math.min(100, Math.floor((loaded / total) * 100)) : 100);
    options.onProgress({ loaded, total, percent });
  };
  throwIfAborted(options.signal);
  if (total === 0) {
    report(0, 100);
    return sha256Hex(new Uint8Array(0));
  }
  const yieldChunks = options.yieldBetweenChunks ?? total > 4 * 1024 * 1024;
  const subtle = typeof globalThis.crypto !== 'undefined' ? globalThis.crypto.subtle : undefined;
  const canWebCrypto =
    options.preferWebCrypto !== false &&
    total <= WEB_CRYPTO_MAX_BYTES &&
    Boolean(subtle && typeof subtle.digest === 'function');

  if (canWebCrypto) {
    try {
      const buffer = new Uint8Array(total);
      let offset = 0;
      while (offset < total) {
        throwIfAborted(options.signal);
        const end = Math.min(offset + chunkSize, total);
        const ab = await readSlice(file.slice(offset, end));
        buffer.set(new Uint8Array(ab), offset);
        offset = end;
        report(offset, Math.min(95, Math.floor((offset / total) * 95)));
        if (yieldChunks) await yieldToMain();
      }
      throwIfAborted(options.signal);
      const digest = await subtle!.digest('SHA-256', buffer);
      throwIfAborted(options.signal);
      report(total, 100);
      return bufferToHex(digest);
    } catch (err) {
      if ((err as { name?: string } | null)?.name === 'AbortError') throw err;
      // SubtleCrypto 不可用/失败时回退到分片增量实现
    }
  }

  const stream = new Sha256Stream();
  let offset = 0;
  while (offset < total) {
    throwIfAborted(options.signal);
    const end = Math.min(offset + chunkSize, total);
    const ab = await readSlice(file.slice(offset, end));
    stream.update(new Uint8Array(ab));
    offset = end;
    report(offset);
    if (yieldChunks) await yieldToMain();
  }
  throwIfAborted(options.signal);
  report(total, 100);
  return stream.digestHex();
}
