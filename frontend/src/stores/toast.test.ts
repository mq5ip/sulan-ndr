import { beforeEach, describe, expect, it } from 'vitest';
import { toast, useToastStore } from './toast';

const state = () => useToastStore.getState();

beforeEach(() => {
  state().clear();
});

describe('全局 Toast 仓库', () => {
  it('默认时长：success 3500 / info 4000 / warning 5000 / error 常驻', () => {
    toast.success('成功消息-A');
    toast.info('提示消息-B');
    toast.warning('警告消息-C');
    toast.error('错误消息-D');
    const t = state().toasts;
    expect(t).toHaveLength(4);
    expect(t.find((x) => x.message === '成功消息-A')?.duration).toBe(3500);
    expect(t.find((x) => x.message === '提示消息-B')?.duration).toBe(4000);
    expect(t.find((x) => x.message === '警告消息-C')?.duration).toBe(5000);
    expect(t.find((x) => x.message === '错误消息-D')?.duration).toBeNull();
    expect(t.find((x) => x.message === '错误消息-D')?.kind).toBe('error');
  });

  it('800ms 内相同文案去重，不重复入队', () => {
    const a = toast.info('重复文案-E');
    const b = toast.info('重复文案-E');
    expect(a).toBe(b);
    expect(state().toasts.filter((x) => x.message === '重复文案-E')).toHaveLength(1);
  });

  it('不同文案不去重；最多保留 5 条', () => {
    for (let i = 0; i < 7; i += 1) toast.custom({ kind: 'info', message: '批量消息-' + i });
    const t = state().toasts;
    expect(t.length).toBeLessThanOrEqual(5);
    expect(t[t.length - 1].message).toBe('批量消息-6');
  });

  it('支持自定义时长、标题与手动关闭', () => {
    const id = toast.error('自定义错误-F', { title: '操作失败', duration: 1200 });
    const item = state().toasts.find((x) => x.id === id);
    expect(item?.title).toBe('操作失败');
    expect(item?.duration).toBe(1200);
    state().dismiss(id);
    expect(state().toasts.find((x) => x.id === id)).toBeUndefined();
    state().clear();
    expect(state().toasts).toHaveLength(0);
  });
});
