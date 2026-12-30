import { describe, expect, it } from 'vitest';
import { ApiError } from '@/api/client';
import {
  defaultRestartPolicy,
  extractTaskFieldErrors,
  flowAppProtocolLabel,
  flowDirectionLabel,
  isTaskActiveStatus,
  normalizeRestartPolicy,
  recentRangeIso,
  restartPolicyLabel,
  restartPolicyShort,
  taskProgressText,
} from './captureUtils';

describe('restart policy helpers', () => {
  it('normalizes unknown values to none', () => {
    expect(normalizeRestartPolicy('on_boot')).toBe('on_boot');
    expect(normalizeRestartPolicy('none')).toBe('none');
    expect(normalizeRestartPolicy(null)).toBe('none');
    expect(normalizeRestartPolicy('always')).toBe('none');
  });

  it('formats short and full labels', () => {
    expect(restartPolicyShort('on_boot')).toBe('随服务恢复');
    expect(restartPolicyShort('none')).toBe('不自动恢复');
    expect(restartPolicyShort(undefined)).toBe('不自动恢复');
    expect(restartPolicyLabel('on_boot')).toBe('随服务启动自动恢复（on_boot）');
    expect(restartPolicyLabel('none')).toBe('不自动恢复（none）');
  });

  it('derives backend default restart policy', () => {
    expect(defaultRestartPolicy('live', true)).toBe('on_boot');
    expect(defaultRestartPolicy('live', false)).toBe('none');
    expect(defaultRestartPolicy('demo', true)).toBe('none');
    expect(defaultRestartPolicy('replay', true)).toBe('none');
  });

  it('treats pending/running/paused as active (only restart_policy editable)', () => {
    expect(isTaskActiveStatus('pending')).toBe(true);
    expect(isTaskActiveStatus('running')).toBe(true);
    expect(isTaskActiveStatus('paused')).toBe(true);
    expect(isTaskActiveStatus('stopped')).toBe(false);
    expect(isTaskActiveStatus('completed')).toBe(false);
    expect(isTaskActiveStatus('failed')).toBe(false);
    expect(isTaskActiveStatus(undefined)).toBe(false);
  });
});

describe('extractTaskFieldErrors', () => {
  it('reads 422 field errors from ApiError details', () => {
    const err = new ApiError({
      status: 422,
      code: 'VALIDATION_ERROR',
      message: '请求校验失败',
      details: [
        { field: 'name', message: '任务名称已存在' },
        { field: 'bpf_filter', message: 'BPF 过滤语法非法' },
      ],
    });
    expect(extractTaskFieldErrors(err)).toEqual({ name: '任务名称已存在', bpf_filter: 'BPF 过滤语法非法' });
  });

  it('returns empty object for unrelated errors', () => {
    expect(extractTaskFieldErrors(new Error('boom'))).toEqual({});
    expect(extractTaskFieldErrors(null)).toEqual({});
    const conflict = new ApiError({ status: 409, code: 'CONFLICT', message: '运行或暂停中的任务只能修改 restart_policy，请先停止任务' });
    expect(extractTaskFieldErrors(conflict)).toEqual({});
  });
});

describe('misc capture utils', () => {
  it('recentRangeIso treats argument as hours', () => {
    const now = new Date('2026-12-15T00:00:00.000Z');
    const range = recentRangeIso(2, now);
    expect(range.end).toBe('2026-12-15T00:00:00.000Z');
    expect(range.start).toBe('2026-12-14T22:00:00.000Z');
  });

  it('taskProgressText shows limit when present', () => {
    expect(taskProgressText({ packets_captured: 10, packet_limit: 100 })).toBe('10 / 100');
    expect(taskProgressText({ packets_captured: 10, packet_limit: null })).toBe('10');
  });

  it('flowDirectionLabel maps enum values to Chinese labels', () => {
    expect(flowDirectionLabel('outbound')).toBe('出站');
    expect(flowDirectionLabel('inbound')).toBe('入站');
    expect(flowDirectionLabel('internal')).toBe('内网');
    expect(flowDirectionLabel('external')).toBe('外部');
    expect(flowDirectionLabel('unknown')).toBe('未分类');
    expect(flowDirectionLabel('')).toBe('—');
    expect(flowDirectionLabel('custom')).toBe('custom');
  });

  it('flowAppProtocolLabel shows 未识别 for Unknown', () => {
    expect(flowAppProtocolLabel('Unknown')).toBe('未识别');
    expect(flowAppProtocolLabel('unknown')).toBe('未识别');
    expect(flowAppProtocolLabel('HTTP')).toBe('HTTP');
    expect(flowAppProtocolLabel(null)).toBe('—');
  });
});