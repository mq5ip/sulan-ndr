import { describe, expect, it } from 'vitest';
import {
  CAPTURE_HEALTH_INTERVAL_MS,
  CAPTURE_REASON_GUIDE,
  captureHealthFromStatus,
  captureHealthGuidance,
  captureHealthRefetchInterval,
  collectCaptureReasons,
  describeCaptureReason,
  effectiveCaptureHealthStatus,
  guidanceHasAction,
  normalizeCaptureHealth,
} from './captureHealth';
import type { CaptureHealth, HealthStatus } from '@/types/api';

describe('normalizeCaptureHealth', () => {
  it('rejects legacy string summaries and non-objects', () => {
    expect(normalizeCaptureHealth('ok')).toBeNull();
    expect(normalizeCaptureHealth(null)).toBeNull();
    expect(normalizeCaptureHealth(undefined)).toBeNull();
    expect(normalizeCaptureHealth([])).toBeNull();
    expect(normalizeCaptureHealth({})).toBeNull();
    expect(normalizeCaptureHealth({ status: '' })).toBeNull();
  });

  it('normalizes arrays and nested objects with safe defaults', () => {
    const h = normalizeCaptureHealth({
      status: 'degraded',
      degraded_reasons: ['no_live_task', '', 42, 'demo_mode'],
      capability: { available: false, reason: 'non_linux_platform' },
      active_task: { id: 1, name: 't', status: 'running' },
      live_tasks: [{ id: 1 }, null, 'x'],
    });
    expect(h).not.toBeNull();
    expect(h!.status).toBe('degraded');
    expect(h!.degraded_reasons).toEqual(['no_live_task', 'demo_mode']);
    expect(h!.capability?.reason).toBe('non_linux_platform');
    expect(h!.active_task?.id).toBe(1);
    expect(h!.live_tasks).toHaveLength(1);
  });

  it('defaults missing nested fields', () => {
    const h = normalizeCaptureHealth({ status: 'ready', capability: [], live_tasks: 'nope', active_task: null, degraded_reasons: 'x' });
    expect(h).toMatchObject({ status: 'ready', capability: null, active_task: null, live_tasks: [], degraded_reasons: [] });
  });
});

describe('effectiveCaptureHealthStatus', () => {
  it('returns unknown for null', () => {
    expect(effectiveCaptureHealthStatus(null)).toBe('unknown');
    expect(effectiveCaptureHealthStatus(undefined)).toBe('unknown');
  });

  it('only reports ready when ready===true', () => {
    expect(effectiveCaptureHealthStatus({ status: 'ready', ready: true })).toBe('ready');
    expect(effectiveCaptureHealthStatus({ status: 'ready' })).toBe('degraded');
    expect(effectiveCaptureHealthStatus({ status: 'ready', ready: false })).toBe('degraded');
  });

  it('maps degraded/unavailable and other unknown statuses', () => {
    expect(effectiveCaptureHealthStatus({ status: 'degraded', ready: false })).toBe('degraded');
    expect(effectiveCaptureHealthStatus({ status: 'unavailable' })).toBe('unavailable');
    expect(effectiveCaptureHealthStatus({ status: 'weird' })).toBe('unknown');
  });
});

describe('collectCaptureReasons', () => {
  it('merges degraded_reasons, reason and capability.reason in order without duplicates', () => {
    const reasons = collectCaptureReasons({
      status: 'degraded',
      degraded_reasons: ['no_live_task', 'demo_mode'],
      reason: ' demo_mode ',
      capability: { reason: 'non_linux_platform' },
    });
    expect(reasons).toEqual(['no_live_task', 'demo_mode', 'non_linux_platform']);
  });

  it('returns empty array for null/empty', () => {
    expect(collectCaptureReasons(null)).toEqual([]);
    expect(collectCaptureReasons({ status: 'degraded' })).toEqual([]);
  });
});

describe('captureHealthGuidance', () => {
  it('returns no guidance when genuinely ready', () => {
    expect(captureHealthGuidance({ status: 'ready', ready: true })).toEqual([]);
  });

  it('maps every degraded reason to a guide with action', () => {
    const health: CaptureHealth = { status: 'degraded', degraded_reasons: ['no_live_task', 'demo_mode'] };
    const guides = captureHealthGuidance(health);
    expect(guides.map((g) => g.code)).toEqual(['no_live_task', 'demo_mode']);
    expect(guides[0].action).toBe('create_task');
    expect(guidanceHasAction(guides, 'create_task')).toBe(true);
    expect(guidanceHasAction(guides, 'check_permissions')).toBe(false);
  });

  it('adds capability_unavailable when capability is unavailable without a specific reason', () => {
    const guides = captureHealthGuidance({ status: 'degraded', capability: { available: false } });
    expect(guides.map((g) => g.code)).toEqual(['capability_unavailable']);
  });

  it('does not duplicate capability_unavailable when capability.reason already explains it', () => {
    const guides = captureHealthGuidance({ status: 'degraded', capability: { available: false, reason: 'non_linux_platform' } });
    expect(guides.map((g) => g.code)).toEqual(['non_linux_platform']);
  });

  it('falls back to a degraded guide when no reason code is returned', () => {
    const guides = captureHealthGuidance({ status: 'degraded', note: '采集降级说明' });
    expect(guides).toHaveLength(1);
    expect(guides[0].code).toBe('degraded');
    expect(guides[0].advice).toBe('采集降级说明');
    expect(guides[0].action).toBe('check_mirror');
  });

  it('returns unavailable fallback when status unavailable without reasons', () => {
    const guides = captureHealthGuidance({ status: 'unavailable' });
    expect(guides[0].label).toBe('采集服务不可用');
  });
});

describe('describeCaptureReason', () => {
  it('keeps unknown codes and points to logs', () => {
    const g = describeCaptureReason('future_reason');
    expect(g.code).toBe('future_reason');
    expect(g.label).toBe('future_reason');
    expect(g.action).toBe('service_logs');
  });

  it('has an entry for each T47 documented reason code', () => {
    ['no_live_task', 'live_task_not_running', 'live_task_paused', 'live_task_failed', 'live_task_pending', 'live_task_stopped', 'live_task_completed', 'live_task_simulated', 'non_linux_platform', 'no_raw_socket_permission', 'probe_error', 'demo_mode', 'runner_not_running', 'awaiting_packets', 'packets_stale', 'health_error', 'capability_unavailable'].forEach((code) => {
      expect(CAPTURE_REASON_GUIDE[code]).toBeDefined();
    });
  });
});

describe('captureHealthRefetchInterval', () => {
  it('polls every 15s when visible and pauses when hidden', () => {
    expect(captureHealthRefetchInterval()).toBe(CAPTURE_HEALTH_INTERVAL_MS);
    expect(CAPTURE_HEALTH_INTERVAL_MS).toBe(15_000);
    const original = Object.getOwnPropertyDescriptor(document, 'visibilityState');
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' });
    try {
      expect(captureHealthRefetchInterval()).toBe(false);
    } finally {
      if (original) Object.defineProperty(document, 'visibilityState', original);
      else delete (document as unknown as Record<string, unknown>).visibilityState;
    }
  });
});

describe('captureHealthFromStatus', () => {
  it('extracts the capture component and ignores legacy strings', () => {
    const status: HealthStatus = {
      status: 'ok',
      version: '1.0.0',
      uptime_seconds: 1,
      components: { capture: { status: 'degraded', degraded_reasons: ['no_live_task'], ready: false } },
    };
    expect(captureHealthFromStatus(status)?.degraded_reasons).toEqual(['no_live_task']);
    const legacy = { status: 'ok', version: '1.0.0', uptime_seconds: 1, components: { capture: 'ok' } } as unknown as HealthStatus;
    expect(captureHealthFromStatus(legacy)).toBeNull();
    expect(captureHealthFromStatus(undefined)).toBeNull();
  });
});
