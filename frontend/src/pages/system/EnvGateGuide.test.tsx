import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { TooltipProvider } from '@/components/ui';
import {
  ENV_GATE_DEFAULTS,
  EnvGateGuidePanel,
  extractEnvGateError,
  findGateForSettingKey,
  gateEnvCommand,
  gateForKey,
  gateSettingsLabel,
  gateSettingsPath,
  hostOpsEffective,
  liveResponseEffective,
  normalizeEnvGates,
  resolveGateView,
  type EnvGatesMap,
} from './EnvGateGuide';
import type { EnvGate } from '@/types/api';

function makeGate(over: Partial<EnvGate>): EnvGate {
  return {
    gate: 'response_live_enabled',
    env_name: 'NDR_RESPONSE_LIVE_ENABLED',
    env_enabled: false,
    setting_key: 'response.live_enabled',
    setting_value: false,
    effective: false,
    required_for: '真实响应',
    how_to_enable: '步骤说明',
    ...over,
  };
}

const off: EnvGatesMap = {
  response_live_enabled: makeGate({}),
  host_ops_enabled: makeGate({
    gate: 'host_ops_enabled', env_name: 'NDR_HOST_OPS_ENABLED', setting_key: 'host.ops_enabled',
  }),
};

describe('EnvGateGuide 工具函数', () => {
  it('normalizeEnvGates 过滤脏数据并保留合法门控', () => {
    const gates = normalizeEnvGates({
      ok: makeGate({}),
      bad1: null,
      bad2: 'x',
      bad3: { gate: 1, env_name: 'X' },
      bad4: { gate: 'g', env_name: 2 },
      bad5: [makeGate({})],
    });
    expect(Object.keys(gates)).toEqual(['ok']);
    expect(normalizeEnvGates(null)).toEqual({});
    expect(normalizeEnvGates([])).toEqual({});
  });

  it('gateForKey/findGateForSettingKey 可按 gate 或 setting_key 查找', () => {
    const aliased: EnvGatesMap = { alias: makeGate({}) };
    expect(gateForKey(aliased, 'response_live_enabled')?.gate).toBe('response_live_enabled');
    expect(findGateForSettingKey(aliased, 'response.live_enabled')?.env_name).toBe('NDR_RESPONSE_LIVE_ENABLED');
    expect(findGateForSettingKey(off, 'response.live_enabled', 'response_live_enabled')?.gate).toBe('response_live_enabled');
    expect(findGateForSettingKey(off, 'unknown.key')).toBeUndefined();
    expect(gateForKey(off, '')).toBeUndefined();
  });

  it('effective 判定要求 env 与设置项同时为真', () => {
    expect(liveResponseEffective(off)).toBe(false);
    expect(hostOpsEffective(off)).toBe(false);
    expect(liveResponseEffective({ response_live_enabled: makeGate({ env_enabled: true }) })).toBe(false);
    expect(liveResponseEffective({ response_live_enabled: makeGate({ env_enabled: true, setting_value: true }) })).toBe(false);
    const effective = { response_live_enabled: makeGate({ env_enabled: true, setting_value: true, effective: true }) };
    expect(liveResponseEffective(effective)).toBe(true);
    expect(liveResponseEffective(undefined)).toBe(false);
  });

  it('生成系统设置路径、标签与不含凭据的启用命令', () => {
    expect(gateSettingsPath('response_live_enabled')).toBe('/system?tab=settings&category=response');
    expect(gateSettingsPath('host_ops_enabled')).toBe('/system?tab=settings&category=host');
    expect(gateSettingsLabel('host_ops_enabled')).toContain('主机运维');
    expect(gateSettingsLabel('response_live_enabled')).toContain('响应处置');
    const cmd = gateEnvCommand('NDR_RESPONSE_LIVE_ENABLED');
    expect(cmd).toContain("echo 'NDR_RESPONSE_LIVE_ENABLED=true' >> /opt/sulan-ndr/ndr.env");
    expect(cmd).toContain('sudo ndrctl restart');
  });

  it('extractEnvGateError 仅识别两个门控错误码并保留 details', () => {
    const live = extractEnvGateError({ code: 'LIVE_MODE_DISABLED', message: '未启用', details: { reason: 'live_disabled', env_name: 'NDR_RESPONSE_LIVE_ENABLED' } }, off);
    expect(live).toEqual({ gate: 'response_live_enabled', code: 'LIVE_MODE_DISABLED', message: '未启用', details: { reason: 'live_disabled', env_name: 'NDR_RESPONSE_LIVE_ENABLED' } });
    const host = extractEnvGateError({ code: 'HOST_OPS_DISABLED', message: '' });
    expect(host?.gate).toBe('host_ops_enabled');
    expect(host?.message).toBe('');
    expect(extractEnvGateError({ code: 'FORBIDDEN', message: '无权限' }, off)).toBeNull();
    expect(extractEnvGateError({ status: 500, message: 'boom' }, off)).toBeNull();
    expect(extractEnvGateError(new Error('x'), off)).toBeNull();
    expect(extractEnvGateError(null, off)).toBeNull();
  });

  it('resolveGateView 合并 defaults/gates/details 并标记 known', () => {
    const known = resolveGateView(off, 'host_ops_enabled', { env_name: 'CUSTOM_ENV' });
    expect(known.known).toBe(true);
    expect(known.gate.env_name).toBe('CUSTOM_ENV');
    expect(known.gate.setting_key).toBe('host.ops_enabled');
    expect(known.gate.how_to_enable).toBe('步骤说明');
    const unknown = resolveGateView({}, 'response_live_enabled');
    expect(unknown.known).toBe(false);
    expect(unknown.gate).toEqual(ENV_GATE_DEFAULTS.response_live_enabled);
    const fallback = resolveGateView(undefined, 'unknown_gate');
    expect(fallback.known).toBe(false);
    expect(fallback.gate.gate).toBe('response_live_enabled');
  });
});

describe('EnvGateGuidePanel', () => {
  it('展示未启用双门控、三步步骤、命令与系统设置链接，并触发刷新', () => {
    const onRefresh = vi.fn();
    render(
      <TooltipProvider>
      <TooltipProvider><MemoryRouter>
        <EnvGateGuidePanel gateKey="response_live_enabled" gates={off} onRefresh={onRefresh} testId="guide" />
      </MemoryRouter></TooltipProvider>
    </TooltipProvider>,
    );
    const root = screen.getByTestId('guide');
    expect(root.getAttribute('role')).toBe('region');
    expect(screen.getByTestId('guide-heading').textContent).toContain('真实响应');
    const tags = screen.getByTestId('guide-tags').textContent ?? '';
    expect(tags).toContain('NDR_RESPONSE_LIVE_ENABLED：未启用');
    expect(tags).toContain('response.live_enabled：未开启');
    expect(tags).toContain('双门控：未生效');
    expect(root.textContent).toContain('设置环境变量 NDR_RESPONSE_LIVE_ENABLED=true');
    expect(screen.getByTestId('guide-commands').textContent).toContain('sudo ndrctl restart');
    expect(screen.getByTestId('guide-howto').textContent).toBe('步骤说明');
    expect(screen.getByTestId('guide-message')).toBeTruthy();
    const link = screen.getByTestId('guide-settings-link');
    expect(link.getAttribute('href')).toBe('/system?tab=settings&category=response');
    fireEvent.click(screen.getByTestId('guide-refresh'));
    expect(onRefresh).toHaveBeenCalledTimes(1);
  });

  it('409 引导以 alert 呈现并包含服务端错误码与消息', () => {
    render(
      <TooltipProvider>
      <TooltipProvider><MemoryRouter>
        <EnvGateGuidePanel
          gateKey="host_ops_enabled"
          gates={off}
          code="HOST_OPS_DISABLED"
          message="主机级真实操作未启用"
          details={{ env_name: 'NDR_HOST_OPS_ENABLED', how_to_enable: '服务端步骤' }}
          showRefresh={false}
          testId="err"
        />
      </MemoryRouter></TooltipProvider>
    </TooltipProvider>,
    );
    const root = screen.getByTestId('err');
    expect(root.getAttribute('role')).toBe('alert');
    const msg = screen.getByTestId('err-message').textContent ?? '';
    expect(msg).toContain('服务端返回门控未启用（HOST_OPS_DISABLED）');
    expect(msg).toContain('主机级真实操作未启用');
    expect(screen.getByTestId('err-tags').textContent).toContain('NDR_HOST_OPS_ENABLED');
    expect(screen.getByTestId('err-howto').textContent).toBe('服务端步骤');
    expect(screen.queryByTestId('err-refresh')).toBeNull();
    expect(screen.getByTestId('err-settings-link').getAttribute('href')).toBe('/system?tab=settings&category=host');
  });

  it('未知门控显示读取中且未知值不冒充已启用', () => {
    render(
      <TooltipProvider>
      <TooltipProvider><MemoryRouter>
        <EnvGateGuidePanel gateKey="response_live_enabled" gates={{}} testId="unknown" compact showSettingsLink={false} />
      </MemoryRouter></TooltipProvider>
    </TooltipProvider>,
    );
    const tags = screen.getByTestId('unknown-tags').textContent ?? '';
    expect(tags).toContain('读取中');
    expect(tags).not.toContain('已启用');
    expect(screen.queryByTestId('unknown-settings-link')).toBeNull();
    expect(screen.getByTestId('unknown').textContent).toContain('模拟 / 演练 / 审批流程不受门控影响');
  });

  it('已生效门控展示已启用/已开启/已生效', () => {
    const on: EnvGatesMap = {
      response_live_enabled: makeGate({ env_enabled: true, setting_value: true, effective: true }),
    };
    render(
      <TooltipProvider>
      <TooltipProvider><MemoryRouter>
        <EnvGateGuidePanel gateKey="response_live_enabled" gates={on} testId="on" showRefresh={false} />
      </MemoryRouter></TooltipProvider>
    </TooltipProvider>,
    );
    const tags = screen.getByTestId('on-tags').textContent ?? '';
    expect(tags).toContain('已启用');
    expect(tags).toContain('已开启');
    expect(tags).toContain('双门控：已生效');
    expect(screen.getByTestId('on').getAttribute('role')).toBe('region');
  });

  it('环境变量已启用而设置项未开启时只提示开启设置项，不再展示写环境变量命令', () => {
    const pending: EnvGatesMap = {
      response_live_enabled: makeGate({ env_enabled: true, setting_value: false, effective: false }),
    };
    render(
      <TooltipProvider><MemoryRouter>
        <EnvGateGuidePanel gateKey="response_live_enabled" gates={pending} testId="pending" showRefresh={false} />
      </MemoryRouter></TooltipProvider>,
    );
    const root = screen.getByTestId('pending');
    expect(root.getAttribute('role')).toBe('region');
    expect(screen.getByTestId('pending-heading').textContent).toContain('还需开启设置项：response.live_enabled');
    expect(screen.getByTestId('pending-heading').textContent).not.toContain('需要同时开启环境变量');
    const tags = screen.getByTestId('pending-tags').textContent ?? '';
    expect(tags).toContain('NDR_RESPONSE_LIVE_ENABLED：已启用');
    expect(tags).toContain('response.live_enabled：未开启');
    expect(tags).toContain('双门控：未生效');
    const msg = screen.getByTestId('pending-message').textContent ?? '';
    expect(msg).toContain('已启用');
    expect(msg).toContain('尚未开启');
    expect(msg).not.toContain('需要环境变量');
    expect(root.textContent).not.toContain('设置环境变量');
    expect(root.textContent).not.toContain('sudo ndrctl restart');
    expect(screen.queryByTestId('pending-commands')).toBeNull();
    expect(screen.queryByTestId('pending-howto')).toBeNull();
    expect(screen.getByTestId('pending-settings-link').getAttribute('href')).toBe('/system?tab=settings&category=response');
    expect(root.textContent).toContain('开启 response.live_enabled 并保存');
    expect(root.textContent).toContain('模拟 / 演练 / 审批流程不受门控影响');
  });

  it('服务端 409 门控错误优先使用完整启用指引，不被缓存中的 env_enabled 状态掩盖', () => {
    const stale: EnvGatesMap = {
      response_live_enabled: makeGate({ env_enabled: true, setting_value: false, effective: false }),
    };
    render(
      <TooltipProvider><MemoryRouter>
        <EnvGateGuidePanel gateKey="response_live_enabled" gates={stale} code="LIVE_MODE_DISABLED" message="服务端返回未启用" testId="stale" />
      </MemoryRouter></TooltipProvider>,
    );
    const root = screen.getByTestId('stale');
    expect(root.getAttribute('role')).toBe('alert');
    expect(screen.getByTestId('stale-heading').textContent).toContain('需要同时开启环境变量与设置项');
    expect(screen.getByTestId('stale-message').textContent).toContain('服务端返回门控未启用（LIVE_MODE_DISABLED）');
    expect(screen.getByTestId('stale-commands').textContent).toContain('sudo ndrctl restart');
    expect(root.textContent).toContain('设置环境变量 NDR_RESPONSE_LIVE_ENABLED=true');
  });
});
