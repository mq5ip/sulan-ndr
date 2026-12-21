import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import type { AttackChainEdge, AttackChainNode, AttackChainResponse, IncidentRecord } from '@/types/ops';
import AttackChainPage from './AttackChainPage';

const mocks = vi.hoisted(() => ({
  list: vi.fn(), get: vi.fn(), attackChain: vi.fn(), timeline: vi.fn(), attackChains: vi.fn(),
}));
vi.mock('@/api/ops/incidents', () => ({
  incidentsApi: { list: mocks.list, get: mocks.get, attackChain: mocks.attackChain, timeline: mocks.timeline },
}));
vi.mock('@/api/ops/dashboards', () => ({ dashboardsApi: { attackChains: mocks.attackChains } }));

const incident: IncidentRecord = {
  id: 101, incident_uid: 'INC-101', title: '面向数据库的探测链', severity: 'high', status: 'investigating',
  risk_score: 80, alert_count: 2, attack_type: '网络探测', mitre_tactics: ['Discovery'],
  src_ip: '203.0.113.9', dst_ip: '10.10.1.5', last_seen: '2026-12-18T03:30:00Z',
};
const nodes: AttackChainNode[] = [
  { id: 1, node_key: 'recon-node', phase: 'recon', label: '203.0.113.9', kind: 'ip', ref_type: 'alert',
    ref_id: 5, order_index: 1, confidence: 0.9, risk_score: 80, evidence: { incident_id: 31, asset_id: 6 } },
  { id: 2, node_key: 'db-node', phase: 'initial_access', label: '核心数据库', kind: 'asset', ref_type: 'asset',
    ref_id: 8, order_index: 2, confidence: 0.8, evidence: { src_ip: '203.0.113.9' } },
];
const edges: AttackChainEdge[] = [
  { id: 11, src_node_key: 'recon-node', dst_node_key: 'db-node', label: '扫描后利用', relation: 'exploits', confidence: 0.76 },
];
const chain: AttackChainResponse = {
  chain: { id: 1, incident_id: 101, title: '面向数据库的探测链', confidence: 0.85, algorithm: 'demo' }, nodes, edges,
};

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={['/screen/attack-chain?incident=101']}>
        <Routes><Route path='/screen/attack-chain' element={<AttackChainPage />} /></Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  mocks.list.mockResolvedValue({ items: [incident], total: 1 });
  mocks.get.mockResolvedValue(incident);
  mocks.attackChain.mockResolvedValue(chain);
  mocks.timeline.mockResolvedValue({ items: [], total: 0 });
  mocks.attackChains.mockResolvedValue({ chains: [{ incident_id: 101 }] });
});
afterEach(() => { cleanup(); vi.restoreAllMocks(); });

function node(key: string): HTMLElement {
  const el = Array.from(document.querySelectorAll<HTMLElement>('[data-testid="attack-chain-node"]'))
    .find((item) => item.getAttribute('data-node-key') === key);
  if (!el) throw new Error('missing attack-chain node ' + key);
  return el;
}

describe('AttackChainPage 3D path drilldown integration', () => {
  it('mounts the projected path and links the auto-selected node to verified context routes', async () => {
    renderPage();
    const graph = await screen.findByTestId('attack-chain-graph');
    expect(graph.getAttribute('data-projection')).toBe('3d-perspective');
    expect(screen.getAllByTestId('attack-chain-node')).toHaveLength(2);
    expect(screen.getByTestId('attack-chain-graph').querySelectorAll('[data-testid="attack-chain-edge"]').length).toBeGreaterThan(0);
    await waitFor(() => expect(node('recon-node').getAttribute('aria-pressed')).toBe('true'));
    const links = screen.getByTestId('attack-chain-drilldown');
    expect(links.querySelector('[data-testid="attack-chain-drill-link"][data-kind="alert"]')?.getAttribute('href')).toBe('/alerts/5');
    expect(links.querySelector('[data-testid="attack-chain-drill-link"][data-kind="incident"]')?.getAttribute('href')).toBe('/events/31?tab=attack-chain');
    expect(links.querySelector('[data-testid="attack-chain-drill-link"][data-kind="asset"]')?.getAttribute('href')).toBe('/assets/6');
    expect(links.querySelector('[data-testid="attack-chain-drill-link"][data-kind="flow"]')?.getAttribute('href')).toBe('/search?q=ip%3A203.0.113.9');
    expect(screen.getAllByTestId('attack-chain-workbench-link')).toHaveLength(4);
    expect(screen.queryByText('该节点未返回可直接定位的告警、事件、资产或 IP；可从下方流程入口继续调查。')).toBeNull();
  });

  it('switches node evidence and context links on selection without changing the camera', async () => {
    renderPage();
    await screen.findByTestId('attack-chain-graph');
    await waitFor(() => expect(node('recon-node').getAttribute('aria-pressed')).toBe('true'));
    fireEvent.keyDown(screen.getByTestId('attack-chain-graph'), { key: 'ArrowRight' });
    const yaw = screen.getByTestId('attack-chain-graph').getAttribute('data-yaw');
    fireEvent.click(node('db-node'));
    await waitFor(() => expect(node('db-node').getAttribute('aria-pressed')).toBe('true'));
    expect(node('recon-node').getAttribute('aria-pressed')).toBe('false');
    const links = screen.getByTestId('attack-chain-drilldown');
    expect(links.querySelector('[data-kind="alert"]')).toBeNull();
    expect(links.querySelector('[data-kind="asset"]')?.getAttribute('href')).toBe('/assets/8');
    expect(links.querySelector('[data-kind="flow"]')?.getAttribute('href')).toBe('/search?q=ip%3A203.0.113.9');
    expect(screen.getByTestId('attack-chain-graph').getAttribute('data-yaw')).toBe(yaw);
    expect(screen.getByTestId('attack-chain-evidence').textContent).toContain('核心数据库');
  });
});

describe('F26 AttackChainPage 后端快照新鲜度', () => {
  it('链索引快照陈旧时头部显式标注，不把客户端更新时刻当生成时间', async () => {
    const oldIso = new Date(Date.now() - 300_000).toISOString();
    mocks.attackChains.mockResolvedValue({
      chains: [{ incident_id: 101 }],
      generated_at: oldIso,
      snapshot_stale: true,
      snapshot_age_ms: 300_000,
    });
    renderPage();
    await screen.findByTestId('attack-chain-graph');
    const badge = screen.getByTestId('backend-freshness');
    expect(badge.getAttribute('data-state')).toBe('stale');
    expect(badge.getAttribute('data-stale')).toBe('true');
    expect(badge.getAttribute('data-generated-at')).toBe(oldIso);
    expect(Number(badge.getAttribute('data-age-ms'))).toBeGreaterThanOrEqual(300_000);
    expect(badge.querySelector('summary')!.textContent).toContain('数据陈旧 · 后台重建中');
    expect(badge.textContent).toContain('不是客户端请求完成时间');
    expect(screen.queryByTestId('screen-freshness')).toBeNull();
    expect(screen.getByTestId('attack-chain-page').className).toContain('tj-attack-chain-page');
  });
});
