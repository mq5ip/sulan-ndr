import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { TooltipProvider } from '@/components/ui';
import type { UserOut } from '@/types/api';
import type { AlertRecord, AttackChainNode, AttackChainResponse, IncidentRecord } from '@/types/ops';
import { incidentsApi } from '@/api/ops/incidents';
import { useAuthStore } from '@/stores/auth';
import EventDetailPage from './EventDetailPage';

vi.mock('@/api/ops/incidents', () => ({
  incidentsApi: {
    get: vi.fn(), alerts: vi.fn(), attackChain: vi.fn(), timeline: vi.fn(), comments: vi.fn(),
    update: vi.fn(), remove: vi.fn(), linkAlerts: vi.fn(), unlinkAlert: vi.fn(), rebuildAttackChain: vi.fn(),
    addTimelineNote: vi.fn(), addComment: vi.fn(), deleteComment: vi.fn(),
  },
}));
vi.mock('@/api/ops/alerts', () => ({ alertsOpsApi: { list: vi.fn() } }));
vi.mock('@/stores/toast', () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() } }));
vi.mock('@/components/ops/FlowDetailDrawer', () => ({ FlowDetailDrawer: () => null }));

const admin: UserOut = {
  id: 1, username: 'admin', role: 'admin', is_active: true, must_change_password: false,
  failed_login_count: 0, locked_until: null, last_login_at: null, last_login_ip: null,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
};
const TS = '2026-12-17T10:00:00Z';

function makeIncident(over: Partial<IncidentRecord> = {}): IncidentRecord {
  return {
    id: 7, incident_uid: 'INC-TEST-0007', title: 'SQL 注入与勒索事件', summary: '测试事件',
    severity: 'high', status: 'open', priority: 'high', risk_score: 72, confidence: 0.9,
    attack_type: 'sql_injection', attack_stage: 'initial_access', kill_chain_phases: ['initial_access'],
    mitre_tactics: ['TA0001'], src_ip: '10.0.0.5', dst_ip: '10.0.0.9', affected_asset_ids: [],
    alert_count: 3, first_seen: TS, last_seen: TS, assignee_id: null, created_by: 'admin',
    tags: [], extra: {}, comments_count: 0, created_at: TS, updated_at: TS, ...over,
  };
}

function makeAlert(over: Partial<AlertRecord> = {}): AlertRecord {
  return {
    id: 101, alert_uid: 'AL-TEST-101', title: 'SQL 注入探测', description: '测试告警',
    severity: 'high', confidence: 85, status: 'new', source: 'ids', engine: 'signature',
    alert_type: 'sql_injection', src_ip: '10.0.0.5', dst_ip: '10.0.0.9',
    kill_chain_phase: 'initial_access', mitre_tactic: null, mitre_technique: null,
    hit_count: 1, first_seen: TS, last_seen: TS, created_at: TS, updated_at: TS, ...over,
  };
}

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 }, mutations: { retry: false } } });
  return render(
    <TooltipProvider>
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/events/7']}>
          <Routes>
            <Route path="/events/:id" element={<EventDetailPage />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>
    </TooltipProvider>,
  );
}

async function findRow(title: string): Promise<HTMLElement> {
  const titleNode = await screen.findByText(title);
  const row = titleNode.closest('tr');
  if (!row) throw new Error('未找到行：' + title);
  return row;
}

beforeEach(() => {
  vi.clearAllMocks();
  useAuthStore.setState({ user: admin, accessToken: 't', refreshToken: 'r' } as never);
  vi.mocked(incidentsApi.get).mockResolvedValue(makeIncident());
  vi.mocked(incidentsApi.alerts).mockResolvedValue({ items: [], total: 0 });
  vi.mocked(incidentsApi.attackChain).mockResolvedValue({ chain: null, nodes: [], edges: [] });
});

afterEach(() => {
  cleanup();
});

describe('EventDetailPage MITRE ATT&CK 展示', () => {
  it('概览以中文战术名展示事件 MITRE 战术，而不是空的 compact 徽章', async () => {
    vi.mocked(incidentsApi.get).mockResolvedValue(makeIncident({ mitre_tactics: ['TA0001', 'TA0040'] }));
    renderPage();
    const heading = await screen.findByText('MITRE ATT&CK 战术');
    const card = heading.closest('section');
    expect(card).not.toBeNull();
    const cardScope = within(card as HTMLElement);
    expect(cardScope.getByText('初始访问')).toBeTruthy();
    expect(cardScope.getByText('影响')).toBeTruthy();
    expect(cardScope.queryByText('暂无 MITRE 战术映射')).toBeNull();
  });

  it('后端返回空战术时说明缺少确定性映射线索', async () => {
    vi.mocked(incidentsApi.get).mockResolvedValue(makeIncident({ mitre_tactics: [] }));
    renderPage();
    const note = await screen.findByText(/均未命中确定性 ATT&CK 映射/);
    const card = note.closest('section');
    expect(card).not.toBeNull();
    expect(within(card as HTMLElement).queryByText('初始访问')).toBeNull();
    expect(within(card as HTMLElement).queryByText('暂无 MITRE 战术映射')).toBeNull();
  });

  it('关联告警列表同时展示技术与战术，并支持只有战术的告警', async () => {
    vi.mocked(incidentsApi.get).mockResolvedValue(makeIncident({ mitre_tactics: ['TA0001', 'TA0007'] }));
    vi.mocked(incidentsApi.alerts).mockResolvedValue({
      items: [
        makeAlert({ id: 101, alert_uid: 'AL-TEST-101', title: 'SQL 注入探测', mitre_tactic: 'TA0001', mitre_technique: 'T1190' }),
        makeAlert({ id: 102, alert_uid: 'AL-TEST-102', title: '端口扫描探测', alert_type: 'port_scan', mitre_tactic: 'TA0007', mitre_technique: null }),
        makeAlert({ id: 103, alert_uid: 'AL-TEST-103', title: '未知行为告警', alert_type: 'mystery', mitre_tactic: null, mitre_technique: null }),
      ],
      total: 3,
    });
    renderPage();
    await screen.findByText('SQL 注入与勒索事件');
    fireEvent.mouseDown(screen.getByRole('tab', { name: /关联告警/ }), { button: 0 });
    expect(await screen.findByRole('columnheader', { name: 'MITRE ATT&CK' })).toBeTruthy();
    const bothRow = await findRow('SQL 注入探测');
    expect(within(bothRow).getAllByRole('cell')[5].textContent).toBe('T1190 · 初始访问');
    const tacticOnlyRow = await findRow('端口扫描探测');
    expect(within(tacticOnlyRow).getAllByRole('cell')[5].textContent).toBe('发现');
    const unmappedRow = await findRow('未知行为告警');
    expect(within(unmappedRow).getAllByRole('cell')[5].textContent?.trim()).toBe('—');
  });

  it('攻击链节点在有技术或只有战术时展示 MITRE，完全无映射时不渲染徽章', async () => {
    vi.mocked(incidentsApi.get).mockResolvedValue(makeIncident({ mitre_tactics: ['TA0001', 'TA0007'] }));
    const nodes: AttackChainNode[] = [
      { node_key: 'alert:101', phase: 'initial_access', label: 'SQL 注入初始访问', kind: 'alert', ref_type: 'alert', ref_id: 101, timestamp: TS, confidence: 0.9, is_inferred: false, order_index: 0, mitre_tactic: 'TA0001', mitre_technique: 'T1190' },
      { node_key: 'alert:102', phase: 'discovery', label: '纯战术扫描节点', kind: 'alert', ref_type: 'alert', ref_id: 102, timestamp: TS, confidence: 0.7, is_inferred: false, order_index: 1, mitre_tactic: 'TA0007', mitre_technique: null },
      { node_key: 'alert:103', phase: 'discovery', label: '无映射节点', kind: 'alert', ref_type: 'alert', ref_id: 103, timestamp: TS, confidence: 0.4, is_inferred: false, order_index: 2, mitre_tactic: null, mitre_technique: null },
    ];
    const chain: AttackChainResponse = {
      chain: { id: 501, chain_uid: 'CH-TEST-501', incident_id: 7, title: '测试攻击链', algorithm: 'time_ip_mitre', confidence: 0.8, phases: ['initial_access', 'discovery'], generated_at: TS, node_count: 3, edge_count: 0, created_at: TS, updated_at: TS },
      nodes,
      edges: [],
    };
    vi.mocked(incidentsApi.attackChain).mockResolvedValue(chain);
    renderPage();
    await screen.findByText('SQL 注入与勒索事件');
    fireEvent.mouseDown(screen.getByRole('tab', { name: /攻击链/ }), { button: 0 });
    const bothNode = (await screen.findByText('SQL 注入初始访问')).closest('li');
    expect(bothNode).not.toBeNull();
    expect(within(bothNode as HTMLElement).getByText('T1190 · 初始访问')).toBeTruthy();
    const tacticOnlyNode = (await screen.findByText('纯战术扫描节点')).closest('li');
    expect(tacticOnlyNode).not.toBeNull();
    expect(within(tacticOnlyNode as HTMLElement).getByText('发现')).toBeTruthy();
    const unmappedNode = (await screen.findByText('无映射节点')).closest('li');
    expect(unmappedNode).not.toBeNull();
    expect(within(unmappedNode as HTMLElement).queryByText(/T\d{4}/)).toBeNull();
    expect(within(unmappedNode as HTMLElement).queryByText('发现')).toBeNull();
  });
});
