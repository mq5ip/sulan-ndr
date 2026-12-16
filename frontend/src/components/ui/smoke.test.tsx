import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { useState } from 'react';
import {
  Badge,
  Banner,
  Button,
  CodeBlock,
  ConfirmDialog,
  DataTable,
  DescriptionList,
  EmptyState,
  FilterBar,
  Modal,
  Progress,
  Stat,
  Tag,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  Tooltip,
  TooltipProvider,
  type DataTableColumn,
} from '@/components/ui';
import {
  AssetChip,
  ChartCard,
  EvidencePanel,
  IocChip,
  KillChainRibbon,
  MitreBadge,
  PageHeader,
  RiskScore,
  SectionCard,
  SeverityBadge,
  StatusPill,
  Timeline,
  TimeRangeBar,
} from '@/components/domain';
import { TopBarList } from '@/charts';
import { DEMO_BANNER_TEXT } from '@/hooks/useSystemInfo';

interface Row {
  id: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
}

const rows: Row[] = [
  { id: 'a1', title: '疑似 C2 外联', severity: 'critical' },
  { id: 'a2', title: '端口扫描', severity: 'high' },
];

const columns: DataTableColumn<Row>[] = [
  { id: 'title', header: '告警标题', accessor: 'title' },
  { id: 'severity', header: '严重级', accessor: 'severity', cell: (r) => <SeverityBadge severity={r.severity} /> },
  { id: 'id', header: '编号', accessor: 'id' },
  { id: 'hidden', header: '默认隐藏列', accessor: 'id', defaultHidden: true },
];

// 组件可复用性冒烟：不依赖任何业务页，验证 UI/领域组件的公开 API 在 jsdom 中可渲染且文案正确。
describe('可复用组件冒烟', () => {
  it('DataTable 渲染服务端分页与空态/错误态', () => {
    const { container, rerender } = render(
      <DataTable
        columns={columns}
        data={rows}
        rowKey={(r) => r.id}
        serverPagination={{ page: 1, pageSize: 20, total: 42, onPageChange: () => undefined }}
        toolbar={<span>工具栏</span>}
      />,
    );
    expect(screen.getByText('疑似 C2 外联')).toBeTruthy();
    expect(container.textContent).toMatch(/共\s*42\s*条/);
    expect(screen.getByText('工具栏')).toBeTruthy();
    rerender(<DataTable columns={columns} data={[]} rowKey={(r) => r.id} emptyTitle='无匹配告警' />);
    expect(screen.getByText('无匹配告警')).toBeTruthy();
    rerender(<DataTable columns={columns} data={[]} rowKey={(r) => r.id} error='接口不可用' onRetry={() => undefined} />);
    expect(screen.getByText('接口不可用')).toBeTruthy();
    expect(screen.getByText('重试')).toBeTruthy();
  });

  it('基础控件、Banner、Tag/Badge、Stat、Progress 正常渲染', () => {
    render(
      <TooltipProvider>
        <div>
          <Button variant='primary' loading>执行处置</Button>
          <Tag tone='cyan'>旁路镜像</Tag>
          <Badge count={12} />
          <Banner tone='demo'>{DEMO_BANNER_TEXT}</Banner>
          <Banner tone='ws' inline>实时连接已断开</Banner>
          <Stat label='近 24h 告警' value={1280} unit='条' tone='cinnabar' />
          <Progress value={64} showLabel tone='cyan' />
          <EmptyState title='暂无告警' description='没有匹配当前筛选条件的结果' />
          <Tooltip content='提示'><span>悬停目标</span></Tooltip>
        </div>
      </TooltipProvider>,
    );
    expect(screen.getByText('执行处置')).toBeTruthy();
    expect(screen.getByText('旁路镜像')).toBeTruthy();
    expect(screen.getByText('12')).toBeTruthy();
    expect(screen.getByText('实时连接已断开')).toBeTruthy();
    expect(screen.getByText('暂无告警')).toBeTruthy();
    expect(screen.getByRole('progressbar')).toBeTruthy();
  });

  it('FilterBar、SectionCard、PageHeader、DescriptionList、CodeBlock、Tabs', () => {
    render(
      <MemoryRouter>
        <TooltipProvider>
        <div>
          <PageHeader title='告警中心' description='按严重级与状态筛选' breadcrumb={[{ label: '告警中心' }]} />
          <FilterBar stats='共 2 条' onRefresh={() => undefined}>
            <input aria-label='搜索' placeholder='搜索 IP' />
          </FilterBar>
          <SectionCard title='证据' tone='gold'>
            <DescriptionList
              columns={2}
              items={[
                { label: '源 IP', value: '10.0.0.1', mono: true, copyable: true },
                { label: '严重级', value: '严重' },
                { label: '载荷', value: 'GET / HTTP/1.1', span: 'full', mono: true },
              ]}
            />
          </SectionCard>
          <CodeBlock code='{"rule":"c2_beacon","severity":"critical","score":96}' filename='alert.json' />
          <Tabs defaultValue='a'>
            <TabsList>
              <TabsTrigger value='a'>告警</TabsTrigger>
              <TabsTrigger value='b'>事件</TabsTrigger>
            </TabsList>
            <TabsContent value='a'>告警列表</TabsContent>
          </Tabs>
        </div>
        </TooltipProvider>
      </MemoryRouter>,
    );
    expect(screen.getAllByText('告警中心').length).toBeGreaterThan(0);
    expect(screen.getByText('共 2 条')).toBeTruthy();
    expect(screen.getAllByText('10.0.0.1').length).toBeGreaterThan(0);
    expect(screen.getByText('alert.json')).toBeTruthy();
    expect(screen.getByText('告警列表')).toBeTruthy();
  });

  it('领域组件：严重级、风险分、状态、IOC、MITRE、攻击链、时间线、时间条、图表容器', () => {
    render(
      <MemoryRouter>
        <TooltipProvider>
        <div>
          <SeverityBadge severity='critical' />
          <SeverityBadge severity='medium' withDot={false} />
          <RiskScore score={82} showLabel />
          <StatusPill status='investigating' />
          <AssetChip name='核心数据库' ip='10.0.0.5' to='/assets/1' />
          <IocChip type='domain' value='evil.example.com' />
          <MitreBadge technique='T1071' tactic='command_and_control' />
          <KillChainRibbon phases={['recon', 'initial_access', 'command_and_control']} />
          <Timeline items={[{ id: '1', time: '2026-12-14T10:00:00Z', title: '检测到外联', description: 'C2 心跳', tone: 'danger', actor: 'NDR 引擎' }]} />
          <TimeRangeBar start='2026-12-14T00:00:00Z' end='2026-12-14T01:00:00Z' onChange={() => undefined} />
          <ChartCard title='趋势' empty emptyTitle='暂无数据'><div /></ChartCard>
          <TopBarList items={[{ label: '10.0.0.1', value: 10 }, { label: '10.0.0.2', value: 4 }]} />
          <EvidencePanel
            title='证据与上下文'
            fields={[{ label: '告警 UID', value: 'ALT-2026-0001', mono: true }]}
            sections={[{ id: 'raw', title: '原始载荷', content: <pre>GET / HTTP/1.1</pre> }]}
          />
        </div>
        </TooltipProvider>
      </MemoryRouter>,
    );
    expect(screen.getAllByText('严重').length).toBeGreaterThan(0);
    expect(screen.getAllByText('中').length).toBeGreaterThan(0);
    expect(screen.getByText('核心数据库')).toBeTruthy();
    expect(screen.getByText('evil.example.com')).toBeTruthy();
    expect(screen.getByText('检测到外联')).toBeTruthy();
    expect(screen.getByText('告警 UID')).toBeTruthy();
    expect(screen.getByText('原始载荷')).toBeTruthy();
    expect(screen.getByRole('meter')).toBeTruthy();
  });

  it('Modal 与 ConfirmDialog 支持打开并展示 Impact 清单', () => {
    function Harness() {
      const [open, setOpen] = useState(true);
      return (
        <div>
          <button type='button' onClick={() => setOpen((v) => !v)}>开关</button>
          <Modal open={open} onOpenChange={setOpen} title='证据详情' size='md' footer={<Button variant='secondary'>关闭</Button>}>模态内容</Modal>
          <ConfirmDialog
            open={open}
            onOpenChange={setOpen}
            title='确认重启采集服务？'
            target='capture'
            impact={['将短暂中断实时采集', '影响范围：当前节点']}
            confirmLabel='重启服务'
            onConfirm={() => undefined}
          />
        </div>
      );
    }
    render(<Harness />);
    expect(screen.getAllByText('证据详情').length).toBeGreaterThan(0);
    expect(screen.getByText('重启服务')).toBeTruthy();
    expect(screen.getByText('将短暂中断实时采集')).toBeTruthy();
  });
});
