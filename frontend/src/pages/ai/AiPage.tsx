// AI 助手：研判对话、研判洞察、服务商配置与用量统计
import { useQuery } from '@tanstack/react-query';
import { Sparkles } from 'lucide-react';
import { Banner, Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui';
import { PageHeader } from '@/components/domain';
import { useTabParam } from '@/hooks/useUrlParam';
import { aiApi } from '@/api/ops/ai';
import ChatTab from './ChatTab';
import InsightsTab from './InsightsTab';
import ProvidersTab from './ProvidersTab';
import AiModelGuide from './AiModelGuide';
import UsageTab from './UsageTab';

const TABS = ['chat', 'insights', 'providers', 'usage'] as const;

export default function AiPage() {
  const [tab, setTab] = useTabParam('chat');
  const active = (TABS as readonly string[]).includes(tab) ? tab : 'chat';
  const statusQuery = useQuery({
    queryKey: ['ops', 'ai', 'status'],
    queryFn: () => aiApi.status(),
    refetchInterval: 60_000,
    retry: 1,
  });
  const status = statusQuery.data;

  return (
    <div className="space-y-4" data-testid="ai-page">
      <PageHeader
        title="AI 助手"
        icon={<Sparkles size={18} />}
        description="基于告警、事件、IOC 与流量摘要的 AI 研判助手：流式对话、告警/事件洞察、报告生成与模型服务管理。"
        actions={<span className="text-caption text-ink-3">AI 建议仅供参考，不会自动执行任何响应处置动作</span>}
      />
      {statusQuery.error ? (
        <Banner tone="warn"><strong>AI 状态暂不可用：</strong>无法读取 AI 运行状态（{String((statusQuery.error as Error)?.message ?? '网络错误')}）。对话与洞察将由本地降级引擎处理，结果会显式标注「本地降级」。</Banner>
      ) : null}
      <AiModelGuide
        status={status}
        statusLoading={statusQuery.isLoading}
        onGoProviders={() => setTab('providers')}
        onGoChat={active !== 'chat' ? () => setTab('chat') : undefined}
      />
      <Tabs value={active} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="chat">AI 对话</TabsTrigger>
          <TabsTrigger value="insights">研判洞察</TabsTrigger>
          <TabsTrigger value="providers">服务商</TabsTrigger>
          <TabsTrigger value="usage">用量统计</TabsTrigger>
        </TabsList>
        <TabsContent value="chat"><ChatTab status={status} statusLoading={statusQuery.isLoading} /></TabsContent>
        <TabsContent value="insights"><InsightsTab onOpenChat={() => setTab('chat')} /></TabsContent>
        <TabsContent value="providers"><ProvidersTab status={status} statusLoading={statusQuery.isLoading} onRefreshStatus={() => void statusQuery.refetch()} /></TabsContent>
        <TabsContent value="usage"><UsageTab /></TabsContent>
      </Tabs>
    </div>
  );
}