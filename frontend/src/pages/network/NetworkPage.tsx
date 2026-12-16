// 网络配置：网卡 / 静态路由 / DNS（应用受 428 确认令牌约束，非 Linux 模拟）
import { Network } from 'lucide-react';
import { PageHeader } from '@/components/domain';
import { Tabs, TabsContent, TabsList, TabsTrigger, Tag } from '@/components/ui';
import { useTabParam } from '@/hooks/useUrlParam';
import { InterfacesTab } from './InterfacesTab';
import { RoutesTab } from './RoutesTab';
import { DnsTab } from './DnsTab';

const TABS = ['interfaces', 'routes', 'dns'] as const;

export default function NetworkPage() {
  const [tab, setTab] = useTabParam('interfaces');
  const active = (TABS as readonly string[]).includes(tab) ? tab : 'interfaces';
  return (
    <div className="space-y-4" data-testid="network-page">
      <PageHeader
        title="网络配置"
        icon={<Network size={18} />}
        description="管理主机网卡、静态路由与 DNS 配置；真实应用类操作受管理员角色与一次性确认令牌约束，非 Linux 环境以模拟结果返回。"
        actions={<Tag tone="outline">GET /api/v1/network</Tag>}
      />
      <Tabs value={active} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="interfaces">网卡配置</TabsTrigger>
          <TabsTrigger value="routes">静态路由</TabsTrigger>
          <TabsTrigger value="dns">DNS 配置</TabsTrigger>
        </TabsList>
        <TabsContent value="interfaces"><InterfacesTab /></TabsContent>
        <TabsContent value="routes"><RoutesTab /></TabsContent>
        <TabsContent value="dns"><DnsTab /></TabsContent>
      </Tabs>
    </div>
  );
}
