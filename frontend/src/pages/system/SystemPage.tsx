// 系统设置：设置注册表、平台服务、主机监控与 GeoIP 管理
import { useNavigate } from 'react-router-dom';
import { Activity, ArrowUpCircle, HardDrive, Settings2 } from 'lucide-react';
import { PageHeader } from '@/components/domain';
import { Button, Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui';
import { useTabParam } from '@/hooks/useUrlParam';
import SystemSettingsTab from './SystemSettingsTab';
import ServicesTab from './ServicesTab';
import HostTab from './HostTab';
import GeoipTab from './GeoipTab';
import StorageTab from './StorageTab';

const TABS = ['settings', 'storage', 'services', 'host', 'geoip'] as const;

export default function SystemPage() {
  const [tab, setTab] = useTabParam('settings');
  const active = (TABS as readonly string[]).includes(tab) ? tab : 'settings';
  const navigate = useNavigate();

  return (
    <div className="flex flex-col gap-4" data-testid="system-page">
      <PageHeader
        title="系统设置"
        description="设置注册表、平台服务状态、主机资源监控与 GeoIP 归属地数据管理。写操作需管理员权限，敏感操作受 428 确认令牌与平台门控保护。"
        icon={<Settings2 size={18} />}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              icon={<Activity size={14} />}
              onClick={() => navigate('/system/host')}
              data-testid="system-open-host-monitor"
            >
              主机实时监控
            </Button>
            <Button
              variant="secondary"
              size="sm"
              icon={<ArrowUpCircle size={14} />}
              onClick={() => navigate('/system/upgrade')}
              data-testid="system-open-upgrade"
            >
              系统升级
            </Button>
          </div>
        }
      />
      <Tabs value={active} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="settings">系统设置</TabsTrigger>
          <TabsTrigger value="storage">存储清理</TabsTrigger>
          <TabsTrigger value="services">服务管理</TabsTrigger>
          <TabsTrigger value="host">主机监控</TabsTrigger>
          <TabsTrigger value="geoip">GeoIP 管理</TabsTrigger>
        </TabsList>
        <TabsContent value="settings"><SystemSettingsTab /></TabsContent>
        <TabsContent value="storage"><StorageTab /></TabsContent>
        <TabsContent value="services"><ServicesTab /></TabsContent>
        <TabsContent value="host"><HostTab /></TabsContent>
        <TabsContent value="geoip"><GeoipTab /></TabsContent>
      </Tabs>
    </div>
  );
}
