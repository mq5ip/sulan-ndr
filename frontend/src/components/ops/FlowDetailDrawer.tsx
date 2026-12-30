// 会话（Flow）详情抽屉：五元组、流量统计、HTTP/TLS 元数据、PCAP 下载
import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Download, Network } from 'lucide-react';
import { Banner, Button, CodeBlock, DescriptionList, Drawer, EmptyState, SkeletonText, Tag } from '@/components/ui';
import { formatBitrate, formatBytes, formatDateTime, formatDuration, formatNumber } from '@/lib/format';
import { errorMessage } from '@/api/client';
import { captureApi } from '@/api/ops/capture';
import { toast } from '@/stores/toast';
import { Dash, OpsErrorBanner } from './common';
import { flowAppProtocolLabel, flowDirectionLabel } from '@/pages/capture/captureUtils';
import type { FlowDetail } from '@/types/ops';

export interface FlowDetailDrawerProps {
  flowId: number | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

function endpoint(ip?: string | null, port?: number | null): string {
  if (!ip && port == null) return '—';
  if (port == null) return ip ?? '—';
  return `${ip ?? '?'}:${port}`;
}

export function FlowDetailDrawer({ flowId, open, onOpenChange }: FlowDetailDrawerProps) {
  const [downloading, setDownloading] = useState(false);
  const [pcapError, setPcapError] = useState<string | null>(null);
  const query = useQuery({
    queryKey: ['ops', 'flow', flowId],
    queryFn: () => captureApi.flow(flowId as number),
    enabled: open && flowId != null,
    staleTime: 10_000,
  });
  const flow: FlowDetail | undefined = query.data;

  const downloadPcap = async () => {
    if (flowId == null) return;
    setDownloading(true);
    setPcapError(null);
    try {
      const name = await captureApi.downloadFlowPcap(flowId);
      toast.success(`已开始下载 ${name}`, { title: 'PCAP 取证' });
    } catch (err) {
      setPcapError(errorMessage(err, 'PCAP 提取失败'));
    } finally {
      setDownloading(false);
    }
  };

  const http = flow?.http && typeof flow.http === 'object' ? flow.http : null;
  const metadata = flow?.metadata && typeof flow.metadata === 'object' ? flow.metadata : null;
  const durationMs = flow?.duration_ms ?? null;
  const avgRate = durationMs && flow?.bytes_total ? (flow.bytes_total * 8 * 1000) / durationMs : null;

  return (
    <Drawer
      open={open}
      onOpenChange={onOpenChange}
      title={`会话详情 ${flowId != null ? `#${flowId}` : ''}`}
      description="五元组、流量统计与协议元数据"
      size="xl"
      headerExtra={
        <Button size="sm" variant="secondary" icon={<Download size={13} />} loading={downloading} disabled={flowId == null || query.isError} onClick={() => void downloadPcap()}>
          提取并下载 PCAP
        </Button>
      }
    >
      {query.isLoading ? (
        <SkeletonText lines={8} />
      ) : query.isError ? (
        <OpsErrorBanner error={query.error} fallback="会话详情加载失败" onRetry={() => void query.refetch()} />
      ) : !flow ? (
        <EmptyState icon={<Network size={28} />} title="未找到会话" description="该会话可能已过期或已被清理。" />
      ) : (
        <div className="space-y-4">
          {pcapError ? (
            <Banner tone="danger">
              {pcapError}
            </Banner>
          ) : null}
          <DescriptionList
            columns={2}
            items={[
              { label: '源端点', value: endpoint(flow.src_ip, flow.src_port), mono: true },
              { label: '目的端点', value: endpoint(flow.dst_ip, flow.dst_port), mono: true },
              { label: '源 MAC', value: flow.src_mac || <Dash />, mono: true, copyable: Boolean(flow.src_mac) },
              { label: '目的 MAC', value: flow.dst_mac || <Dash />, mono: true, copyable: Boolean(flow.dst_mac) },
              { label: '协议 / 应用协议', value: `${flow.protocol ?? '—'} / ${flow.app_protocol ? flowAppProtocolLabel(flow.app_protocol) : '—'}` },
              { label: '方向', value: flow.direction ? <Tag tone="neutral">{flowDirectionLabel(flow.direction)}</Tag> : <Dash /> },
              { label: '开始时间', value: formatDateTime(flow.start_time) },
              { label: '结束时间', value: formatDateTime(flow.end_time) },
              { label: '持续时长', value: durationMs != null ? formatDuration(durationMs) : <Dash /> },
              { label: 'TCP 状态', value: flow.tcp_state || <Dash />, mono: true },
              { label: '数据包（总 / 正向 / 反向）', value: `${formatNumber(flow.packets_total ?? 0)} / ${formatNumber(flow.packets_fwd ?? 0)} / ${formatNumber(flow.packets_rev ?? 0)}` },
              { label: '字节数（总 / 正向 / 反向）', value: `${formatBytes(flow.bytes_total ?? 0)} / ${formatBytes(flow.bytes_fwd ?? 0)} / ${formatBytes(flow.bytes_rev ?? 0)}` },
              { label: '平均速率', value: avgRate != null ? formatBitrate(avgRate) : <Dash /> },
              { label: '风险评分', value: flow.risk_score != null ? String(flow.risk_score) : <Dash /> },
              { label: '告警数量', value: flow.alert_count != null ? formatNumber(flow.alert_count) : <Dash /> },
              { label: '地理信息', value: [flow.src_country, flow.src_city, flow.dst_country, flow.dst_city].filter(Boolean).join(' → ') || <Dash /> },
              { label: 'Flow Key', value: flow.flow_key || <Dash />, mono: true, copyable: Boolean(flow.flow_key), span: 'full' },
              { label: 'PCAP 文件 ID', value: flow.pcap_file_id != null ? `#${flow.pcap_file_id}` : <Dash />, mono: true },
            ]}
          />
          {flow.http && Object.keys(flow.http).length > 0 ? (
            <div>
              <div className="mb-1.5 text-small font-medium text-ink-1">HTTP 元数据</div>
              <CodeBlock code={JSON.stringify(flow.http, null, 2)} filename="http.json" highlight="json" maxHeight={260} />
            </div>
          ) : null}
          {flow.metadata && Object.keys(flow.metadata).length > 0 ? (
            <div>
              <div className="mb-1.5 text-small font-medium text-ink-1">协议元数据</div>
              <CodeBlock code={JSON.stringify(flow.metadata, null, 2)} filename="metadata.json" highlight="json" maxHeight={260} />
            </div>
          ) : null}
          {http == null && metadata == null ? <EmptyState compact title="暂无 HTTP / 协议元数据" description="该会话未解析出应用层元数据。" /> : null}
        </div>
      )}
    </Drawer>
  );
}
