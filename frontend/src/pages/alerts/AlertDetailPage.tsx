// 告警独立详情页 /alerts/:id
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import { ArrowLeft, Siren, Sparkles } from 'lucide-react';
import { Button, Tag } from '@/components/ui';
import { PageHeader } from '@/components/domain';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { AlertDetailView } from '@/components/ops/AlertDetailView';
import { RoleButton } from '@/components/ops/common';
import { alertTriagePath } from '@/lib/aiLinks';

export default function AlertDetailPage() {
  const { id } = useParams<{ id: string }>();
  useDocumentTitle(id ? `告警 #${id}` : '告警详情');
  const navigate = useNavigate();
  const qc = useQueryClient();

  const invalidate = () => {
    void qc.invalidateQueries({ queryKey: ['ops', 'alerts'] });
    void qc.invalidateQueries({ queryKey: ['alerts', 'center'] });
  };

  return (
    <div className="animate-tj-fade-in space-y-4" data-testid="alert-detail-page">
      <PageHeader
        title={id ? `告警详情 #${id}` : '告警详情'}
        icon={<Siren size={20} />}
        description="告警的完整证据链、关联事件与处置记录；证据与处置动作实时同步到告警中心。"
        breadcrumb={[{ label: '告警中心', to: '/alerts' }, { label: id ? `#${id}` : '详情' }]}
        meta={
          <Tag tone="outline" className="font-mono">
            /api/v1/alerts/{id ?? ':id'}
          </Tag>
        }
        actions={
          <>
            <RoleButton
              minRole="analyst"
              variant="secondary"
              size="sm"
              icon={<Sparkles size={13} />}
              disabled={!id}
              onClick={() => { if (id) navigate(alertTriagePath(id)); }}
              data-testid="alert-ai-triage"
            >
              AI 研判
            </RoleButton>
            <Button variant="ghost" size="sm" icon={<ArrowLeft size={13} />} onClick={() => navigate('/alerts')}>
              返回告警中心
            </Button>
          </>
        }
      />
      {id ? (
        <AlertDetailView alertId={id} onChanged={invalidate} onDeleted={() => navigate('/alerts', { replace: true })} />
      ) : (
        <div className="text-small text-ink-3">
          缺少告警 ID，<Link to="/alerts" className="text-cyan-400 hover:underline">返回告警中心</Link>。
        </div>
      )}
    </div>
  );
}