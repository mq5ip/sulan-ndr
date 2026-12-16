// AI 模型对接引导：无外部服务商/默认服务商时突出提示本地降级与接入示例
import { ArrowRight, BrainCircuit, CheckCircle2, Cloud, Cpu, Info, KeyRound, Server, ShieldAlert, Sparkles } from 'lucide-react';
import { Button, Tag } from '@/components/ui';
import { useOpsRole } from '@/components/ops/common';
import type { Rec } from '@/api/ops/ai';

export interface AiModelGuideProps {
  status?: Rec;
  statusLoading?: boolean;
  /** 前往「服务商」页签（或新增服务商） */
  onGoProviders: () => void;
  /** 可选：前往 AI 对话 */
  onGoChat?: () => void;
}

interface Example {
  key: string;
  title: string;
  icon: typeof Cloud;
  baseUrl: string;
  model: string;
  keyHint: string;
  flag: string;
  flagTone: 'neutral' | 'cyan' | 'gold';
  note: string;
}

const EXAMPLES: Example[] = [
  {
    key: 'deepseek', title: 'DeepSeek 云 API', icon: Cloud,
    baseUrl: 'https://api.deepseek.com/v1', model: 'deepseek-chat',
    keyHint: '填写 API Key（sk-…）', flag: '默认不允许内网/回环', flagTone: 'neutral',
    note: 'OpenAI 兼容接口；保存后点击「测试」验证连通性，再设为默认服务商。',
  },
  {
    key: 'qwen', title: '通义千问（DashScope 兼容模式）', icon: Cloud,
    baseUrl: 'https://dashscope.aliyuncs.com/compatible-mode/v1', model: 'qwen-plus',
    keyHint: '填写 DashScope API Key', flag: '默认不允许内网/回环', flagTone: 'neutral',
    note: '也可使用企业自建的 DashScope/百炼兼容端点；模型名按实际开通的模型填写。',
  },
  {
    key: 'ollama', title: '本地 Ollama / vLLM（回环）', icon: Cpu,
    baseUrl: 'http://127.0.0.1:11434/v1', model: 'qwen2.5:7b',
    keyHint: 'API Key 可留空', flag: '需勾选「允许本机回环 allow_local」', flagTone: 'gold',
    note: '仅当模型服务运行在本机回环地址（127.0.0.1 / localhost / ::1）时勾选 allow_local；否则默认拒绝。',
  },
  {
    key: 'private', title: '内网 vLLM / 私有化模型', icon: Server,
    baseUrl: 'https://llm.corp.internal/v1', model: '按实际部署填写',
    keyHint: '按服务端鉴权填写或留空', flag: '需勾选「允许内网地址 allow_private」', flagTone: 'gold',
    note: '允许私网地址需显式勾选 allow_private（如 10.x / 172.16–31.x / 192.168.x）；云元数据、链路本地与保留地址永久拒绝。',
  },
];

function isExternalEnabled(status?: Rec): boolean {
  if (!status) return false;
  const def = status.default_provider as Rec | null | undefined;
  if (def) {
    const t = String(def.provider_type ?? '');
    if (t === 'local') return false;
    if (def.is_available === false) return false;
    if (def.enabled === false) return false;
    return true;
  }
  const providers = Array.isArray(status.providers) ? (status.providers as Rec[]) : [];
  return providers.some((p) => p.enabled !== false && p.is_available !== false && String(p.provider_type ?? '') !== 'local');
}

export default function AiModelGuide({ status, statusLoading, onGoProviders, onGoChat }: AiModelGuideProps) {
  const { isAdmin } = useOpsRole();
  if (statusLoading && !status) {
    return (
      <div className="tj-panel p-4" data-testid="ai-model-guide" data-state="loading">
        <div className="tj-skeleton h-4 w-64 rounded" />
        <div className="tj-skeleton mt-2 h-3 w-96 max-w-full rounded" />
      </div>
    );
  }
  const hasExternal = isExternalEnabled(status);
  const degraded = Boolean(status?.degraded);
  const def = (status?.default_provider ?? null) as Rec | null;
  const defName = def?.name ? String(def.name) : '';
  const defModel = def?.model ? String(def.model) : '';
  const defUrl = def?.base_url ? String(def.base_url) : '';
  const localName = String(status?.local_engine?.name ?? '本地规则引擎');

  if (hasExternal && !degraded) {
    return (
      <div
        className="flex flex-wrap items-center gap-2 rounded-md border border-[color-mix(in_srgb,var(--tj-ok)_35%,transparent)] bg-[color-mix(in_srgb,var(--tj-ok)_7%,var(--tj-bg-2))] px-4 py-2.5"
        data-testid="ai-model-guide" data-state="ready"
      >
        <CheckCircle2 size={15} className="shrink-0 text-ok" aria-hidden />
        <span className="text-small font-medium text-ink-1">已接入外部大模型</span>
        <Tag tone="ok">运行正常</Tag>
        <span className="min-w-0 flex-1 truncate text-small text-ink-2">
          默认服务商 <strong className="text-ink-1">{defName || '—'}</strong>
          {defModel ? <> · 模型 <code className="font-mono text-[12px] text-cyan-400">{defModel}</code></> : null}
          {defUrl ? <> · <span className="font-mono text-[11px] text-ink-3">{defUrl}</span></> : null}
        </span>
        <Button size="sm" variant="secondary" icon={<Server size={13} />} onClick={onGoProviders} data-testid="ai-model-guide-providers">服务商设置</Button>
        {onGoChat ? (
          <Button size="sm" variant="ghost" icon={<Sparkles size={13} />} onClick={onGoChat} data-testid="ai-model-guide-chat">开始 AI 对话</Button>
        ) : null}
      </div>
    );
  }

  return (
    <section
      className="relative overflow-hidden rounded-lg border border-[color-mix(in_srgb,var(--tj-gold-500)_42%,var(--tj-line-2))] bg-[color-mix(in_srgb,var(--tj-gold-500)_6%,var(--tj-bg-2))] p-4"
      data-testid="ai-model-guide" data-state="setup"
      aria-label="AI 模型对接引导"
    >
      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-start gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-[color-mix(in_srgb,var(--tj-gold-500)_45%,transparent)] bg-[color-mix(in_srgb,var(--tj-gold-500)_12%,transparent)] text-gold-500">
            <BrainCircuit size={18} aria-hidden />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-h3 font-semibold text-ink-1">尚未接入外部大模型：当前使用「{localName}」降级运行</h2>
              <Tag tone="gold">本地规则引擎 · 非大模型</Tag>
              {degraded ? <Tag tone="gold">降级中</Tag> : null}
            </div>
            <p className="mt-1.5 max-w-[880px] text-small leading-6 text-ink-2">
              未配置可用的外部服务商或默认服务商不可达时，AI 对话、研判与报告由本地规则引擎生成（结果会标注「本地降级」），并非真实大模型推理。
              {isAdmin
                ? '你是管理员：进入「服务商」新增一个 OpenAI 兼容模型服务，填写 Base URL / 模型 / API Key 并设为默认即可完成对接。'
                : '请联系管理员在「服务商」中配置并启用 OpenAI 兼容模型（DeepSeek、通义千问、本地 Ollama / vLLM 等）。'}
              {defName ? <> 当前默认服务商 <strong>{defName}</strong> 当前不可用或处于降级状态。</> : null}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="primary"
              icon={<KeyRound size={14} />}
              iconRight={<ArrowRight size={13} />}
              onClick={onGoProviders}
              data-testid="ai-model-guide-providers"
            >
              {isAdmin ? '前往服务商配置模型' : '查看服务商配置'}
            </Button>
            {onGoChat ? (
              <Button size="sm" variant="secondary" icon={<Sparkles size={13} />} onClick={onGoChat} data-testid="ai-model-guide-chat">
                继续使用本地降级对话
              </Button>
            ) : null}
          </div>
        </div>

        <div className="rounded-md border border-line-1 bg-bg-1/70 p-3">
          <div className="mb-2 flex items-center gap-1.5 text-caption font-medium text-ink-2">
            <Info size={13} className="text-cyan-400" aria-hidden />
            配置入口：服务商 → 新增服务商（仅管理员可写；API Key 仅写不读、保存后不回显）。以下是常见 OpenAI 兼容模型示例，可直接填入表单：
          </div>
          <div className="grid grid-cols-1 gap-2 md:grid-cols-2 xl:grid-cols-4">
            {EXAMPLES.map((ex) => {
              const Icon = ex.icon;
              return (
                <div key={ex.key} className="flex min-w-0 flex-col gap-1.5 rounded-md border border-line-1 bg-bg-2/80 p-2.5" data-testid={`ai-model-example-${ex.key}`}>
                  <div className="flex items-center gap-1.5 text-small font-medium text-ink-1"><Icon size={14} className="shrink-0 text-cyan-400" aria-hidden />{ex.title}</div>
                  <dl className="space-y-1 text-[11px]">
                    <div className="flex gap-1.5"><dt className="w-14 shrink-0 text-ink-3">Base URL</dt><dd className="min-w-0 break-all font-mono text-ink-2">{ex.baseUrl}</dd></div>
                    <div className="flex gap-1.5"><dt className="w-14 shrink-0 text-ink-3">模型</dt><dd className="min-w-0 break-all font-mono text-ink-2">{ex.model}</dd></div>
                    <div className="flex gap-1.5"><dt className="w-14 shrink-0 text-ink-3">API Key</dt><dd className="min-w-0 text-ink-2">{ex.keyHint}</dd></div>
                  </dl>
                  <div><Tag tone={ex.flagTone}>{ex.flag}</Tag></div>
                  <p className="text-[11px] leading-4 text-ink-3">{ex.note}</p>
                </div>
              );
            })}
          </div>
          <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-ink-3">
            <span className="inline-flex items-center gap-1"><ShieldAlert size={12} className="text-gold-500" aria-hidden />出站安全：默认拒绝私网/回环/云元数据；仅显式勾选 <code className="font-mono text-ink-2">allow_local</code>（本机回环）或 <code className="font-mono text-ink-2">allow_private</code>（内网）后放行对应范围。</span>
            <span>服务商表单「高级配置 (JSON)」中的其余字段（如 extra_headers）会原样保留。</span>
          </div>
        </div>
      </div>
    </section>
  );
}
