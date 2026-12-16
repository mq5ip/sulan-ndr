// TLS 会话密钥库（NSS key-log）：管理员导入/删除，所有角色可查看元数据（接口不返回密钥材料）
import { useMemo, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { ClipboardPaste, FileText, KeyRound, RefreshCw, ShieldAlert, Trash2, Upload } from 'lucide-react';
import { Banner, Button, ConfirmDialog, DataTable, Drawer, Modal, Select, Tag, Textarea, type DataTableColumn } from '@/components/ui';
import { Dash, OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import { captureApi, type TlsKeyImportResult, type TlsKeyItem } from '@/api/ops/capture';
import { errorMessage } from '@/api/client';
import { formatDateTime, formatRelativeTime } from '@/lib/format';
import { useSystemInfo } from '@/hooks/useSystemInfo';
import { toast } from '@/stores/toast';
import {
  KEYLOG_ACCEPTED_LABELS,
  KEYLOG_MAX_BYTES,
  formatKeylogImportSummary,
  keylogRejectReasonLabel,
  parseKeylogError,
  validateKeylogText,
  type KeylogErrorInfo,
} from './tlsDecrypt';

export interface TlsKeyManagerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** 密钥导入/删除/清空成功后回调（用于提示或刷新外部列表） */
  onChanged?: () => void;
}

function shortRandom(value: string | null | undefined): string {
  const v = value || '';
  if (v.length <= 28) return v || '—';
  return `${v.slice(0, 16)}…${v.slice(-12)}`;
}

function roleLabelZh(role: string | null | undefined): string {
  if (role === 'admin') return '管理员';
  if (role === 'analyst') return '分析员';
  if (role === 'viewer') return '只读用户';
  return role || '未知角色';
}

export function TlsKeyManager({ open, onOpenChange, onChanged }: TlsKeyManagerProps) {
  const qc = useQueryClient();
  const { isAdmin, role } = useOpsRole();
  const { features } = useSystemInfo();
  const featureOff = features?.tls_decrypt === false;

  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [label, setLabel] = useState('');

  const listQuery = useQuery({
    queryKey: ['ops', 'capture', 'tls-keys', { page, pageSize, label }],
    queryFn: () => captureApi.tlsKeys({ page, page_size: pageSize, ...(label ? { label } : {}) }),
    enabled: open,
    placeholderData: (prev) => prev,
  });
  const rows: TlsKeyItem[] = Array.isArray(listQuery.data?.items) ? (listQuery.data?.items as TlsKeyItem[]) : [];
  const total = listQuery.data?.total ?? 0;

  const [importOpen, setImportOpen] = useState(false);
  const [importMode, setImportMode] = useState<'file' | 'paste'>('file');
  const [file, setFile] = useState<File | null>(null);
  const [pasteText, setPasteText] = useState('');
  const [importing, setImporting] = useState(false);
  const [importResult, setImportResult] = useState<TlsKeyImportResult | null>(null);
  const [importError, setImportError] = useState<KeylogErrorInfo | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [deleteTarget, setDeleteTarget] = useState<TlsKeyItem | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [clearOpen, setClearOpen] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [clearError, setClearError] = useState<string | null>(null);

  const resetImportDraft = () => {
    setImportMode('file');
    setFile(null);
    setPasteText('');
    setImportError(null);
    setImportResult(null);
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  const openImport = () => {
    resetImportDraft();
    setImportOpen(true);
  };

  const closeImport = () => {
    if (importing) return;
    setImportOpen(false);
    resetImportDraft();
  };

  const refreshAfterChange = async () => {
    await qc.invalidateQueries({ queryKey: ['ops', 'capture', 'tls-keys'] });
    onChanged?.();
  };

  const submitImport = async () => {
    setImportError(null);
    if (importMode === 'file') {
      if (!file) {
        setImportError({ message: '请选择 key-log 文件。', rejectedLines: [] });
        return;
      }
      if (file.size <= 0) {
        setImportError({ message: '所选 key-log 文件为空。', rejectedLines: [] });
        return;
      }
      if (file.size > KEYLOG_MAX_BYTES) {
        setImportError({ message: `文件大小 ${(file.size / 1024 / 1024).toFixed(2)} MiB 超过上限 2 MiB，请拆分后导入。`, rejectedLines: [] });
        return;
      }
    } else {
      const check = validateKeylogText(pasteText);
      if (!check.ok) {
        setImportError({ message: check.message || 'key-log 内容无效。', rejectedLines: [] });
        return;
      }
    }
    setImporting(true);
    try {
      const result = importMode === 'file' && file ? await captureApi.importTlsKeyFile(file) : await captureApi.importTlsKeyText(pasteText);
      setImportResult(result);
      setPage(1);
      await refreshAfterChange();
      toast.success(`导入完成：新增 ${result.imported ?? 0}，更新 ${result.updated ?? 0}，拒绝 ${result.rejected ?? 0}`);
    } catch (e) {
      setImportError(parseKeylogError(e, '导入 key-log 失败'));
    } finally {
      setImporting(false);
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    setDeleteError(null);
    try {
      await captureApi.deleteTlsKey(deleteTarget.id);
      toast.success(`已删除 TLS 会话密钥 #${deleteTarget.id}`);
      setDeleteTarget(null);
      if (rows.length === 1 && page > 1) setPage(page - 1);
      await refreshAfterChange();
    } catch (e) {
      setDeleteError(errorMessage(e, '删除密钥失败'));
    } finally {
      setDeleting(false);
    }
  };

  const confirmClear = async () => {
    setClearing(true);
    setClearError(null);
    try {
      const res = await captureApi.clearTlsKeys();
      toast.success(`已清空 TLS 会话密钥（共 ${res.deleted ?? 0} 条）`);
      setClearOpen(false);
      setPage(1);
      await refreshAfterChange();
    } catch (e) {
      setClearError(errorMessage(e, '清空密钥失败'));
    } finally {
      setClearing(false);
    }
  };

  const columns = useMemo<DataTableColumn<TlsKeyItem>[]>(() => [
    {
      id: 'id', header: 'ID', width: 64,
      cell: (r) => <span className="font-mono text-[12px] text-ink-3">#{r.id}</span>,
    },
    {
      id: 'label', header: '标签', width: 230,
      cell: (r) => <Tag tone="outline">{r.label || '—'}</Tag>,
    },
    {
      id: 'client_random', header: 'ClientRandom（元数据）', width: 260,
      cell: (r) => <span className="font-mono text-[12px] text-ink-2" title={r.client_random || ''}>{shortRandom(r.client_random)}</span>,
    },
    {
      id: 'source', header: '来源', width: 160,
      cell: (r) => <span className="break-all font-mono text-[11px] text-ink-2">{r.source || '—'}</span>,
    },
    {
      id: 'created_at', header: '导入时间', width: 150,
      cell: (r) => (
        <div className="text-[12px]">
          <div className="text-ink-2">{formatDateTime(r.created_at)}</div>
          <div className="text-[11px] text-ink-3">{r.created_at ? formatRelativeTime(r.created_at) : ''}{r.created_by != null ? ` · 用户 #${r.created_by}` : ''}</div>
        </div>
      ),
    },
    {
      id: 'last_used_at', header: '最近使用', width: 130,
      cell: (r) => (r.last_used_at ? (
        <div className="text-[12px]"><div className="text-ink-2">{formatDateTime(r.last_used_at)}</div><div className="text-[11px] text-ink-3">{formatRelativeTime(r.last_used_at)}</div></div>
      ) : <span className="text-[11px] text-ink-3">尚未使用</span>),
    },
    {
      id: 'actions', header: '操作', width: 90,
      cell: (r) => (
        <RoleButton
          minRole="admin" size="sm" variant="ghost" icon={<Trash2 size={13} />}
          deniedTip="仅管理员可删除会话密钥"
          data-testid={`tls-key-delete-${r.id}`}
          onClick={(e) => { e.stopPropagation(); setDeleteError(null); setDeleteTarget(r); }}
        >删除</RoleButton>
      ),
    },
  ], []);

  const importModeButtonClass = (active: boolean) =>
    `inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-small ${active ? 'border-cyan-500 bg-cyan-soft text-cyan-500' : 'border-line-2 bg-bg-2 text-ink-2 hover:text-ink-1'}`;

  return (
    <>
      <Drawer
        open={open}
        onOpenChange={(o) => { if (!o) { setDeleteTarget(null); setClearOpen(false); } onOpenChange(o); }}
        title="TLS 会话密钥库"
        description="NSS key-log（SSLKEYLOGFILE）会话密钥管理：仅解密导入后新采集/回放的 TLS 会话，明文只在内存分析、不落盘。"
        size="xl"
        headerExtra={(
          <Button size="sm" variant="ghost" icon={<RefreshCw size={13} />} loading={listQuery.isFetching} onClick={() => void listQuery.refetch()}>刷新</Button>
        )}
      >
        <div className="space-y-4" data-testid="tls-key-manager">
          {featureOff ? (
            <div data-testid="tls-key-feature-off">
              <Banner tone="warn" icon={<ShieldAlert size={14} />}>
                当前部署未启用 TLS 密钥解密能力（features.tls_decrypt=false）。密钥可导入管理，但新会话不会尝试解密；请检查服务端运行环境（cryptography 依赖与能力开关）。
              </Banner>
            </div>
          ) : null}
          <Banner tone="info" icon={<KeyRound size={14} />}>
            接口仅返回密钥元数据（标签 / ClientRandom / 来源 / 时间），永不回显密钥材料。密钥按 ClientRandom 与标签存储；导入后需重新采集或回放对应 TLS 流量才会触发解密。删除或清空仅影响之后的新会话，已入库的会话与明文摘要不会回滚。
          </Banner>
          {!isAdmin ? (
            <div data-testid="tls-key-readonly-banner">
              <Banner tone="warn">
                当前账号为{roleLabelZh(role)}（{role ?? 'unknown'}），密钥库为只读视图；导入、删除与清空仅管理员可操作。
              </Banner>
            </div>
          ) : null}
          {listQuery.error ? <OpsErrorBanner error={listQuery.error} onRetry={() => void listQuery.refetch()} title="会话密钥列表加载失败" /> : null}
          <div className="rounded-md border border-line-1 bg-bg-2/60 p-3">
            <div className="flex flex-wrap items-center gap-2">
              <Select
                aria-label="按标签筛选密钥" className="w-64" value={label}
                onChange={(e) => { setLabel(e.target.value); setPage(1); }}
                data-testid="tls-key-label-filter"
              >
                <option value="">全部标签</option>
                {KEYLOG_ACCEPTED_LABELS.map((l) => <option key={l} value={l}>{l}</option>)}
              </Select>
              <span className="text-caption text-ink-3">共 {total} 条密钥</span>
              <div className="ml-auto flex flex-wrap items-center gap-2">
                <RoleButton minRole="admin" size="sm" variant="primary" icon={<Upload size={13} />} data-testid="tls-key-import-open" onClick={openImport}>导入 key-log</RoleButton>
                <RoleButton
                  minRole="admin" size="sm" variant="outline-danger" icon={<Trash2 size={13} />}
                  disabled={total === 0 || listQuery.isLoading}
                  disabledTip={total === 0 ? '密钥库为空，无需清空' : undefined}
                  data-testid="tls-key-clear-open"
                  onClick={() => { setClearError(null); setClearOpen(true); }}
                >清空密钥</RoleButton>
              </div>
            </div>
          </div>
          <DataTable
            columns={columns} data={rows} rowKey={(r) => String(r.id)}
            loading={listQuery.isLoading} error={listQuery.error ? errorMessage(listQuery.error, '加载失败') : null}
            onRetry={() => void listQuery.refetch()}
            emptyTitle={label ? '该标签下暂无会话密钥' : '尚未导入 TLS 会话密钥'}
            emptyDescription={label ? '切换标签筛选，或导入包含该标签的 key-log 条目。' : '导入浏览器/客户端导出的 SSLKEYLOGFILE（NSS key-log 文本，≤ 2 MiB / 5000 行），随后重新回放 TLS 流量即可尝试解密应用层。'}
            serverPagination={{ page, pageSize: pageSize, total, onPageChange: setPage, onPageSizeChange: (s) => { setPageSize(s); setPage(1); } }}
          />
          <Dash />
        </div>
      </Drawer>

      <Modal
        open={importOpen}
        onOpenChange={(o) => { if (!o) closeImport(); else setImportOpen(true); }}
        title="导入 TLS 会话密钥（NSS key-log）"
        description="粘贴或选择 key-log 文本（如 SSLKEYLOGFILE / keylogfile.txt）。支持 NSS 标准标签与十六进制密钥材料，重复条目会更新。"
        size="lg"
        footer={importResult ? (
          <Button variant="primary" onClick={closeImport} data-testid="tls-key-import-done">完成</Button>
        ) : (
          <>
            <Button variant="ghost" onClick={closeImport} disabled={importing}>取消</Button>
            <Button variant="primary" icon={<Upload size={13} />} loading={importing} disabled={importing} onClick={() => void submitImport()} data-testid="tls-key-import-submit">开始导入</Button>
          </>
        )}
      >
        <div className="space-y-4" data-testid="tls-key-import-modal">
          {importResult ? (
            <div className="space-y-3" data-testid="tls-key-import-result">
              <Banner tone={importResult.rejected > 0 ? 'warn' : 'info'}>
                {importResult.rejected > 0
                  ? '部分行被拒绝，已导入其余有效条目。拒绝原因见下表，可修正后重新导入。'
                  : 'key-log 已解析并写入密钥库；重新回放或新采集对应 TLS 流量时将尝试解密。'}
              </Banner>
              <div className="rounded-md border border-line-1 bg-bg-2 px-3 py-3">
                <div className="text-body font-medium text-ink-1">导入完成</div>
                <div className="mt-1 text-small text-ink-2">{formatKeylogImportSummary(importResult)}</div>
                <div className="mt-2 flex flex-wrap gap-1.5">
                  <Tag tone="ok">新增 {importResult.imported ?? 0}</Tag>
                  <Tag tone="cyan">更新 {importResult.updated ?? 0}</Tag>
                  <Tag tone="neutral">重复 {importResult.duplicates ?? 0}</Tag>
                  <Tag tone={importResult.rejected > 0 ? 'cinnabar' : 'outline'}>拒绝 {importResult.rejected ?? 0}</Tag>
                </div>
              </div>
              {Array.isArray(importResult.rejected_lines) && importResult.rejected_lines.length > 0 ? (
                <div data-testid="tls-key-rejected-lines">
                  <div className="mb-1.5 text-caption font-medium uppercase tracking-wider text-ink-3">被拒绝的行（最多展示前 50 条）</div>
                  <div className="tj-scroll max-h-[220px] overflow-y-auto rounded-md border border-line-1">
                    <table className="w-full text-left text-small">
                      <thead className="bg-bg-2 text-caption text-ink-3"><tr><th className="px-3 py-1.5 font-medium">行号</th><th className="px-3 py-1.5 font-medium">原因</th></tr></thead>
                      <tbody>
                        {importResult.rejected_lines.map((line, i) => (
                          <tr key={`${line.line}-${i}`} className="border-t border-line-1">
                            <td className="px-3 py-1.5 font-mono text-[12px] text-ink-2">第 {line.line} 行</td>
                            <td className="px-3 py-1.5 text-ink-2">{keylogRejectReasonLabel(line.reason)} <span className="font-mono text-[11px] text-ink-3">({line.reason})</span></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              ) : null}
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-center gap-2" role="group" aria-label="导入方式">
                <button type="button" className={importModeButtonClass(importMode === 'file')} aria-pressed={importMode === 'file'} data-testid="tls-key-mode-file" onClick={() => { setImportMode('file'); setImportError(null); }}>
                  <FileText size={13} aria-hidden /> 选择文件
                </button>
                <button type="button" className={importModeButtonClass(importMode === 'paste')} aria-pressed={importMode === 'paste'} data-testid="tls-key-mode-paste" onClick={() => { setImportMode('paste'); setImportError(null); }}>
                  <ClipboardPaste size={13} aria-hidden /> 粘贴文本
                </button>
                <span className="text-caption text-ink-3">上限 2 MiB / 5000 行 · 仅接受 UTF-8 文本</span>
              </div>
              {importMode === 'file' ? (
                <div className="space-y-2">
                  <label htmlFor="tls-key-file" className="block text-small font-medium text-ink-2">key-log 文件</label>
                  <input
                    id="tls-key-file" ref={fileInputRef} type="file" accept=".log,.keylog,.txt,text/plain"
                    className="block w-full cursor-pointer rounded-md border border-line-2 bg-bg-2 px-3 py-2 text-small text-ink-2 file:mr-3 file:rounded file:border-0 file:bg-bg-3 file:px-2.5 file:py-1 file:text-small file:text-ink-1 hover:border-line-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[color:var(--tj-focus-ring)]"
                    data-testid="tls-key-file-input"
                    onChange={(e) => { setFile(e.target.files?.[0] ?? null); setImportError(null); }}
                  />
                  {file ? (
                    <div className="text-caption text-ink-3">已选择 <span className="font-mono text-ink-2">{file.name}</span>（{(file.size / 1024).toFixed(1)} KiB）</div>
                  ) : (
                    <div className="text-caption text-ink-3">选择从客户端/浏览器导出的 SSLKEYLOGFILE；文件名仅作为来源记录，不包含密钥内容。</div>
                  )}
                </div>
              ) : (
                <div className="space-y-1.5">
                  <label htmlFor="tls-key-paste" className="block text-small font-medium text-ink-2">key-log 文本</label>
                  <Textarea
                    id="tls-key-paste" rows={9} value={pasteText} spellCheck={false}
                    onChange={(e) => { setPasteText(e.target.value); setImportError(null); }}
                    placeholder={'每行一条，格式：标签 ClientRandom 密钥材料\n例：CLIENT_RANDOM <64位十六进制> <96位十六进制>' }
                    className="font-mono text-[12px]" data-testid="tls-key-paste-input"
                  />
                  <div className="text-caption text-ink-3">支持标签：{KEYLOG_ACCEPTED_LABELS.join('、')}。粘贴内容仅通过 HTTPS/同源 POST 提交，不会保存在浏览器本地存储。</div>
                </div>
              )}
              {importError ? (
                <div role="alert" data-testid="tls-key-import-error" className="space-y-2">
                  <Banner tone="danger">导入失败：{importError.message}{importError.rejectedCount ? `（已拒绝 ${importError.rejectedCount} 行）` : ''}</Banner>
                  {importError.rejectedLines.length > 0 ? (
                    <div className="tj-scroll max-h-[180px] overflow-y-auto rounded-md border border-line-1">
                      <table className="w-full text-left text-small">
                        <thead className="bg-bg-2 text-caption text-ink-3"><tr><th className="px-3 py-1.5 font-medium">行号</th><th className="px-3 py-1.5 font-medium">原因</th></tr></thead>
                        <tbody>
                          {importError.rejectedLines.map((line, i) => (
                            <tr key={`${line.line}-${i}`} className="border-t border-line-1">
                              <td className="px-3 py-1.5 font-mono text-[12px] text-ink-2">第 {line.line} 行</td>
                              <td className="px-3 py-1.5 text-ink-2">{keylogRejectReasonLabel(line.reason)} <span className="font-mono text-[11px] text-ink-3">({line.reason})</span></td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : null}
                </div>
              ) : null}
            </>
          )}
        </div>
      </Modal>

      <ConfirmDialog
        open={deleteTarget !== null}
        onOpenChange={(o) => { if (!deleting && !o) { setDeleteTarget(null); setDeleteError(null); } }}
        title="删除 TLS 会话密钥？"
        target={deleteTarget ? `#${deleteTarget.id} · ${deleteTarget.label} · ${shortRandom(deleteTarget.client_random)}` : undefined}
        impact={[
          '删除后，依赖该密钥的新采集/回放 TLS 会话将无法解密应用层内容。',
          '已解密入库的会话摘要与明文 HTTP 解析不会回滚。',
          '删除操作将写入审计日志。',
        ]}
        confirmLabel="删除密钥"
        loading={deleting}
        error={deleteError}
        onConfirm={() => void confirmDelete()}
      />
      <ConfirmDialog
        open={clearOpen}
        onOpenChange={(o) => { if (!clearing) { setClearOpen(o); setClearError(null); } }}
        title="清空全部 TLS 会话密钥？"
        target={`全部会话密钥（当前共 ${total} 条）`}
        impact={[
          '清空后，所有依赖已导入密钥的新采集/回放 TLS 会话都无法解密。',
          '已入库的会话与明文摘要不会回滚。',
          '此操作不可撤销，将写入审计日志。',
        ]}
        confirmLabel="清空密钥"
        loading={clearing}
        error={clearError}
        onConfirm={() => void confirmClear()}
      />
    </>
  );
}

export default TlsKeyManager;
