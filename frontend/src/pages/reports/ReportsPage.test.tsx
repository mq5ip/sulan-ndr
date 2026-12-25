import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import type { ReactNode } from 'react';
import { TooltipProvider } from '@/components/ui';
import ReportsPage from './ReportsPage';
import { aiApi } from '@/api/ops/ai';
import { incidentsApi } from '@/api/ops/incidents';
import { toast } from '@/stores/toast';
import { useAuthStore } from '@/stores/auth';
import type { UserOut } from '@/types/api';

vi.mock('@/api/ops/ai', () => ({
  aiApi: { reports: vi.fn(), createReport: vi.fn(), getReport: vi.fn(), deleteReport: vi.fn(), downloadReport: vi.fn() },
}));
vi.mock('@/api/ops/incidents', () => ({ incidentsApi: { list: vi.fn() } }));
vi.mock('@/stores/toast', () => ({ toast: { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() } }));

const admin: UserOut = {
  id: 1, username: 'admin', role: 'admin', is_active: true, must_change_password: false,
  failed_login_count: 0, locked_until: null, last_login_at: null, last_login_ip: null,
  created_at: '2026-12-15T00:00:00Z', updated_at: '2026-12-15T00:00:00Z',
};

function makeReport(over: Record<string, any> = {}): Record<string, any> {
  return {
    id: 11,
    report_uid: 'RPT-TEST-0011',
    title: '每日安全态势报告',
    report_type: 'daily',
    format: 'docx',
    status: 'ready',
    ref_type: null,
    ref_id: null,
    period_start: '2026-12-16T00:00:00Z',
    period_end: '2026-12-17T00:00:00Z',
    provider: 'local',
    model: 'local-template',
    is_fallback: true,
    error: null,
    content_markdown: '# 每日安全态势报告\n\n## 八、研判建议\n\n1. 优先处置严重级别告警。',
    content_json: { title: '每日安全态势报告', recommendations: ['优先处置严重级别告警。'] },
    available_formats: ['md', 'json', 'docx', 'pdf'],
    created_at: '2026-12-17T01:00:00Z',
    updated_at: '2026-12-17T01:00:00Z',
    ...over,
  };
}

function pageOf(items: Record<string, any>[]) {
  return { items, total: items.length, page: 1, page_size: 20, pages: items.length ? 1 : 0 };
}

function wrap(node: ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 }, mutations: { retry: false } } });
  return (
    <TooltipProvider>
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/reports']}>{node}</MemoryRouter>
      </QueryClientProvider>
    </TooltipProvider>
  );
}

async function findRow(title: string): Promise<HTMLElement> {
  const titleNode = await screen.findByText(title);
  const row = titleNode.closest('tr');
  if (!row) throw new Error('未找到报告行：' + title);
  return row;
}

beforeEach(() => {
  vi.clearAllMocks();
  useAuthStore.setState({ user: admin, accessToken: 't', refreshToken: 'r' } as never);
  vi.mocked(aiApi.reports).mockResolvedValue(pageOf([makeReport()]));
  vi.mocked(aiApi.downloadReport).mockResolvedValue('RPT-TEST-0011.docx');
  vi.mocked(aiApi.getReport).mockResolvedValue(makeReport());
  vi.mocked(aiApi.createReport).mockResolvedValue({});
  vi.mocked(incidentsApi.list).mockResolvedValue({ items: [], total: 0, page: 1, page_size: 50, pages: 0 });
});

afterEach(() => {
  cleanup();
});

describe('ReportsPage 导出格式', () => {
  it('格式列规范化展示 Markdown、JSON、Word (.docx) 与 PDF (.pdf)', async () => {
    vi.mocked(aiApi.reports).mockResolvedValue(pageOf([
      makeReport({ id: 31, report_uid: 'RPT-MD', title: 'MD 兼容报告', format: 'MD' }),
      makeReport({ id: 32, report_uid: 'RPT-JSON', title: 'JSON 预览报告', format: 'json' }),
      makeReport({ id: 33, report_uid: 'RPT-DOCX', title: 'Word 专项报告', format: 'DOCX' }),
      makeReport({ id: 34, report_uid: 'RPT-PDF', title: 'PDF 通报报告', format: 'pdf' }),
    ]));
    render(wrap(<ReportsPage />));
    const mdRow = await findRow('MD 兼容报告');
    const jsonRow = await findRow('JSON 预览报告');
    const docxRow = await findRow('Word 专项报告');
    const pdfRow = await findRow('PDF 通报报告');
    // 批量删除接入后表格首列为多选列：按表头定位「格式」列，避免依赖固定下标。
    const headers = screen.getAllByRole('columnheader').map((h) => h.textContent?.trim() ?? '');
    const formatCol = headers.findIndex((h) => h === '格式');
    expect(formatCol).toBeGreaterThanOrEqual(0);
    expect(within(mdRow).getAllByRole('cell')[formatCol].textContent).toBe('Markdown');
    expect(within(jsonRow).getAllByRole('cell')[formatCol].textContent).toBe('JSON');
    expect(within(docxRow).getAllByRole('cell')[formatCol].textContent).toBe('Word (.docx)');
    expect(within(pdfRow).getAllByRole('cell')[formatCol].textContent).toBe('PDF (.pdf)');
    // 每种格式的报告都可以按需导出为四种下载格式。
    expect(within(pdfRow).getAllByRole('button').map((b) => b.textContent?.trim())).toEqual(expect.arrayContaining(['MD', 'JSON', 'DOCX', 'PDF']));
  });

  it('生成表单提供 Word/PDF 选项，并按所选格式提交创建请求', async () => {
    render(wrap(<ReportsPage />));
    await findRow('每日安全态势报告');
    fireEvent.click(screen.getByRole('button', { name: '生成报告' }));
    let dialog = await screen.findByRole('dialog');
    let formatSelect = within(dialog).getByLabelText('输出格式') as HTMLSelectElement;
    expect(Array.from(formatSelect.options).map((o) => o.value)).toEqual(['markdown', 'json', 'docx', 'pdf']);
    expect(Array.from(formatSelect.options).map((o) => o.text)).toEqual(['Markdown', 'JSON', 'Word (.docx)', 'PDF (.pdf)']);
    expect(formatSelect.value).toBe('markdown');
    fireEvent.change(formatSelect, { target: { value: 'docx' } });
    fireEvent.change(within(dialog).getByPlaceholderText('例如 每日安全简报'), { target: { value: '每日 Word 报告' } });
    fireEvent.click(within(dialog).getByRole('button', { name: '生成报告' }));
    await waitFor(() => expect(aiApi.createReport).toHaveBeenCalledTimes(1));
    expect(vi.mocked(aiApi.createReport).mock.calls[0][0]).toMatchObject({
      report_type: 'daily', format: 'docx', title: '每日 Word 报告',
    });
    expect(typeof vi.mocked(aiApi.createReport).mock.calls[0][0].period_start).toBe('string');
    expect(typeof vi.mocked(aiApi.createReport).mock.calls[0][0].period_end).toBe('string');
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    fireEvent.click(screen.getByRole('button', { name: '生成报告' }));
    dialog = await screen.findByRole('dialog');
    formatSelect = within(dialog).getByLabelText('输出格式') as HTMLSelectElement;
    fireEvent.change(formatSelect, { target: { value: 'pdf' } });
    fireEvent.click(within(dialog).getByRole('button', { name: '生成报告' }));
    await waitFor(() => expect(aiApi.createReport).toHaveBeenCalledTimes(2));
    expect(vi.mocked(aiApi.createReport).mock.calls[1][0]).toMatchObject({ report_type: 'daily', format: 'pdf' });
  });

  it('行操作保留 MD/JSON，并可按 .docx / .pdf 扩展名下载 Word 与 PDF', async () => {
    render(wrap(<ReportsPage />));
    const row = await findRow('每日安全态势报告');
    expect(within(row).getAllByRole('button').map((b) => b.textContent?.trim())).toEqual(expect.arrayContaining(['预览', 'MD', 'JSON', 'DOCX', 'PDF', '删除']));
    fireEvent.click(within(row).getByRole('button', { name: 'DOCX' }));
    await waitFor(() => expect(aiApi.downloadReport).toHaveBeenNthCalledWith(1, 11, 'docx', 'RPT-TEST-0011.docx'));
    await waitFor(() => expect(toast.success).toHaveBeenCalledWith('已下载 DOCX 文件'));
    fireEvent.click(within(row).getByRole('button', { name: 'PDF' }));
    await waitFor(() => expect(aiApi.downloadReport).toHaveBeenNthCalledWith(2, 11, 'pdf', 'RPT-TEST-0011.pdf'));
    await waitFor(() => expect(toast.success).toHaveBeenCalledWith('已下载 PDF 文件'));
  });

  it('Word/PDF 报告预览仍展示 Markdown 正文，抽屉可下载 Word 与 PDF', async () => {
    vi.mocked(aiApi.reports).mockResolvedValue(pageOf([makeReport({ format: 'pdf' })]));
    vi.mocked(aiApi.getReport).mockResolvedValue(makeReport({ format: 'pdf' }));
    render(wrap(<ReportsPage />));
    const row = await findRow('每日安全态势报告');
    fireEvent.click(within(row).getByRole('button', { name: '预览' }));
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => expect(aiApi.getReport).toHaveBeenCalledWith(11));
    expect(within(dialog).getByText('报告正文（Markdown）')).toBeTruthy();
    await waitFor(() => expect(dialog.textContent).toContain('优先处置严重级别告警。'));
    expect(within(dialog).getAllByRole('button').map((b) => b.textContent?.trim())).toEqual(expect.arrayContaining(['下载 MD', '下载 JSON', '下载 Word', '下载 PDF']));
    fireEvent.click(within(dialog).getByRole('button', { name: '下载 Word' }));
    await waitFor(() => expect(aiApi.downloadReport).toHaveBeenNthCalledWith(1, 11, 'docx', 'RPT-TEST-0011.docx'));
    fireEvent.click(within(dialog).getByRole('button', { name: '下载 PDF' }));
    await waitFor(() => expect(aiApi.downloadReport).toHaveBeenNthCalledWith(2, 11, 'pdf', 'RPT-TEST-0011.pdf'));
  });

  it('JSON 报告预览继续显示结构化 JSON 内容', async () => {
    const jsonReport = makeReport({ format: 'json', content_json: { title: 'JSON-only-marker-917' }, content_markdown: '# MARKDOWN-ONLY-MARKER-917' });
    vi.mocked(aiApi.reports).mockResolvedValue(pageOf([jsonReport]));
    vi.mocked(aiApi.getReport).mockResolvedValue(jsonReport);
    render(wrap(<ReportsPage />));
    const row = await findRow('每日安全态势报告');
    fireEvent.click(within(row).getByRole('button', { name: '预览' }));
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => expect(dialog.textContent).toContain('JSON-only-marker-917'));
    expect(dialog.textContent).not.toContain('MARKDOWN-ONLY-MARKER-917');
  });
});
