import { act } from 'react';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import type { GeoPoint, GeoResponse, GeoArc } from '@/types/screen';
import type { WsEvent } from '@/realtime/ws';

const m = vi.hoisted(() => ({
  geo: vi.fn(), flows: vi.fn(), alerts: vi.fn(), incidents: vi.fn(),
  wsHandler: null as ((event: WsEvent) => void) | null,
}));
vi.mock('@/api/ops/dashboards', () => ({ dashboardsApi: { geo: m.geo } }));
vi.mock('@/api/ops/capture', () => ({ captureApi: { flows: m.flows } }));
vi.mock('@/api/ops/alerts', () => ({ alertsOpsApi: { list: m.alerts } }));
vi.mock('@/api/ops/incidents', () => ({ incidentsApi: { list: m.incidents } }));
vi.mock('@/realtime/hooks', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/realtime/hooks')>();
  return { ...actual, useWsEvent: (_types: string | string[], handler: (event: WsEvent) => void) => { m.wsHandler = handler; } };
});
import GeoPage from './GeoPage';

const CN_IP = '203.0.113.10'; const JP_IP = '192.0.2.30'; const US_IP = '198.51.100.20';
const RISK_KEY = CN_IP + '->' + JP_IP + '#0';
const points: GeoPoint[] = [
  { ip: CN_IP, country_code: 'CN', country_name: 'China', city: 'Beijing', latitude: 39.9042, longitude: 116.4074, flows: 100, bytes: 1000, alerts: 3, threat_level: 'malicious', asn: 'AS4134', as_org: 'China Telecom', top_attack_types: ['Web攻击', '端口扫描'] },
  { ip: US_IP, country_code: 'US', country_name: 'United States', city: 'New York', latitude: 40.7128, longitude: -74.006, flows: 50, bytes: 500, alerts: 0, threat_level: 'suspicious' },
  { ip: JP_IP, country_code: 'JP', country_name: 'Japan', city: 'Tokyo', latitude: 35.6762, longitude: 139.6503, flows: 80, bytes: 800, alerts: 1, threat_level: 'normal' },
  { ip: '10.1.1.5', is_internal: true, country_code: 'LAN', flows: 2, bytes: 100, alerts: 0 },
  { ip: '198.51.100.99', country_code: 'XX', country_name: null, flows: 1, bytes: 50, alerts: 0 },
];
const arcs: GeoArc[] = [
  { src_ip: CN_IP, dst_ip: JP_IP, src_latitude: 39.9042, src_longitude: 116.4074, dst_latitude: 35.6762, dst_longitude: 139.6503, src_country: 'CN', dst_country: 'JP', bytes: 1_000_000, flows: 100, severity: 'critical', threat_level: 'malicious', alert_count: 3, attack_types: ['Web攻击'] },
  { src_ip: JP_IP, dst_ip: CN_IP, src_latitude: 35.6762, src_longitude: 139.6503, dst_latitude: 39.9042, dst_longitude: 116.4074, src_country: 'JP', dst_country: 'CN', bytes: 20_000, flows: 8, alert_only: true },
  { src_ip: US_IP, dst_ip: '8.8.8.8', src_latitude: 40.7128, src_longitude: -74.006, dst_latitude: 51.5074, dst_longitude: -0.1278, src_country: 'US', dst_country: 'GB', bytes: 3_000, flows: 4, threat_level: 'suspicious' },
];
function geoResponse(): GeoResponse {
  return { window: 'realtime', generated_at: new Date().toISOString(), points, arcs, countries: [
    { country_code: 'CN', country_name: 'China', flows: 100, bytes: 1000, alerts: 3 },
    { country_code: 'US', country_name: 'United States', flows: 50, bytes: 500, alerts: 0 },
    { country_code: 'JP', country_name: 'Japan', flows: 80, bytes: 800, alerts: 1 },
  ], geo_source: 'db', geoip: { available: true, source: 'builtin', version: 'test', record_count: 100 }, has_traffic: true, has_public_traffic: true, internal_assets: { total: 1 } };
}
const page = <T,>(items: T[]) => ({ items, total: items.length, page: 1, page_size: 5, pages: 1 });
function LocationProbe() { const loc = useLocation(); return <div data-testid="route-location">{loc.pathname + loc.search}</div>; }
function renderPage(initial = '/screen/geo') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  return render(<QueryClientProvider client={client}><MemoryRouter initialEntries={[initial]}><Routes><Route path="/screen/geo" element={<><GeoPage /><LocationProbe /></>} /><Route path="*" element={<LocationProbe />} /></Routes></MemoryRouter></QueryClientProvider>);
}
async function ready() { await screen.findByTestId('geo-map'); }
const ds = (el: HTMLElement, k: string) => Number(el.getAttribute('data-' + k));
function resetCameraByKey(map: HTMLElement) { fireEvent.keyDown(map, { key: '0' }); }
// jsdom 26 没有 PointerEvent 构造器；以带 pointerId/pointerType 的鼠标事件派发 pointer* 类型，
// 在真实 SVG 子节点上冒泡到地图容器，覆盖目标命中逻辑。
function dispatchPointer(target: Element, type: string, x: number, y: number, init: Partial<MouseEventInit> = {}) {
  const ev = new MouseEvent(type, { bubbles: true, cancelable: true, clientX: x, clientY: y, button: 0, ...init });
  Object.defineProperty(ev, 'pointerId', { value: 1 });
  Object.defineProperty(ev, 'pointerType', { value: 'mouse' });
  act(() => { target.dispatchEvent(ev); });
}

beforeEach(() => {
  m.wsHandler = null;
  m.geo.mockReset().mockResolvedValue(geoResponse());
  m.flows.mockReset().mockResolvedValue(page([{ id: 91, src_ip: CN_IP, src_port: 51234, dst_ip: JP_IP, dst_port: 443, protocol: 'TCP', app_protocol: 'TLS', start_time: '2026-12-18T01:00:00Z', bytes_total: 4096, alert_count: 2 }]));
  m.alerts.mockReset().mockResolvedValue(page([{ id: 31, alert_uid: 'AL-31', title: '可疑 Web 攻击', severity: 'high', status: 'open', protocol: 'TCP', src_ip: CN_IP, src_port: 51234, dst_ip: JP_IP, dst_port: 443, last_seen: '2026-12-18T01:00:00Z', incident_id: 7, created_at: '2026-12-18T01:00:00Z' }]));
  m.incidents.mockReset().mockResolvedValue(page([{ id: 7, incident_uid: 'INC-7', title: '境外可疑访问聚合', severity: 'high', status: 'open', attack_type: 'Web攻击', alert_count: 2, last_seen: '2026-12-18T01:00:00Z' }]));
});
afterEach(() => { cleanup(); vi.useRealTimers(); vi.restoreAllMocks(); });

describe('GeoPage 3D 地球与联动', () => {
  it('以球面正交投影渲染 3D 场景：正面落点、方向箭头、飞线粒子与背面裁剪', async () => {
    renderPage(); await ready();
    const map = screen.getByTestId('geo-map'); const view = screen.getByTestId('geo-viewport');
    expect(map.getAttribute('data-projection')).toBe('orthographic-3d');
    expect(map.getAttribute('data-zoom-pan-ignore')).not.toBeNull(); expect(map.getAttribute('data-zoom-pan-wheel-ignore')).not.toBeNull();
    expect(view.getAttribute('data-projection')).toBe('orthographic'); expect(view.getAttribute('data-zoom')).toBe('1.000');
    expect(screen.getByTestId('geo-marker-' + CN_IP).getAttribute('aria-label')).toContain('中国 · Beijing');
    expect(screen.queryByTestId('geo-marker-' + US_IP)).toBeNull();
    expect(screen.queryByTestId('geo-marker-10.1.1.5')).toBeNull();
    expect(screen.queryByTestId('geo-marker-198.51.100.99')).toBeNull();
    const risk = screen.getByTestId('geo-arc-' + RISK_KEY);
    expect(risk.querySelector('[data-geo-direction-arrow]')).not.toBeNull();
    expect(risk.querySelectorAll('.tj-geo-flow-dot').length).toBeGreaterThan(0);
    const graticule = document.querySelectorAll('.tj-geo-graticule path'); expect(graticule.length).toBeGreaterThan(5);
    expect(document.querySelector('.tj-geo-land')?.getAttribute('d')?.length).toBeGreaterThan(500);
    expect(screen.getByTestId('geo-legend-normal-arc')).not.toBeNull();
    expect(screen.queryByTestId('nonexistent-motion')).toBeNull();
  });

  it('滚轮缩放、键盘旋转/平移/复位与 SVG 指针拖拽均更新相机', async () => {
    renderPage(); await ready(); const map = screen.getByTestId('geo-map');
    const lon0 = ds(map, 'lon');
    fireEvent.keyDown(map, { key: 'ArrowRight' }); expect(ds(map, 'lon')).toBeLessThan(lon0);
    const lon1 = ds(map, 'lon'); fireEvent.keyDown(map, { key: 'ArrowRight', shiftKey: true }); expect(ds(map, 'lon')).toBe(lon1); expect(ds(map, 'pan-x')).toBeGreaterThan(0);
    fireEvent.keyDown(map, { key: '+' }); expect(ds(map, 'zoom')).toBeGreaterThan(100);
    fireEvent.keyDown(map, { key: '0' });
    expect(ds(map, 'zoom')).toBe(100); expect(ds(map, 'pan-x')).toBe(0); expect(ds(map, 'lon')).toBe(105);
    const wheel = new WheelEvent('wheel', { deltaY: -240, bubbles: true, cancelable: true });
    let allowed = true;
    act(() => { allowed = map.dispatchEvent(wheel); });
    expect(allowed).toBe(false); expect(wheel.defaultPrevented).toBe(true); expect(ds(map, 'zoom')).toBeGreaterThan(100);
    resetCameraByKey(map);
    // 生产环境指针命中 svg（而非带 data-zoom-pan-ignore 的 map 根节点）。
    const svg = map.querySelector('svg')!;
    dispatchPointer(svg, 'pointerdown', 100, 100);
    dispatchPointer(svg, 'pointermove', 140, 120);
    dispatchPointer(svg, 'pointerup', 140, 120);
    expect(ds(map, 'lon')).not.toBe(105); expect(ds(map, 'lat')).not.toBe(22);
    resetCameraByKey(map);
    dispatchPointer(svg, 'pointerdown', 100, 100, { shiftKey: true });
    dispatchPointer(svg, 'pointermove', 140, 110, { shiftKey: true });
    dispatchPointer(svg, 'pointerup', 140, 110, { shiftKey: true });
    expect(ds(map, 'pan-x')).toBe(40); expect(ds(map, 'pan-y')).toBe(10); expect(ds(map, 'lon')).toBe(105); expect(ds(map, 'lat')).toBe(22);
    resetCameraByKey(map);
    dispatchPointer(svg, 'pointerdown', 100, 100, { button: 2 });
    dispatchPointer(svg, 'pointermove', 125, 118, { button: 2 });
    dispatchPointer(svg, 'pointerup', 125, 118, { button: 2 });
    expect(ds(map, 'pan-x')).toBe(25); expect(ds(map, 'pan-y')).toBe(18); expect(ds(map, 'lon')).toBe(105); expect(ds(map, 'lat')).toBe(22);
    fireEvent.keyDown(map, { key: 'Escape' }); expect(ds(map, 'pan-x')).toBe(0);
    const resetButton = screen.getByTestId('geo-viewport-zoom-reset'); expect(resetButton.getAttribute('aria-label')).toBe('复位视图');
  });

  it('SVG 背景拖拽真实更新经纬度；从弧线、落点、详情卡起拖不改变相机，点击弧线仍打开详情', async () => {
    renderPage(); await ready();
    const map = screen.getByTestId('geo-map');
    const svg = map.querySelector('svg')!;
    const camera = () => [ds(map, 'lon'), ds(map, 'lat'), ds(map, 'pan-x'), ds(map, 'pan-y')];
    expect(camera()).toEqual([105, 22, 0, 0]);
    // 图例与聚焦弧线卡上的指针起拖同样不能穿透到球面。
    const focusCard = screen.getByTestId('geo-focus-arc');
    const focusLabel = focusCard.querySelector('span')!;
    dispatchPointer(focusLabel, 'pointerdown', 250, 250);
    dispatchPointer(svg, 'pointermove', 300, 280);
    dispatchPointer(svg, 'pointerup', 300, 280);
    const legendLabel = screen.getByTestId('geo-legend-threat-arc');
    dispatchPointer(legendLabel, 'pointerdown', 100, 300);
    dispatchPointer(svg, 'pointermove', 160, 330);
    dispatchPointer(svg, 'pointerup', 160, 330);
    expect(camera()).toEqual([105, 22, 0, 0]);
    // 从无交互标记的 SVG 背景开始拖拽，事件经 SVG 冒泡到地图容器。
    dispatchPointer(svg, 'pointerdown', 100, 100);
    dispatchPointer(svg, 'pointermove', 140, 120);
    expect(ds(map, 'lon')).not.toBe(105); expect(ds(map, 'lat')).not.toBe(22);
    expect(map.className).toContain('is-dragging-rotate');
    dispatchPointer(svg, 'pointerup', 140, 120);
    expect(map.className).not.toContain('is-dragging-');
    resetCameraByKey(map);
    // 从攻击弧线的实际 path 子节点开始拖拽：内部 data-geo-interactive 命中必须阻止旋转。
    const arc = screen.getByTestId('geo-arc-' + RISK_KEY);
    const arcPath = arc.querySelector('path.tj-geo-arc')!;
    const beforeArcDrag = camera();
    dispatchPointer(arcPath, 'pointerdown', 200, 200);
    dispatchPointer(svg, 'pointermove', 250, 230);
    dispatchPointer(svg, 'pointerup', 250, 230);
    expect(camera()).toEqual(beforeArcDrag);
    // 拖拽未吞掉弧线点击，仍打开攻击详情弹层。
    fireEvent.click(arcPath);
    const dialog = await screen.findByTestId('geo-attack-detail');
    expect(dialog.textContent).toContain(CN_IP + ' → ' + JP_IP);
    fireEvent.click(screen.getByTestId('geo-attack-detail-close'));
    await waitFor(() => expect(screen.queryByTestId('geo-attack-detail')).toBeNull());
    fireEvent.click(screen.getByTestId('geo-viewport-zoom-reset'));
    expect(camera()).toEqual([105, 22, 0, 0]);
    // 从落点内部 circle 开始拖拽被忽略；点击落点仍显示点位详情。
    const marker = screen.getByTestId('geo-marker-' + CN_IP);
    const markerDot = marker.querySelector('circle')!;
    const beforeMarkerDrag = camera();
    dispatchPointer(markerDot, 'pointerdown', 300, 300);
    dispatchPointer(svg, 'pointermove', 350, 330, { button: 2 });
    dispatchPointer(svg, 'pointerup', 350, 330, { button: 2 });
    expect(camera()).toEqual(beforeMarkerDrag);
    fireEvent.click(markerDot);
    const pointCard = screen.getByTestId('geo-point-detail');
    expect(pointCard.textContent).toContain(CN_IP);
    // 从已打开的点位详情卡内部起拖：带 ignore 的卡片及子元素不可旋转或平移地图。
    const cardField = screen.getByTestId('geo-point-location');
    const beforeCardDrag = camera();
    dispatchPointer(cardField, 'pointerdown', 320, 320);
    dispatchPointer(svg, 'pointermove', 380, 360);
    dispatchPointer(svg, 'pointerup', 380, 360);
    dispatchPointer(cardField, 'pointerdown', 320, 320, { shiftKey: true });
    dispatchPointer(svg, 'pointermove', 360, 350, { shiftKey: true });
    dispatchPointer(svg, 'pointerup', 360, 350, { shiftKey: true });
    expect(camera()).toEqual(beforeCardDrag);
    expect(screen.getByTestId('geo-point-detail')).not.toBeNull();
  });

  it('点击节点查看中文国家、原文城市、经纬度与 ASN；点击国家排行定位球面', async () => {
    renderPage(); await ready();
    fireEvent.click(screen.getByTestId('geo-marker-' + CN_IP));
    const card = screen.getByTestId('geo-point-detail');
    expect(screen.getByTestId('geo-point-location').textContent).toBe('中国 · Beijing');
    expect(screen.getByTestId('geo-point-country').textContent).toBe('中国');
    expect(screen.getByTestId('geo-point-city').textContent).toBe('Beijing');
    expect(screen.getByTestId('geo-point-coords').textContent).toBe('39.9042, 116.4074');
    expect(card.textContent).toContain('AS4134'); expect(card.textContent).toContain('China Telecom');
    expect(card.textContent).toContain('流量'); expect(card.textContent).toContain('会话');
    const list = screen.getByTestId('geo-country-list'); expect(list.textContent).toContain('美国');
    fireEvent.click(within(list).getByTitle('定位到 ' + US_IP));
    const map = screen.getByTestId('geo-map');
    await waitFor(() => { expect(ds(map, 'lat')).toBeCloseTo(40.7, 1); expect(ds(map, 'zoom')).toBeGreaterThanOrEqual(200); });
    expect(Math.abs(ds(map, 'lon') + 74)).toBeLessThan(1);
    expect(screen.getByTestId('geo-marker-' + US_IP)).not.toBeNull();
    expect(screen.getByTestId('geo-point-city').textContent).toBe('New York');
  });

  it('国名中文但城市保留 GeoIP 原文；未知位置不伪造坐标', async () => {
    renderPage(); await ready();
    const country = screen.getByTestId('geo-country-list');
    expect(country.textContent).toMatch(/中国/); expect(country.textContent).toMatch(/美国/); expect(country.textContent).toMatch(/日本/);
    // 未知点详情通过未知位置列表打开，坐标与城市必须为 —
    fireEvent.click(within(screen.getByTestId('geo-unknown-panel')).getByText('198.51.100.99'));
    expect(screen.getByTestId('geo-point-location').textContent).toBe('未知（GeoIP 未命中）');
    expect(screen.getByTestId('geo-point-coords').textContent).toBe('—');
    expect(screen.getByTestId('geo-point-city').textContent).toBe('—');
    fireEvent.click(screen.getByLabelText('关闭点位详情'));
    expect(screen.queryByTestId('geo-point-detail')).toBeNull();
  });

  it('点击攻击弧线打开详情弹层，按需联动流/双向告警/事件与深链；关闭还原', async () => {
    renderPage(); await ready();
    fireEvent.click(screen.getByTestId('geo-arc-' + RISK_KEY));
    const dialog = await screen.findByTestId('geo-attack-detail');
    expect(dialog.textContent).toContain(CN_IP + ' → ' + JP_IP);
    expect(m.flows).toHaveBeenCalledWith(expect.objectContaining({ src_ip: CN_IP, dst_ip: JP_IP, page_size: 5 }));
    await waitFor(() => expect(m.alerts.mock.calls.length).toBe(2));
    await waitFor(() => expect(m.incidents.mock.calls.length).toBe(2));
    expect(m.alerts).toHaveBeenCalledWith(expect.objectContaining({ src_ip: CN_IP, dst_ip: JP_IP }));
    expect(m.alerts).toHaveBeenCalledWith(expect.objectContaining({ src_ip: JP_IP, dst_ip: CN_IP }));
    const flow = await screen.findByTestId('geo-detail-flow');
    expect(flow.textContent).toContain('TCP'); expect(flow.textContent).toContain('TLS'); expect(flow.textContent).toContain('51234'); expect(flow.textContent).toContain('443'); expect(flow.textContent).toContain('#91');
    const alert = await screen.findByTestId('geo-detail-alert'); expect(alert.textContent).toContain('可疑 Web 攻击');
    const inc = await screen.findByTestId('geo-detail-incident'); expect(inc.textContent).toContain('境外可疑访问聚合');
    expect(screen.getByTestId('geo-detail-chain-link').getAttribute('href')).toBe('/events/7?tab=attack-chain');
    expect(within(dialog).getByText('查看告警').closest('a')?.getAttribute('href')).toBe('/alerts?q=AL-31');
    expect(within(dialog).getByText('检索源 IP 全流量').closest('a')?.getAttribute('href')).toBe('/search?q=' + encodeURIComponent('ip:' + CN_IP));
    expect(within(dialog).getByText('告警工作台').closest('a')?.getAttribute('href')).toContain('/alerts?src_ip=');
    fireEvent.click(screen.getByTestId('geo-attack-detail-close'));
    await waitFor(() => expect(screen.queryByTestId('geo-attack-detail')).toBeNull());
  });

  it('实时攻击流列出全部弧线而非前6条，点击流项也可打开详情；弧/列表均支持方向语义', async () => {
    const many = Array.from({ length: 9 }, (_, i) => ({ ...arcs[0], dst_ip: '192.0.2.' + (30 + i), dst_country: i % 2 ? 'JP' : 'US', flows: 100 - i }));
    m.geo.mockResolvedValue({ ...geoResponse(), arcs: many });
    renderPage(); await ready();
    const panel = screen.getByTestId('geo-attack-stream');
    const buttons = within(panel).getAllByRole('button'); expect(buttons.length).toBe(9);
    expect(buttons[0].getAttribute('aria-haspopup')).toBe('dialog');
    fireEvent.click(buttons[0]);
    const dialog = await screen.findByTestId('geo-attack-detail');
    expect(dialog.textContent).toContain('192.0.2.30');
    expect(screen.getByTestId('geo-open-attack-detail')).not.toBeNull();
  });

  it('缺失端口/协议/时间不编造，查询为空的空态与错误可重试', async () => {
    m.flows.mockResolvedValueOnce(page([{ id: 5, src_ip: CN_IP }]));
    m.alerts.mockResolvedValue(page([])); m.incidents.mockResolvedValue(page([]));
    renderPage(); await ready(); fireEvent.click(screen.getByTestId('geo-open-attack-detail'));
    await screen.findByTestId('geo-detail-flow');
    const flow = screen.getByTestId('geo-detail-flow'); expect(flow.textContent).toContain('—:—'); expect(flow.textContent).toContain('#5');
    expect(screen.getByText(/当前时间窗内未返回与该 IP 对关联的告警/)).not.toBeNull();
    expect(screen.getByText(/当前时间窗内未返回与该 IP 对关联的事件/)).not.toBeNull();
    fireEvent.click(screen.getByTestId('geo-attack-detail-close'));
    m.flows.mockRejectedValueOnce(new Error('明细网关超时'));
    fireEvent.click(screen.getByTestId('geo-arc-' + JP_IP + '->' + CN_IP + '#1'));
    expect(await screen.findByText(/流明细查询失败：明细网关超时/)).not.toBeNull();
    const beforeRetry = m.flows.mock.calls.length;
    fireEvent.click(screen.getByText(/^重试$/));
    await waitFor(() => expect(m.flows.mock.calls.length).toBeGreaterThan(beforeRetry));
    await waitFor(() => { expect(screen.getByTestId('geo-attack-detail').textContent).toContain('TCP'); });
  });

  it('实时刷新保相机和展开状态，切换时间窗复位并清空旧窗口选择', async () => {
    renderPage(); await ready(); const map = screen.getByTestId('geo-map');
    fireEvent.keyDown(map, { key: 'ArrowRight' }); fireEvent.keyDown(map, { key: '+' });
    const lonBefore = ds(map, 'lon'), zoomBefore = ds(map, 'zoom'); expect(lonBefore).not.toBe(105); expect(zoomBefore).toBeGreaterThan(100);
    const second = geoResponse(); second.points = [...points, { ip: '203.0.113.88', country_code: 'CN', latitude: 31.2, longitude: 121.5, flows: 1, bytes: 2, alerts: 0 }];
    m.geo.mockResolvedValueOnce(second);
    fireEvent.click(screen.getByLabelText('刷新地理态势数据'));
    await waitFor(() => expect(m.geo.mock.calls.length).toBeGreaterThanOrEqual(2));
    await waitFor(() => expect(screen.getByTestId('geo-marker-203.0.113.88')).not.toBeNull());
    expect(ds(map, 'zoom')).toBe(zoomBefore); expect(ds(map, 'lon')).toBe(lonBefore);
    fireEvent.click(screen.getByRole('button', { name: '1H' }));
    await waitFor(() => expect(m.geo).toHaveBeenCalledWith('1h', expect.anything()));
    await waitFor(() => { const nextMap = screen.getByTestId('geo-map'); expect(ds(nextMap, 'zoom')).toBe(100); expect(ds(nextMap, 'lon')).toBe(105); });
    expect(screen.queryByTestId('geo-point-detail')).toBeNull();
    expect(screen.getByTestId('route-location').textContent).toBe('/screen/geo?window=1h');
  });

  it('31 秒持续 stats/告警事件下合并刷新，不重现多次重取风暴', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] });
    renderPage();
    await act(async () => { await Promise.resolve(); await Promise.resolve(); });
    expect(m.geo).toHaveBeenCalledTimes(1);
    const initial = m.geo.mock.calls.length;
    for (let sec = 1; sec <= 31; sec += 1) {
      await act(async () => {
        m.wsHandler?.({ type: sec % 2 ? 'stats.tick' : 'alert.created' } as WsEvent);
        await vi.advanceTimersByTimeAsync(1000);
      });
    }
    // 10s 节流的轮询自身最多 3 次，WS 事件不得再逐条独立重取；允许单次调度与轮询交错的微小余量。
    expect(m.geo.mock.calls.length - initial).toBeLessThanOrEqual(5);
    expect(m.wsHandler).not.toBeNull();
  });

  it('CSS 契约：Geo 网格与三个侧栏滚动区可滚动且不被外层缩放拦截（滚轮忽略标记）', async () => {
    const css = readFileSync(resolve(__dirname, 'screen.css'), 'utf8');
    expect(css).toContain('.tj-screen-grid.tj-geo-layout-grid');
    expect(css).toMatch(/\.tj-screen-grid\.tj-geo-layout-grid\s*\{[^}]*overflow-y:\s*auto/s);
    expect(css).toMatch(/\.tj-geo-scroll\s*\{[^}]*overflow-y:\s*auto/s);
    expect(css).toMatch(/\.tj-geo-scroll\s*\{[^}]*overscroll-behavior:\s*contain/s);
    expect(css).toContain('.tj-geo-flow-dot');
    expect(css).toMatch(/\.tj-geo-map--3d\s*\{[^}]*touch-action:\s*none/s);
    renderPage(); await ready();
    const map = screen.getByTestId('geo-map');
    expect(map.getAttribute('data-zoom-pan-wheel-ignore')).not.toBeNull();
    for (const id of ['geo-attack-stream', 'geo-country-list', 'geo-unknown-panel']) {
      let node: HTMLElement | null = screen.getByTestId(id);
      let ignored = false;
      while (node && node !== map.parentElement) { if (node.hasAttribute('data-zoom-pan-wheel-ignore')) ignored = true; node = node.parentElement; }
      expect(ignored).toBe(true);
    }
  });

  it('old error/empty/loading testids remain: 空数据保持 GeoIP 缺失/无流量提示', async () => {
    m.geo.mockResolvedValue({ window: 'realtime', points: [], arcs: [], countries: [], geo_source: 'none', geoip: { available: false }, has_traffic: false });
    renderPage(); await ready();
    expect(screen.getByTestId('geo-none-note')).not.toBeNull(); expect(screen.getByTestId('geo-empty')).not.toBeNull();
    expect(screen.getByTestId('geo-unknown-panel').textContent).toContain('全部公网 IP 均已定位');
    const map = screen.getByTestId('geo-map'); const empty = screen.getByTestId('geo-empty');
    const before = [ds(map, 'lon'), ds(map, 'lat'), ds(map, 'pan-x'), ds(map, 'pan-y')];
    dispatchPointer(empty, 'pointerdown', 100, 100);
    dispatchPointer(empty, 'pointermove', 150, 130);
    dispatchPointer(empty, 'pointerup', 150, 130);
    expect([ds(map, 'lon'), ds(map, 'lat'), ds(map, 'pan-x'), ds(map, 'pan-y')]).toEqual(before);
  });
});

describe('GeoPage 点位工作台下钻', () => {
  it('点位详情提供相关告警 / 事件 / 资产的真实编码查询入口', async () => {
    const cases: Array<[string, string]> = [
      ['geo-point-alerts', '/alerts?q=' + encodeURIComponent(CN_IP)],
      ['geo-point-events', '/events?q=' + encodeURIComponent(CN_IP)],
      ['geo-point-assets', '/assets?q=' + encodeURIComponent(CN_IP)],
    ];
    for (const [testId, expected] of cases) {
      const view = renderPage();
      await ready();
      fireEvent.click(screen.getByTestId('geo-marker-' + CN_IP));
      const detail = screen.getByTestId('geo-point-detail');
      fireEvent.click(within(detail).getByTestId(testId));
      await waitFor(() => expect(screen.getByTestId('route-location').textContent).toBe(expected));
      view.unmount();
    }
  });
});
