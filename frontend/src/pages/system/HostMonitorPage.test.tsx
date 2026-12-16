import { describe, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router-dom';
import { render, screen } from '@testing-library/react';
import HostMonitorPage from './HostMonitorPage';
import type { HostMetricsResponse } from '@/types/system';

vi.mock('@/charts/EChart', () => ({
  EChart: () => <div data-testid="mock-echart" />,
}));
vi.mock('@/hooks/useHostMetrics', () => ({
  useHostMetrics: () => ({
    data: fixture,
    error: null,
    isLoading: false,
    isRefreshing: false,
    paused: false,
    windowSeconds: 300,
    lastSuccessAt: Date.parse('2026-12-15T12:00:00Z'),
    swapSamples: [],
    setWindowSeconds: () => {},
    setPaused: () => {},
    togglePaused: () => {},
    refresh: () => {},
  }),
}));

const fixture: HostMetricsResponse = {
  collected_at: '2026-12-15T12:00:00Z',
  sample_interval_seconds: 2,
  host: {
    hostname: 'ndr-lab-01', boot_time: '2026-12-10T00:00:00Z', uptime_seconds: 400000,
    os: 'Linux', kernel: '6.8.0', arch: 'x86_64', cpu_model: 'Test CPU', cpu_count: 4,
  },
  cpu: { percent: 21.5, per_core: [10, 20, 30, 26], load_avg: [0.4, 0.3, 0.2], logical_cores: 4 },
  memory: { total: 16 * 1024 ** 3, used: 8 * 1024 ** 3, available: 8 * 1024 ** 3, percent: 50, swap_total: 2 * 1024 ** 3, swap_used: 0, swap_percent: 0 },
  disks: [{ device: '/dev/sda1', mountpoint: '/', fstype: 'ext4', total: 100 * 1024 ** 3, used: 40 * 1024 ** 3, free: 60 * 1024 ** 3, percent: 40 }],
  disk_io: { read_bytes_per_sec: 1000, write_bytes_per_sec: 2000, read_iops: 1, write_iops: 2, read_bytes_total: 1e6, write_bytes_total: 2e6 },
  network: { interfaces: [{ name: 'eth0', is_up: true, speed_mbps: 1000, bytes_sent_per_sec: 100, bytes_recv_per_sec: 200, packets_sent_per_sec: 1, packets_recv_per_sec: 2, err: 0, drop: 0, addresses: ['10.0.0.5'] }], total_sent_per_sec: 100, total_recv_per_sec: 200 },
  processes: { total: 3, running: 2, top: [{ pid: 100, name: 'ndr-api', username: 'ndr', cpu_percent: 12.5, memory_percent: 4.2, rss_bytes: 200 * 1024 ** 2 }], collected_at: '2026-12-15T12:00:00Z', refreshing: false },
  sensors: { temperatures: [], fans: [], battery: { percent: 80, power_plugged: true, secsleft_seconds: null } },
  capabilities: {
    psutil_available: true, psutil_version: '7.0.0', cpu: true, cpu_per_core: true, load_avg: true,
    memory: true, swap: true, disks: true, disk_io: true, network: true, network_speed: true,
    processes: true, process_username: true, sensors_temperature: false, sensors_fans: false,
    sensors_battery: true, rates_available: true,
  },
  degraded: true,
  limitations: ['温度传感器不可用（当前主机不支持或权限不足）'],
  notes: ['非 Linux 平台 load_avg 由 loadavg 估算或模拟'],
  history: [{ ts: '2026-12-15T11:59:58Z', cpu_percent: 20, memory_percent: 50, net_sent_bps: 100, net_recv_bps: 200, disk_read_bps: 1000, disk_write_bps: 2000, load_1: 0.4 }],
  window_seconds: 300,
  top_n: 5,
  include_processes: true,
};

function renderPage() {
  return render(<MemoryRouter><HostMonitorPage /></MemoryRouter>);
}

describe('HostMonitorPage 降级横幅', () => {
  it('降级时说明是主机监控指标不可用、不影响流量采集，并链接到 /capture 查看采集健康', () => {
    renderPage();
    const banner = screen.getByTestId('host-degraded-banner');
    expect(banner.textContent).toContain('部分主机监控指标不可用（降级运行）');
    expect(banner.textContent).toContain('温度传感器不可用（当前主机不支持或权限不足）');
    expect(banner.textContent).toContain('以上为主机监控指标（如虚拟机温度、风扇传感器等）不可用或平台限制，不影响流量采集与威胁检测');
    expect(banner.textContent).toContain('非 Linux 平台 load_avg 由 loadavg 估算或模拟');
    expect(banner.textContent).not.toContain('部分采集能力受限（降级运行）');
    const link = banner.querySelector('a');
    expect(link?.getAttribute('href')).toBe('/capture');
    expect(link?.textContent).toContain('前往采集与解析查看流量采集健康');
  });
  it('正常页面仍渲染主机概览与指标', () => {
    renderPage();
    expect(screen.getByTestId('host-monitor-page')).toBeTruthy();
    expect(screen.getByTestId('host-overview').textContent).toContain('ndr-lab-01');
    expect(screen.getByTestId('host-kpi-row').textContent).toContain('21.5');
  });
});
