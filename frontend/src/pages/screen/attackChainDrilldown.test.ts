import { describe, expect, it } from 'vitest';
import type { AttackChainNode } from '@/types/ops';
import {
  ATTACK_CHAIN_WORKBENCH_LINKS, buildAttackChainDrillLinks, extractIpCandidates, isIpCandidate,
} from './attackChainDrilldown';

const node = (extra: Partial<AttackChainNode> = {}): AttackChainNode =>
  ({ node_key: 'n1', label: '节点', phase: 'execution', ...extra } as AttackChainNode);

describe('攻击链节点上下文下钻', () => {
  it('告警、事件、资产与 IOC 引用映射到真实路由，事件直达攻击链页签', () => {
    expect(buildAttackChainDrillLinks(node({ ref_type: 'alert', ref_id: 12 }))[0]).toMatchObject({
      kind: 'alert', label: '告警 #12', to: '/alerts/12',
    });
    expect(buildAttackChainDrillLinks(node({ ref_type: 'incident', ref_id: 44 }))[0]).toMatchObject({
      kind: 'incident', label: '事件 #44', to: '/events/44?tab=attack-chain',
    });
    expect(buildAttackChainDrillLinks(node({ ref_type: 'asset', ref_id: 9 }))[0]).toMatchObject({
      kind: 'asset', label: '资产 #9', to: '/assets/9',
    });
    expect(buildAttackChainDrillLinks(node({ ref_type: 'ioc', ref_id: 'mal a/b' as unknown as number }))[0]).toEqual({
      key: 'ioc:/intel?tab=iocs&q=mal%20a%2Fb', kind: 'ioc', label: 'IOC #mal a/b', to: '/intel?tab=iocs&q=mal%20a%2Fb',
    });
  });

  it('只从 evidence 中真实返回的 ID 派生多条链接，递归数组、过滤非法值并按目标去重', () => {
    const links = buildAttackChainDrillLinks(node({
      ref_type: 'alert', ref_id: 5,
      evidence: { alert_ids: [5, '6', 'bad', null, [7], 0, -2, 5.5, 5], incident_ids: [31, '32', '99999999999999999999'], asset_ids: ['8', '008', 8, -1], unrelated: 99 },
    }));
    expect(links.map((l) => l.kind)).toEqual(['alert', 'incident', 'incident', 'alert', 'alert', 'asset']);
    expect(links.map((l) => l.to)).toEqual([
      '/alerts/5', '/events/31?tab=attack-chain', '/events/32?tab=attack-chain', '/alerts/6', '/alerts/7', '/assets/8',
    ]);
    expect(new Set(links.map((l) => l.to)).size).toBe(links.length);
    expect(links.every((l) => l.label.length > 0 && l.key.includes(l.to))).toBe(true);
  });

  it('结构化 IP 字段与整节点 IP 标签生成全流量检索，编码安全、去重且不猜测任意文本中的地址', () => {
    const links = buildAttackChainDrillLinks(node({
      label: '扫描节点',
      evidence: {
        src_ip: ' 203.0.113.7 ', dst_ip: '198.51.100.9', ip: '203.0.113.7', host: '198.51.100.9',
        client_ip: '2001:db8::1', server_ip: 'not-an-ip', asset_ip: '999.1.1.1', remote_ip: 123,
      },
    }));
    expect(links.map((l) => l.kind)).toEqual(['flow', 'flow', 'flow']);
    expect(links.map((l) => l.to)).toEqual([
      '/search?q=' + encodeURIComponent('ip:203.0.113.7'),
      '/search?q=' + encodeURIComponent('ip:198.51.100.9'),
      '/search?q=' + encodeURIComponent('ip:2001:db8::1'),
    ]);
    expect(links[0].label).toContain('203.0.113.7');
    expect(links[0].to).not.toContain(':203');
    const onlyLabel = buildAttackChainDrillLinks(node({ label: '203.0.113.9', ref_type: null, ref_id: null }));
    expect(onlyLabel).toEqual([{
      key: 'flow:/search?q=' + encodeURIComponent('ip:203.0.113.9'), kind: 'flow',
      label: '全流量检索 · 203.0.113.9', to: '/search?q=' + encodeURIComponent('ip:203.0.113.9'),
    }]);
  });

  it('缺少证据、空引用、异常结构和无定位信息时返回空列表而不崩溃', () => {
    expect(buildAttackChainDrillLinks(null)).toEqual([]);
    expect(buildAttackChainDrillLinks(undefined)).toEqual([]);
    expect(buildAttackChainDrillLinks(node({ ref_type: 'alert', ref_id: null, evidence: null }))).toEqual([]);
    expect(buildAttackChainDrillLinks(node({ evidence: [] as unknown as Record<string, unknown>, label: 'file /tmp/x' }))).toEqual([]);
    expect(buildAttackChainDrillLinks(node({ ref_type: 'unknown_kind', ref_id: 1 }))).toEqual([]);
    expect(extractIpCandidates(node({ label: 'host-1', evidence: { src_ip: '10.0.0.1' } }))).toEqual(['10.0.0.1']);
  });

  it('IP 候选校验覆盖 IPv4 每段边界、IPv6 形态与非 IP 文本', () => {
    for (const ok of ['0.0.0.0', '10.0.0.1', '255.255.255.255', '2001:db8::1', 'fe80::1']) {
      expect(isIpCandidate(ok), ok).toBe(true);
    }
    for (const bad of ['', '256.0.0.1', '1.2.3', '1.2.3.999', 'example.com', '1.2.3.4:80', 'zzzz::1', '1234']) {
      expect(isIpCandidate(bad), bad).toBe(false);
    }
    expect(extractIpCandidates(null)).toEqual([]);
    expect(extractIpCandidates(node({ label: '10.0.0.8', evidence: { dst_ip: '10.0.0.8' } }))).toEqual(['10.0.0.8']);
  });

  it('无上下文对象时仍提供四个明确的调查流程入口', () => {
    expect(ATTACK_CHAIN_WORKBENCH_LINKS).toEqual([
      { kind: 'alert', label: '告警中心', to: '/alerts' },
      { kind: 'incident', label: '事件工作台', to: '/events' },
      { kind: 'asset', label: '资产中心', to: '/assets' },
      { kind: 'flow', label: '全流量检索', to: '/search?scope=flows' },
    ]);
  });
});