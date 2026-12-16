import { describe, expect, it } from 'vitest';
import {
  INSIGHT_PREFILL_PARAM_KEYS, aiInsightPath, alertTriagePath, incidentTriagePath, parseInsightPrefill,
} from './aiLinks';

function params(init: Record<string, string>): URLSearchParams {
  return new URLSearchParams(init);
}

describe('aiLinks 深链构造', () => {
  it('构建告警与事件 AI 研判深链', () => {
    const alert = alertTriagePath(12);
    const sp = new URL(alert, 'http://x').searchParams;
    expect(sp.get('tab')).toBe('insights');
    expect(sp.get('kind')).toBe('alert_triage');
    expect(sp.get('ref_type')).toBe('alert');
    expect(sp.get('ref_id')).toBe('12');
    expect(incidentTriagePath('7')).toContain('kind=incident_triage');
    expect(incidentTriagePath('7')).toContain('ref_type=incident');
  });
  it('非法类型或 ID 抛出错误', () => {
    expect(() => aiInsightPath('unknown', 'alert', 1)).toThrow();
    expect(() => aiInsightPath('alert_triage', 'incident', 1)).toThrow();
    expect(() => aiInsightPath('alert_triage', 'alert', 0)).toThrow();
    expect(() => aiInsightPath('alert_triage', 'alert', 'abc')).toThrow();
  });
});

describe('parseInsightPrefill 预填解析', () => {
  it('无参数时返回 null（不自动打开弹窗）', () => {
    expect(parseInsightPrefill(params({}))).toBeNull();
    expect(parseInsightPrefill(params({ tab: 'insights' }))).toBeNull();
  });
  it('完整告警深链返回 complete=true 且无提示', () => {
    const r = parseInsightPrefill(params({ kind: 'alert_triage', ref_type: 'alert', ref_id: '12' }));
    expect(r).toEqual({ kind: 'alert_triage', ref_type: 'alert', ref_id: '12', notice: null, complete: true });
  });
  it('事件深链正确解析', () => {
    const r = parseInsightPrefill(params({ kind: 'incident_triage', ref_type: 'incident', ref_id: '3' }));
    expect(r?.complete).toBe(true);
    expect(r?.kind).toBe('incident_triage');
    expect(r?.ref_id).toBe('3');
  });
  it('kind 缺失时按 ref_type 回退并给出提示', () => {
    const r = parseInsightPrefill(params({ ref_type: 'incident', ref_id: '5' }));
    expect(r?.kind).toBe('incident_triage');
    expect(r?.ref_type).toBe('incident');
    expect(r?.ref_id).toBe('5');
    expect(r?.complete).toBe(false);
    expect(r?.notice).toContain('回退');
  });
  it('kind 未知时回退默认研判类型', () => {
    const r = parseInsightPrefill(params({ kind: 'nope', ref_type: 'alert', ref_id: '2' }));
    expect(r?.kind).toBe('alert_triage');
    expect(r?.notice).toContain('未知洞察类型');
    expect(r?.complete).toBe(false);
  });
  it('ref_type 与 kind 不匹配时回退该 kind 首个关联类型', () => {
    const r = parseInsightPrefill(params({ kind: 'incident_triage', ref_type: 'alert', ref_id: '9' }));
    expect(r?.ref_type).toBe('incident');
    expect(r?.notice).toContain('不匹配');
    expect(r?.complete).toBe(false);
  });
  it('ref_id 非正整数时留空并提示', () => {
    for (const bad of ['0', '-1', 'abc', '1.5', '01']) {
      const r = parseInsightPrefill(params({ kind: 'alert_triage', ref_type: 'alert', ref_id: bad }));
      expect(r?.ref_id).toBe('');
      expect(r?.notice).toContain('无效');
      expect(r?.complete).toBe(false);
    }
  });
  it('缺少 ref_id 时留空并要求手动填写', () => {
    const r = parseInsightPrefill(params({ kind: 'alert_triage', ref_type: 'alert' }));
    expect(r?.ref_id).toBe('');
    expect(r?.notice).toContain('缺少关联对象 ID');
    expect(r?.complete).toBe(false);
  });
  it('不支持的 ref_type 回落默认类型并提示', () => {
    const r = parseInsightPrefill(params({ ref_type: 'weird', ref_id: '3' }));
    expect(r?.kind).toBe('alert_triage');
    expect(r?.ref_type).toBe('alert');
    expect(r?.notice).toContain('不支持的关联对象类型');
  });
  it('预填参数键覆盖三项且顺序稳定', () => {
    expect([...INSIGHT_PREFILL_PARAM_KEYS]).toEqual(['kind', 'ref_type', 'ref_id']);
  });
});
