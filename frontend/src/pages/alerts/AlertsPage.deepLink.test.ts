import { describe, expect, it } from 'vitest';
import { alertTypeLabel, buildAlertSearchParams, triggerRuleLabel } from './AlertsPage';

describe('AlertsPage 大屏下钻参数', () => {
  it('保留总览告警类型筛选并传递给列表 API，不丢弃 URL 白名单中的 alert_type', () => {
    expect(buildAlertSearchParams({ q: '', severity: '', alert_type: 'malware', status: '', source: '', engine: '', fact: '', range: '' })).toEqual({ alert_type: 'malware' });
    expect(buildAlertSearchParams({ q: '', severity: 'high', alert_type: 'web_attack', status: 'open', source: '', engine: '', fact: '', range: '' })).toEqual({ severity: 'high', alert_type: 'web_attack', status: 'open' });
  });

  it('告警类型中文标签与触发规则组合展示', () => {
    expect(alertTypeLabel('sql_injection')).toBe('SQL 注入');
    expect(alertTypeLabel('custom_type')).toBe('custom_type');
    expect(alertTypeLabel('')).toBe('');
    expect(triggerRuleLabel({ rule_name: 'SQL 注入检测', rule_sid: '200001', rule_id: '42', av_signature_id: null })).toBe('SQL 注入检测 · SID 200001');
    expect(triggerRuleLabel({ rule_name: null, rule_sid: null, rule_id: '42', av_signature_id: null })).toBe('规则 #42');
    expect(triggerRuleLabel({ rule_name: 'AV 特征名', rule_sid: null, rule_id: null, av_signature_id: 'AV-1' })).toBe('AV 特征名 · 特征 AV-1');
    expect(triggerRuleLabel({ rule_name: null, rule_sid: null, rule_id: null, av_signature_id: null })).toBe('');
  });
});
