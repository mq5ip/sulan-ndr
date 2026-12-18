import { describe, expect, it } from 'vitest';
import { buildAlertSearchParams } from './AlertsPage';

describe('AlertsPage 大屏下钻参数', () => {
  it('保留总览告警类型筛选并传递给列表 API，不丢弃 URL 白名单中的 alert_type', () => {
    expect(buildAlertSearchParams({ q: '', severity: '', alert_type: 'malware', status: '', source: '', engine: '', fact: '', range: '' })).toEqual({ alert_type: 'malware' });
    expect(buildAlertSearchParams({ q: '', severity: 'high', alert_type: 'web_attack', status: 'open', source: '', engine: '', fact: '', range: '' })).toEqual({ severity: 'high', alert_type: 'web_attack', status: 'open' });
  });
});
