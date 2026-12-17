import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { NodeMitreMapping } from './AttackChainPage';

afterEach(() => {
  cleanup();
});

describe('AttackChainPage 节点 MITRE ATT&CK 映射', () => {
  it('只有战术时仍展示中文战术名并保留原始战术编号', () => {
    render(<NodeMitreMapping mitre_tactic="TA0007" mitre_technique={null} />);
    expect(screen.getByRole('heading', { name: 'MITRE ATT&CK 映射' })).toBeTruthy();
    const tactic = screen.getByTitle('MITRE ATT&CK 战术');
    expect(tactic.textContent).toContain('发现');
    expect(tactic.textContent).toContain('TA0007');
    expect(screen.queryByTitle('MITRE ATT&CK 技术')).toBeNull();
  });

  it('只有技术时展示技术编号而不渲染空战术', () => {
    render(<NodeMitreMapping mitre_tactic={null} mitre_technique="T1190" />);
    const technique = screen.getByTitle('MITRE ATT&CK 技术');
    expect(technique.textContent).toContain('T1190');
    expect(screen.queryByTitle('MITRE ATT&CK 战术')).toBeNull();
  });

  it('同时有技术和战术时两者都展示，并兼容后端返回的战术编号', () => {
    render(<NodeMitreMapping mitre_tactic="TA0011" mitre_technique="T1071" />);
    const technique = screen.getByTitle('MITRE ATT&CK 技术');
    expect(technique.textContent).toContain('T1071');
    const tactic = screen.getByTitle('MITRE ATT&CK 战术');
    expect(tactic.textContent).toContain('命令与控制');
    expect(tactic.textContent).toContain('TA0011');
  });

  it('兼容旧事件的 snake_case 战术名', () => {
    render(<NodeMitreMapping mitre_tactic="reconnaissance" />);
    const tactic = screen.getByTitle('MITRE ATT&CK 战术');
    expect(tactic.textContent).toContain('侦察');
    expect(tactic.textContent).toContain('reconnaissance');
  });

  it('战术与技术均为空时不渲染空的 MITRE 映射区域', () => {
    const { container } = render(<NodeMitreMapping mitre_tactic={null} mitre_technique={null} />);
    expect(container.textContent).toBe('');
    expect(screen.queryByText('MITRE ATT&CK 映射')).toBeNull();
    expect(screen.queryByTestId('attack-chain-node-mitre')).toBeNull();
  });
});
