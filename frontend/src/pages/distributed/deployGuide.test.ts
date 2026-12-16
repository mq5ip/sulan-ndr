import { describe, expect, it } from 'vitest';
import type { ProbeDeployInfo, ProbeDeployPackage } from '@/api/ops/distributed';
import {
  DEPLOY_FALLBACK_DOCS_PATH, buildInstallCommand, buildInstallTemplate, buildScpCommand, buildSelfSignedCommands,
  buildUnpackCommand, deployDocPath, deployPackages, fillInstallTemplate, isDeployInfoUsable,
} from './deployGuide';

const amd64: ProbeDeployPackage = { arch: 'amd64', filename: 'sulan-probe-1.2.0-linux-amd64.tar.gz', format: 'tar.gz', unpack_dir: 'sulan-probe-1.2.0', installer: 'install-probe.sh' };
const arm64: ProbeDeployPackage = { arch: 'arm64', filename: 'sulan-probe-1.2.0-linux-arm64.tar.gz', format: 'tar.gz', unpack_dir: 'sulan-probe-1.2.0-arm64', installer: 'install-probe.sh' };
const info: ProbeDeployInfo = {
  product: 'Sulan NDR Probe', version: '1.2.0', build: '20261215', packages: [amd64, arm64],
  unpack_command_template: 'tar -xzf {filename} && cd {unpack_dir}',
  install_script: 'install-probe.sh',
  install_command_template: 'sudo ./install-probe.sh --center {center_url} --token-file {token_file} --name {probe_name} --group {group} --interface {interface} --ca-cert {ca_cert}',
  install_command: 'sudo ./install-probe.sh --center {center_url} --token-file {token_file}',
  docs_path: 'deploy/probe/README.md', token_endpoint: '/api/v1/distributed/enrollment-tokens',
} as ProbeDeployInfo;

describe('探针部署指南工具函数', () => {
  it('deployDocPath 优先接口值，缺失回退固定文档路径', () => {
    expect(deployDocPath(info)).toBe('deploy/probe/README.md');
    expect(deployDocPath({ ...info, docs_path: '  ' })).toBe(DEPLOY_FALLBACK_DOCS_PATH);
    expect(deployDocPath(null)).toBe(DEPLOY_FALLBACK_DOCS_PATH);
  });
  it('deployPackages 过滤非法包并保留顺序', () => {
    expect(deployPackages(info).map((p) => p.arch)).toEqual(['amd64', 'arm64']);
    expect(deployPackages({ ...info, packages: [{ arch: '', filename: 'x' }, amd64, null] as unknown as ProbeDeployPackage[] })).toEqual([amd64]);
    expect(deployPackages(null)).toEqual([]);
    expect(isDeployInfoUsable(info)).toBe(true);
    expect(isDeployInfoUsable({ ...info, packages: [] })).toBe(false);
  });
  it('scp/unpack 命令使用接口返回的包名与目录，不编造', () => {
    expect(buildScpCommand(amd64)).toBe('scp ./sulan-probe-1.2.0-linux-amd64.tar.gz root@<probe-host>:/root/');
    expect(buildUnpackCommand(info, amd64)).toContain('tar -xzf');
    expect(buildUnpackCommand({ ...info, unpack_command_template: 'tar zxf {arch}' }, arm64)).toContain('arm64');
  });
  it('安装命令与模板把占位符替换为当前 origin，且不回显 token', () => {
    const origin = 'https://ndr.example.com:9443';
    expect(buildInstallCommand(info, origin)).toBe('sudo ./install-probe.sh --center https://ndr.example.com:9443 --token-file <token-file> --name <probe-name> --interface <interface>');
    expect(buildInstallCommand(null, origin)).toContain('sudo ./install-probe.sh --center https://ndr.example.com:9443');
    const tpl = buildInstallTemplate(info, origin);
    expect(tpl).toContain('--center https://ndr.example.com:9443');
    expect(tpl).toContain('--token-file <token-file>');
    expect(tpl).toContain('--group <group>');
    expect(tpl).toContain('--ca-cert <center-ca.pem>');
    expect(tpl).not.toContain('{center_url}');
    expect(fillInstallTemplate('install --center https://<center-host>:9443 --token-file {token_file}', origin)).toBe('install --center ' + origin + ' --token-file <token-file>');
  });
  it('自签证书示例追加 --ca-cert 与 --insecure', () => {
    const sc = buildSelfSignedCommands(info, 'https://center.local');
    expect(sc.caCert).toMatch(/--ca-cert <center-ca\.pem>$/);
    expect(sc.insecure).toMatch(/--insecure$/);
    expect(sc.insecure).toContain('--center https://center.local');
  });
});
