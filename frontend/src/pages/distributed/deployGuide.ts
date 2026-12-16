// 探针部署指南命令构造：严格基于 GET /distributed/probe-deploy-info 返回的模板与文件名，不编造包名/路径
import type { ProbeDeployInfo, ProbeDeployPackage } from '@/api/ops/distributed';

export const DEPLOY_FALLBACK_DOCS_PATH = 'deploy/probe/README.md';
export const DEPLOY_FALLBACK_DOCS_SECONDARY = 'docs/DEPLOYMENT.md（探针章节）';

export function deployDocPath(info?: ProbeDeployInfo | null): string {
  const p = info?.docs_path;
  return typeof p === 'string' && p.trim() ? p.trim() : DEPLOY_FALLBACK_DOCS_PATH;
}

export function deployPackages(info?: ProbeDeployInfo | null): ProbeDeployPackage[] {
  const list = info?.packages;
  if (!Array.isArray(list)) return [];
  return list.filter((p): p is ProbeDeployPackage => Boolean(p && typeof p === 'object' && typeof p.arch === 'string' && p.arch && typeof p.filename === 'string' && p.filename));
}

export function buildScpCommand(pkg: ProbeDeployPackage): string {
  return `scp ./${pkg.filename} root@<probe-host>:/root/`;
}

export function buildUnpackCommand(info: ProbeDeployInfo | null | undefined, pkg: ProbeDeployPackage): string {
  const tpl = info?.unpack_command_template;
  if (typeof tpl === 'string' && tpl.trim()) {
    const filled = tpl.trim().replace(/\{arch\}/g, pkg.arch);
    if (filled.includes(pkg.filename)) return filled;
  }
  const dir = pkg.unpack_dir || `sulan-probe-${info?.version ?? '<version>'}`;
  return `tar -xzf ${pkg.filename} && cd ${dir}`;
}

/** 将后端模板中的中心占位符替换为当前页面 origin，并规范化占位符写法 */
export function fillInstallTemplate(template: string, origin: string): string {
  let out = template.trim();
  out = out.replace(/\{center_url\}/g, origin);
  out = out.replace(/https:\/\/<center-host>:9443/g, origin);
  out = out.replace(/\{token_file\}/g, '<token-file>');
  out = out.replace(/\{probe_name\}/g, '<probe-name>');
  out = out.replace(/\{group\}/g, '<group>');
  out = out.replace(/\{interface\}/g, '<interface>');
  out = out.replace(/\{ca_cert\}/g, '<center-ca.pem>');
  return out;
}

/** 安装主命令：--center 使用当前 origin，其余为占位符（令牌文件由管理员在本机生成，避免写入命令行历史） */
export function buildInstallCommand(info: ProbeDeployInfo | null | undefined, origin: string): string {
  const script = typeof info?.install_script === 'string' && info.install_script.trim() ? info.install_script.trim() : 'install-probe.sh';
  return `sudo ./${script} --center ${origin} --token-file <token-file> --name <probe-name> --interface <interface>`;
}

/** 完整参数模板（含 --group / --ca-cert / --insecure 等可选参数说明） */
export function buildInstallTemplate(info: ProbeDeployInfo | null | undefined, origin: string): string {
  const tpl = typeof info?.install_command_template === 'string' && info.install_command_template.trim() ? info.install_command_template : info?.install_command;
  if (typeof tpl === 'string' && tpl.trim()) return fillInstallTemplate(tpl, origin);
  return buildInstallCommand(info, origin);
}

/** 自签证书安装示例（在基础安装命令后追加 --ca-cert 或 --insecure） */
export function buildSelfSignedCommands(info: ProbeDeployInfo | null | undefined, origin: string): { caCert: string; insecure: string } {
  const base = buildInstallCommand(info, origin);
  return {
    caCert: `${base} --ca-cert <center-ca.pem>`,
    insecure: `${base} --insecure`,
  };
}

export function isDeployInfoUsable(info: ProbeDeployInfo | null | undefined): boolean {
  return Boolean(info && typeof info === 'object' && deployPackages(info).length > 0);
}