import { api } from '@/api/client';
import type { Rec } from './ai';
type Params = Record<string, string | number | boolean | null | undefined>;

export const distributedApi = {
  nodes(params: Params = {}): Promise<Rec> { return api.get('/distributed/nodes', params); },
  node(nodeId: string): Promise<Rec> { return api.get(`/distributed/nodes/${encodeURIComponent(nodeId)}`); },
  updateNode(nodeId: string, body: Rec): Promise<Rec> { return api.patch(`/distributed/nodes/${encodeURIComponent(nodeId)}`, body); },
  deleteNode(nodeId: string): Promise<void> { return api.delete(`/distributed/nodes/${encodeURIComponent(nodeId)}`); },
  createCommand(nodeId: string, body: Rec): Promise<Rec> { return api.post(`/distributed/nodes/${encodeURIComponent(nodeId)}/commands`, body); },
  nodeCommands(nodeId: string, params: Params = {}): Promise<Rec> { return api.get(`/distributed/nodes/${encodeURIComponent(nodeId)}/commands`, params); },
  commands(params: Params = {}): Promise<Rec> { return api.get('/distributed/commands', params); },
  command(id: number): Promise<Rec> { return api.get(`/distributed/commands/${id}`); },
  batches(params: Params = {}): Promise<Rec> { return api.get('/distributed/batches', params); },
  batch(id: number): Promise<Rec> { return api.get(`/distributed/batches/${id}`); },
  tokens(): Promise<{ items: Rec[]; total: number }> { return api.get('/distributed/enrollment-tokens'); },
  createToken(body: Rec): Promise<Rec> { return api.post('/distributed/enrollment-tokens', body); },
  revokeToken(id: number): Promise<void> { return api.delete(`/distributed/enrollment-tokens/${id}`); },
  stats(): Promise<Rec> { return api.get('/distributed/stats'); },
  /** 只读探针部署元数据（登录用户可读；不含凭据/令牌，仅命令模板与打包信息） */
  probeDeployInfo(): Promise<ProbeDeployInfo> { return api.get('/distributed/probe-deploy-info'); },
};

export interface ProbeDeployPackage {
  arch: string;
  filename: string;
  format?: string;
  unpack_dir?: string;
  installer?: string;
}

export interface ProbeDeployInfo {
  product?: string;
  version?: string;
  build?: string;
  packages?: ProbeDeployPackage[];
  center_url_placeholder?: string;
  unpack_command_template?: string;
  install_command?: string;
  install_command_template?: string;
  install_script?: string;
  requirements?: Record<string, unknown>;
  token_endpoint?: string;
  docs_path?: string;
  options?: Record<string, string>;
  notes?: string[];
}