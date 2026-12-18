// 前端版本号：与 backend/app/__init__.py __version__ 及 package.json 保持一致（1.0.13）。
// 发布时三处同步修改；src/lib/__tests__/version.test.ts 会校验 package.json 与本常量一致。
export const APP_NAME = '溯澜 NDR';
export const APP_NAME_EN = 'Sulan NDR';
export const APP_VERSION = '1.0.13';
export const APP_TAGLINE = '以镜观流，以鉴断链';
/** 产品副标题：登录页品牌区 / 关于页页头统一引用。 */
export const APP_SUBTITLE = '网络流量分析、追踪与威胁检测系统';
/** 登录页 / 关于页共用的一段产品定位说明（不包含任何旧品牌名）。 */
export const APP_INTRO =
  '溯澜 NDR 是面向网络流量分析、追踪与威胁检测的旁路安全指挥平台。以镜像流量为镜，贯通采集解析、多引擎检测、事件关联与攻击链还原、全流量回溯与 PCAP 取证、响应处置与告警播报的完整闭环。';

export interface ResolvedRuntimeVersion {
  /** 运行时版本（来自后端 /version）；后端不可达或字段缺失时为前端 APP_VERSION。 */
  version: string;
  /** 构建编号：仅来自后端 /version，缺失时为 null（不伪造）。 */
  build: string | null;
  buildLabel: string;
  source: 'runtime' | 'fallback';
  gitCommit: string | null;
}

/**
 * 解析运行时版本展示：只有拿到非空 version 才标记 source='runtime'；
 * 其余一律回退前端 APP_VERSION 并标记 fallback，build/git_commit 缺失保持 null。
 */
export function resolveRuntimeVersion(info?: { version?: string | null; build?: string | null; git_commit?: string | null; name?: string | null } | null): ResolvedRuntimeVersion {
  const rawVersion = typeof info?.version === 'string' ? info.version.trim() : '';
  const hasRuntime = rawVersion.length > 0;
  const rawBuild = typeof info?.build === 'string' ? info.build.trim() : '';
  const rawCommit = typeof info?.git_commit === 'string' ? info.git_commit.trim() : '';
  const build = rawBuild.length > 0 ? rawBuild : null;
  return {
    version: hasRuntime ? rawVersion : APP_VERSION,
    build,
    buildLabel: build ?? '—',
    source: hasRuntime ? 'runtime' : 'fallback',
    gitCommit: rawCommit.length > 0 ? rawCommit : null,
  };
}
