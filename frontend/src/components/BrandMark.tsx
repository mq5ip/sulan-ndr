// 品牌标识：指南罗盘（CompassMark）与登录页星图罗盘（StarCompass）
// 纯矢量 + 设计 token，颜色全部来自 CSS 变量；无外部图片/CDN。
import { cn } from '@/lib/cn';

export interface BrandMarkProps {
  size?: number | string;
  className?: string;
}

/** 指南罗盘：天青指针 + 鎏金横针 + 朱砂心点 */
export function CompassMark({ size = 32, className }: BrandMarkProps) {
  return (
    <svg
      viewBox="0 0 48 48"
      width={size}
      height={size}
      className={cn('shrink-0', className)}
      aria-hidden="true"
      focusable="false"
    >
      <defs>
        <linearGradient id="tj-cm-cyan" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="var(--tj-cyan-400)" />
          <stop offset="0.55" stopColor="var(--tj-cyan-500)" />
          <stop offset="1" stopColor="var(--tj-cyan-700)" />
        </linearGradient>
        <linearGradient id="tj-cm-gold" x1="0" y1="0" x2="1" y2="0">
          <stop offset="0" stopColor="var(--tj-gold-400)" />
          <stop offset="0.5" stopColor="var(--tj-gold-500)" />
          <stop offset="1" stopColor="color-mix(in srgb, var(--tj-gold-500) 62%, var(--tj-bg-0))" />
        </linearGradient>
      </defs>
      {/* 外环与刻度 */}
      <circle cx="24" cy="24" r="21" fill="none" stroke="var(--tj-gold-500)" strokeOpacity="0.55" strokeWidth="1.1" />
      <circle cx="24" cy="24" r="17.5" fill="none" stroke="var(--tj-cyan-500)" strokeOpacity="0.4" strokeWidth="0.9" />
      <g stroke="var(--tj-cyan-400)" strokeOpacity="0.7" strokeWidth="1" strokeLinecap="round">
        <path d="M24 1.6v2.8M24 43.6v2.8M1.6 24h2.8M43.6 24h2.8" />
      </g>
      <g stroke="var(--tj-gold-500)" strokeOpacity="0.45" strokeWidth="0.9" strokeLinecap="round">
        <path d="M8.2 8.2l2 2M37.8 8.2l-2 2M8.2 39.8l2-2M37.8 39.8l-2-2" />
      </g>
      {/* 横针（鎏金） */}
      <path d="M5.5 24 L24 20.8 L42.5 24 L24 27.2 Z" fill="url(#tj-cm-gold)" fillOpacity="0.88" />
      {/* 纵针（天青） */}
      <path d="M24 4.5 L28 24 L24 43.5 L20 24 Z" fill="url(#tj-cm-cyan)" />
      <path d="M24 4.5 L24 43.5" stroke="var(--tj-on-accent)" strokeOpacity="0.35" strokeWidth="0.6" />
      {/* 心点 */}
      <circle cx="24" cy="24" r="4.2" fill="var(--tj-bg-0)" stroke="var(--tj-gold-500)" strokeOpacity="0.7" strokeWidth="0.8" />
      <circle cx="24" cy="24" r="1.8" fill="var(--tj-cinnabar-500)" />
    </svg>
  );
}

const TICKS = Array.from({ length: 72 }, (_, i) => i * 5);
const STAR_DOTS: Array<[number, number, number]> = [
  [64, 96, 1.1], [322, 78, 1.4], [348, 212, 0.9], [300, 330, 1.2], [84, 318, 1.0],
  [132, 46, 0.8], [268, 38, 1.0], [382, 152, 0.7], [26, 180, 0.9], [112, 368, 0.8],
  [236, 372, 0.9], [354, 286, 0.7], [42, 262, 0.6], [190, 18, 0.7],
];

/**
 * 星图罗盘：登录页品牌视觉。
 * 三层同心：外层慢转刻度环（含环形铭文）、中层反向星轨、内层静态星盘与指针。
 * 动画 120s/160s 线性循环，prefers-reduced-motion 下由 base.css 统一关闭。
 */
export function StarCompass({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 400 400"
      className={cn('block select-none', className)}
      role="img"
      aria-label="溯澜星图罗盘"
    >
      <defs>
        <radialGradient id="tj-sc-halo" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="var(--tj-cyan-500)" stopOpacity="0.28" />
          <stop offset="42%" stopColor="var(--tj-cyan-500)" stopOpacity="0.08" />
          <stop offset="100%" stopColor="var(--tj-cyan-500)" stopOpacity="0" />
        </radialGradient>
        <radialGradient id="tj-sc-core" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="color-mix(in srgb, var(--tj-cyan-400) 55%, var(--tj-bg-0))" />
          <stop offset="45%" stopColor="var(--tj-cyan-500)" />
          <stop offset="100%" stopColor="var(--tj-cyan-700)" />
        </radialGradient>
        <linearGradient id="tj-sc-gold" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="var(--tj-gold-400)" />
          <stop offset="1" stopColor="color-mix(in srgb, var(--tj-gold-500) 70%, var(--tj-bg-0))" />
        </linearGradient>
        <filter id="tj-sc-glow" x="-50%" y="-50%" width="200%" height="200%">
          <feGaussianBlur stdDeviation="3.2" result="b" />
          <feMerge>
            <feMergeNode in="b" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
        <path id="tj-sc-arc" d="M200,200 m-156,0 a156,156 0 1,1 312,0 a156,156 0 1,1 -312,0" />
      </defs>

      {/* 光晕底 */}
      <circle cx="200" cy="200" r="196" fill="url(#tj-sc-halo)" />

      {/* 星点（静态） */}
      <g fill="var(--tj-cyan-400)">
        {STAR_DOTS.map(([x, y, r], i) => (
          <circle key={i} cx={x} cy={y} r={r} opacity={0.25 + ((i * 13) % 5) * 0.09} />
        ))}
      </g>

      {/* 外层：刻度环 + 环形铭文（顺时针慢转） */}
      <g className="origin-center animate-spin-slow" style={{ animationDuration: '140s' }}>
        <circle cx="200" cy="200" r="188" fill="none" stroke="var(--tj-gold-500)" strokeOpacity="0.42" strokeWidth="0.9" />
        <circle cx="200" cy="200" r="172" fill="none" stroke="var(--tj-cyan-500)" strokeOpacity="0.28" strokeWidth="0.8" />
        <g stroke="var(--tj-cyan-400)" strokeOpacity="0.55">
          {TICKS.map((deg) => {
            const major = deg % 15 === 0;
            const rad = (deg * Math.PI) / 180;
            const r1 = major ? 174 : 178;
            const r2 = 184;
            return (
              <line
                key={deg}
                x1={200 + Math.cos(rad) * r1}
                y1={200 + Math.sin(rad) * r1}
                x2={200 + Math.cos(rad) * r2}
                y2={200 + Math.sin(rad) * r2}
                strokeWidth={major ? 1.3 : 0.7}
                strokeOpacity={major ? 0.7 : 0.35}
              />
            );
          })}
        </g>
        <text
          fontSize="8.4"
          letterSpacing="5.2"
          fill="var(--tj-gold-500)"
          fillOpacity="0.78"
          style={{ fontFamily: 'var(--tj-font-mono)' }}
        >
          <textPath href="#tj-sc-arc" startOffset="0">
            SULAN NDR · 以镜观流 以鉴断链 · NETWORK DETECTION &amp; RESPONSE · 溯澜 · 以镜观流 以鉴断链 ·
          </textPath>
        </text>
      </g>

      {/* 中层：星轨环（逆时针） */}
      <g className="origin-center animate-spin-reverse" style={{ animationDuration: '200s' }}>
        <circle cx="200" cy="200" r="148" fill="none" stroke="var(--tj-cyan-500)" strokeOpacity="0.32" strokeWidth="0.9" strokeDasharray="2 7" />
        <circle cx="200" cy="200" r="120" fill="none" stroke="var(--tj-gold-500)" strokeOpacity="0.4" strokeWidth="0.8" strokeDasharray="22 9 3 9" />
        <rect x="84" y="84" width="232" height="232" fill="none" stroke="var(--tj-cyan-400)" strokeOpacity="0.16" strokeWidth="0.8" transform="rotate(45 200 200)" />
        <rect x="84" y="84" width="232" height="232" fill="none" stroke="var(--tj-cyan-400)" strokeOpacity="0.12" strokeWidth="0.8" />
        {[0, 90, 180, 270].map((deg) => (
          <circle
            key={deg}
            cx={200 + Math.cos((deg * Math.PI) / 180) * 148}
            cy={200 + Math.sin((deg * Math.PI) / 180) * 148}
            r="3.2"
            fill="var(--tj-gold-500)"
            fillOpacity="0.85"
          />
        ))}
      </g>

      {/* 方位字（静态） */}
      <g style={{ fontFamily: 'var(--tj-font-display)' }} textAnchor="middle" dominantBaseline="central">
        <text x="200" y="38" fontSize="15" fill="var(--tj-gold-500)" fillOpacity="0.9">北</text>
        <text x="200" y="364" fontSize="13" fill="var(--tj-ink-3)" fillOpacity="0.9">南</text>
        <text x="368" y="201" fontSize="13" fill="var(--tj-ink-3)" fillOpacity="0.9">东</text>
        <text x="32" y="201" fontSize="13" fill="var(--tj-ink-3)" fillOpacity="0.9">西</text>
      </g>

      {/* 内层星盘 */}
      <g>
        <circle cx="200" cy="200" r="92" fill="none" stroke="var(--tj-cyan-500)" strokeOpacity="0.4" strokeWidth="1" />
        <circle cx="200" cy="200" r="72" fill="none" stroke="var(--tj-gold-500)" strokeOpacity="0.32" strokeWidth="0.8" />
        {/* 细放射线 */}
        <g stroke="var(--tj-cyan-400)" strokeOpacity="0.2" strokeWidth="0.7">
          {[0, 30, 60, 90, 120, 150].map((deg) => {
            const rad = (deg * Math.PI) / 180;
            return (
              <line
                key={deg}
                x1={200 - Math.cos(rad) * 92}
                y1={200 - Math.sin(rad) * 92}
                x2={200 + Math.cos(rad) * 92}
                y2={200 + Math.sin(rad) * 92}
              />
            );
          })}
        </g>
        {/* 鎏金横针 */}
        <path d="M118 200 L200 192 L282 200 L200 208 Z" fill="url(#tj-sc-gold)" fillOpacity="0.82" />
        {/* 天青纵针 */}
        <g filter="url(#tj-sc-glow)">
          <path d="M200 104 L212 200 L200 296 L188 200 Z" fill="url(#tj-sc-core)" />
        </g>
        <path d="M200 104 L200 296" stroke="var(--tj-on-accent)" strokeOpacity="0.4" strokeWidth="0.8" />
        {/* 斜向小针 */}
        <path d="M200 128 L206 200 L200 272 L194 200 Z" fill="var(--tj-cyan-400)" fillOpacity="0.28" transform="rotate(45 200 200)" />
        {/* 心环与朱砂点 */}
        <circle cx="200" cy="200" r="15" fill="var(--tj-bg-0)" stroke="var(--tj-gold-500)" strokeOpacity="0.75" strokeWidth="1" />
        <circle cx="200" cy="200" r="9" fill="none" stroke="var(--tj-cyan-400)" strokeOpacity="0.6" strokeWidth="0.8" strokeDasharray="1.5 3" />
        <circle cx="200" cy="200" r="4.2" fill="var(--tj-cinnabar-500)" />
      </g>

      {/* 朱砂弧（静态，点睛） */}
      <path d="M 62 262 A 152 152 0 0 0 132 330" fill="none" stroke="var(--tj-cinnabar-500)" strokeOpacity="0.7" strokeWidth="1.6" strokeLinecap="round" />
      <path d="M 322 118 A 148 148 0 0 1 354 178" fill="none" stroke="var(--tj-gold-500)" strokeOpacity="0.7" strokeWidth="1.6" strokeLinecap="round" />
    </svg>
  );
}
