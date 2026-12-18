/** @type {import('tailwindcss').Config} */
// 所有颜色均映射到 src/styles/tokens.css 的 --tj-* CSS 变量（见 docs/DESIGN_SYSTEM.md §2）。
// 组件中禁止出现裸色值；图表色由 src/charts/theme.ts 取同一 token。
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        bg: {
          0: 'var(--tj-bg-0)',
          1: 'var(--tj-bg-1)',
          2: 'var(--tj-bg-2)',
          3: 'var(--tj-bg-3)',
          4: 'var(--tj-bg-4)',
        },
        line: {
          1: 'var(--tj-line-1)',
          2: 'var(--tj-line-2)',
          gold: 'var(--tj-line-gold)',
        },
        scrim: 'var(--tj-scrim)',
        ink: {
          1: 'var(--tj-text-1)',
          2: 'var(--tj-text-2)',
          3: 'var(--tj-text-3)',
          4: 'var(--tj-text-4)',
        },
        cyan: {
          DEFAULT: 'var(--tj-cyan-500)',
          200: 'var(--tj-cyan-400)',
          300: 'var(--tj-cyan-400)',
          400: 'var(--tj-cyan-400)',
          500: 'var(--tj-cyan-500)',
          700: 'var(--tj-cyan-700)',
          soft: 'var(--tj-cyan-soft)',
        },
        gold: {
          DEFAULT: 'var(--tj-gold-500)',
          300: 'var(--tj-gold-400)',
          400: 'var(--tj-gold-400)',
          500: 'var(--tj-gold-500)',
          soft: 'var(--tj-gold-soft)',
        },
        cinnabar: {
          DEFAULT: 'var(--tj-cinnabar-500)',
          300: 'var(--tj-cinnabar-400)',
          400: 'var(--tj-cinnabar-400)',
          500: 'var(--tj-cinnabar-500)',
          600: 'var(--tj-cinnabar-600)',
          soft: 'var(--tj-cinnabar-soft)',
        },
        sev: {
          critical: 'var(--tj-sev-critical)',
          high: 'var(--tj-sev-high)',
          medium: 'var(--tj-sev-medium)',
          low: 'var(--tj-sev-low)',
          info: 'var(--tj-sev-info)',
        },
        ok: 'var(--tj-ok)',
        warn: 'var(--tj-warn)',
        danger: 'var(--tj-danger)',
        simulated: 'var(--tj-simulated)',
        on: {
          accent: 'var(--tj-on-accent)',
          gold: 'var(--tj-on-gold)',
          ok: 'var(--tj-on-ok)',
        },
      },
      fontFamily: {
        sans: ['var(--tj-font-sans)'],
        display: ['var(--tj-font-display)'],
        mono: ['var(--tj-font-mono)'],
      },
      fontSize: {
        caption: ['calc(11px * var(--tj-font-scale, 1))', { lineHeight: 'calc(16px * var(--tj-font-scale, 1))' }],
        small: ['calc(12px * var(--tj-font-scale, 1))', { lineHeight: 'calc(18px * var(--tj-font-scale, 1))' }],
        body: ['calc(13px * var(--tj-font-scale, 1))', { lineHeight: 'calc(20px * var(--tj-font-scale, 1))' }],
        h2: ['calc(16px * var(--tj-font-scale, 1))', { lineHeight: 'calc(24px * var(--tj-font-scale, 1))' }],
        h1: ['calc(20px * var(--tj-font-scale, 1))', { lineHeight: 'calc(28px * var(--tj-font-scale, 1))' }],
        display: ['calc(28px * var(--tj-font-scale, 1))', { lineHeight: 'calc(34px * var(--tj-font-scale, 1))' }],
        kpi: ['calc(30px * var(--tj-font-scale, 1))', { lineHeight: 'calc(34px * var(--tj-font-scale, 1))' }],
        'screen-body': ['calc(clamp(12px, 0.85vw, 16px) * var(--tj-font-scale, 1))', { lineHeight: 'calc(clamp(18px, 1.25vw, 24px) * var(--tj-font-scale, 1))' }],
        'screen-h2': ['calc(clamp(15px, 1.25vw, 24px) * var(--tj-font-scale, 1))', { lineHeight: 'calc(clamp(21px, 1.7vw, 32px) * var(--tj-font-scale, 1))' }],
        'screen-h1': ['calc(clamp(20px, 1.7vw, 32px) * var(--tj-font-scale, 1))', { lineHeight: 'calc(clamp(26px, 2.1vw, 40px) * var(--tj-font-scale, 1))' }],
        'screen-display': ['calc(clamp(26px, 2.3vw, 44px) * var(--tj-font-scale, 1))', { lineHeight: 'calc(clamp(32px, 2.6vw, 50px) * var(--tj-font-scale, 1))' }],
        'screen-kpi': ['calc(clamp(24px, 2.1vw, 40px) * var(--tj-font-scale, 1))', { lineHeight: 'calc(clamp(28px, 2.3vw, 44px) * var(--tj-font-scale, 1))' }],
        'screen-small': ['calc(clamp(11px, 0.75vw, 14px) * var(--tj-font-scale, 1))', { lineHeight: 'calc(clamp(16px, 1.15vw, 22px) * var(--tj-font-scale, 1))' }],
      },
      borderRadius: {
        sm: 'var(--tj-radius-sm)',
        md: 'var(--tj-radius-md)',
        lg: 'var(--tj-radius-lg)',
      },
      boxShadow: {
        overlay: '0 8px 24px var(--tj-shadow-color)',
        focus: '0 0 0 2px var(--tj-focus-ring)',
      },
      zIndex: {
        dropdown: '100',
        sticky: '200',
        drawer: '300',
        modal: '400',
        toast: '500',
        tooltip: '600',
      },
      keyframes: {
        'tj-fade-in': {
          from: { opacity: '0', transform: 'translateY(4px)' },
          to: { opacity: '1', transform: 'translateY(0)' },
        },
        'tj-fade-in-scale': {
          from: { opacity: '0', transform: 'translate(-50%, -48%) scale(0.98)' },
          to: { opacity: '1', transform: 'translate(-50%, -50%) scale(1)' },
        },
        'tj-pop-in': {
          from: { opacity: '0', transform: 'scale(0.97)' },
          to: { opacity: '1', transform: 'scale(1)' },
        },
        'tj-fade-in-right': {
          from: { opacity: '0', transform: 'translateX(24px)' },
          to: { opacity: '1', transform: 'translateX(0)' },
        },
        'tj-shimmer': {
          '0%': { backgroundPosition: '-200% 0' },
          '100%': { backgroundPosition: '200% 0' },
        },
        'tj-alert-pulse': {
          '0%, 100%': { opacity: '1', boxShadow: '0 0 0 0 var(--tj-alert-ring)' },
          '50%': { opacity: '0.75', boxShadow: '0 0 0 5px var(--tj-alert-ring-end)' },
        },
        'tj-dot-pulse': {
          '0%, 100%': { opacity: '1' },
          '50%': { opacity: '0.35' },
        },
        'tj-spin-slow': {
          from: { transform: 'rotate(0deg)' },
          to: { transform: 'rotate(360deg)' },
        },
        'tj-spin-reverse': {
          from: { transform: 'rotate(360deg)' },
          to: { transform: 'rotate(0deg)' },
        },
        'tj-scan': {
          '0%': { transform: 'translateY(-100%)', opacity: '0' },
          '15%': { opacity: '1' },
          '85%': { opacity: '1' },
          '100%': { transform: 'translateY(100%)', opacity: '0' },
        },
        'tj-drift': {
          '0%, 100%': { transform: 'translate3d(0, 0, 0) scale(1)' },
          '50%': { transform: 'translate3d(2%, -2%, 0) scale(1.05)' },
        },
        'tj-marquee': {
          from: { transform: 'translateX(0)' },
          to: { transform: 'translateX(-50%)' },
        },
      },
      animation: {
        'tj-fade-in': 'tj-fade-in 200ms ease-out both',
        'tj-fade-in-scale': 'tj-fade-in-scale 150ms ease-out both',
        'tj-pop-in': 'tj-pop-in 140ms ease-out both',
        'tj-fade-in-right': 'tj-fade-in-right 200ms ease-out both',
        shimmer: 'tj-shimmer 1.6s linear infinite',
        'alert-pulse': 'tj-alert-pulse 1.8s ease-in-out infinite',
        'dot-pulse': 'tj-dot-pulse 1.6s ease-in-out infinite',
        'spin-slow': 'tj-spin-slow 80s linear infinite',
        'spin-reverse': 'tj-spin-reverse 120s linear infinite',
        scan: 'tj-scan 4.5s ease-in-out infinite',
        drift: 'tj-drift 18s ease-in-out infinite',
        marquee: 'tj-marquee 40s linear infinite',
      },
    },
  },
  plugins: [],
};
