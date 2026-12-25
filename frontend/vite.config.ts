import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'node:path';

// 溯澜 NDR 前端构建配置
// 开发环境：/api 与 /ws 代理到本机后端 127.0.0.1:8000（uvicorn）。
// 生产环境：由 nginx（或 FastAPI 静态托管）提供 dist/，并把 /api/ 反代到后端。
export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, 'src'),
    },
  },
  server: {
    host: '0.0.0.0',
    port: 5173,
    strictPort: false,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
        ws: true,
      },
      '/ws': {
        target: 'ws://127.0.0.1:8000',
        ws: true,
        changeOrigin: true,
      },
      '/health': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
      '/version': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    chunkSizeWarningLimit: 1500,
    rollupOptions: {
      output: {
        // 显式按模块路径分包（echarts 子路径 import 同样归入 echarts）。
        // 注意：tslib 被 echarts 与 react-remove-scroll 共用，若不显式归属，Rollup 会把它并入
        // echarts chunk，入口再 import 这几个 helper 时就会连带静态预加载整包 echarts。
        manualChunks(id) {
          const normalized = id.replace(/\\/g, '/');
          if (!normalized.includes('/node_modules/')) return undefined;
          if (normalized.includes('/node_modules/echarts/') || normalized.includes('/node_modules/zrender/')) {
            return 'echarts';
          }
          if (normalized.includes('/node_modules/tslib/')) {
            return 'react';
          }
          if (
            normalized.includes('/node_modules/react/') ||
            normalized.includes('/node_modules/react-dom/') ||
            normalized.includes('/node_modules/react-router/') ||
            normalized.includes('/node_modules/react-router-dom/') ||
            normalized.includes('/node_modules/@remix-run/router/') ||
            normalized.includes('/node_modules/scheduler/')
          ) {
            return 'react';
          }
          if (
            normalized.includes('/node_modules/@tanstack/react-query/') ||
            normalized.includes('/node_modules/@tanstack/query-core/') ||
            normalized.includes('/node_modules/@tanstack/react-table/') ||
            normalized.includes('/node_modules/@tanstack/table-core/')
          ) {
            return 'query';
          }
          return undefined;
        },
      },
    },
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test/setup.ts'],
    include: ['src/**/*.test.{ts,tsx}'],
    css: false,
  },
});
