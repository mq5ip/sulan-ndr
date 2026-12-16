import React from 'react';
import { createRoot } from 'react-dom/client';
import '@/styles/index.css';
import App from '@/app/App';
import { loadEdition } from '@/lib/edition';

// 正式版默认 release；启动即异步读取公共 /version，服务端 edition 优先生效，避免登录前闪现演示提示。
void loadEdition();

const container = document.getElementById('root');
if (!container) {
  throw new Error('未找到应用挂载节点 #root');
}

createRoot(container).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
