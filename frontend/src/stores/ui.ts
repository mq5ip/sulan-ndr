import { create } from 'zustand';
import { readStorage, writeStorage } from '@/lib/storage';

// UI 偏好（Zustand）：侧栏折叠、播报静音占位、弹层开关。
// 持久化键：tj.ui.sidebarCollapsed / tj.ui.broadcastMuted。
interface UiState {
  sidebarCollapsed: boolean;
  toggleSidebar: () => void;
  setSidebarCollapsed: (v: boolean) => void;
  mobileNavOpen: boolean;
  setMobileNavOpen: (v: boolean) => void;
  commandOpen: boolean;
  setCommandOpen: (v: boolean) => void;
  alertCenterOpen: boolean;
  setAlertCenterOpen: (v: boolean) => void;
  /** 语音播报开关占位（真实播报由 BroadcastPlayer 消费） */
  broadcastMuted: boolean;
  setBroadcastMuted: (v: boolean) => void;
  toggleBroadcastMuted: () => void;
}

export const useUiStore = create<UiState>((set, get) => ({
  sidebarCollapsed: readStorage<boolean>('ui.sidebarCollapsed', false),
  toggleSidebar: () => {
    const next = !get().sidebarCollapsed;
    writeStorage('ui.sidebarCollapsed', next);
    set({ sidebarCollapsed: next });
  },
  setSidebarCollapsed: (v) => {
    writeStorage('ui.sidebarCollapsed', v);
    set({ sidebarCollapsed: v });
  },
  mobileNavOpen: false,
  setMobileNavOpen: (v) => set({ mobileNavOpen: v }),
  commandOpen: false,
  setCommandOpen: (v) => set({ commandOpen: v }),
  alertCenterOpen: false,
  setAlertCenterOpen: (v) => set({ alertCenterOpen: v }),
  broadcastMuted: readStorage<boolean>('ui.broadcastMuted', true),
  setBroadcastMuted: (v) => {
    writeStorage('ui.broadcastMuted', v);
    set({ broadcastMuted: v });
  },
  toggleBroadcastMuted: () => {
    const next = !get().broadcastMuted;
    writeStorage('ui.broadcastMuted', next);
    set({ broadcastMuted: next });
  },
}));
