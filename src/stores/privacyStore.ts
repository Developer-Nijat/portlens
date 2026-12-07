import { create } from "zustand";

import { commands, events } from "../lib/ipc";
import type { AppError } from "../types/generated/AppError";
import type { DeviceSnapshot } from "../types/generated/DeviceSnapshot";
import type { StartupInventory } from "../types/generated/StartupInventory";

interface PrivacyState {
  startup: StartupInventory | null;
  devices: DeviceSnapshot | null;
  error: AppError | null;
  scanning: boolean;
  loadStartup: () => Promise<void>;
  rescan: () => Promise<void>;
  startLive: () => Promise<() => void>;
}

export const usePrivacyStore = create<PrivacyState>((set, get) => ({
  startup: null,
  devices: null,
  error: null,
  scanning: false,

  loadStartup: async () => {
    try {
      const startup = await commands.getStartupInventory();
      if (startup) set({ startup, error: null });
    } catch (e) {
      set({ error: e as AppError });
    }
  },

  rescan: async () => {
    set({ scanning: true });
    try {
      set({ startup: await commands.refreshStartupInventory(), error: null, scanning: false });
    } catch (e) {
      set({ error: e as AppError, scanning: false });
    }
  },

  startLive: async () => {
    const offStartup = await events.onStartupUpdated(() => void get().loadStartup());
    const offDevices = await events.onDevicesUpdated((devices) => set({ devices }));
    await get().loadStartup();
    try {
      const devices = await commands.getDeviceUsage();
      if (devices) set({ devices });
    } catch (e) {
      set({ error: e as AppError });
    }
    return () => {
      offStartup();
      offDevices();
    };
  },
}));
