import { create } from "zustand";

import { commands } from "../lib/ipc";
import type { AppError } from "../types/generated/AppError";
import type { StorageInfo } from "../types/generated/StorageInfo";
import { useToastStore } from "./toastStore";

interface StorageState {
  info: StorageInfo | null;
  error: AppError | null;
  cleaning: boolean;
  load: () => Promise<void>;
  /** Applies the retention setting now and reports how many rows were deleted. */
  cleanupNow: () => Promise<void>;
}

export const useStorageStore = create<StorageState>((set) => ({
  info: null,
  error: null,
  cleaning: false,

  load: async () => {
    try {
      set({ info: await commands.getStorageInfo(), error: null });
    } catch (e) {
      set({ error: e as AppError });
    }
  },

  cleanupNow: async () => {
    set({ cleaning: true });
    const push = useToastStore.getState().push;
    try {
      const info = await commands.runRetentionNow();
      set({ info, error: null, cleaning: false });
      const r = info.lastRetention;
      const deleted = r
        ? r.processEvents +
          r.connections +
          r.processes +
          r.securityEvents +
          r.startupEvents +
          r.deviceSessions +
          r.startupItems
        : 0;
      push({
        tone: "success",
        title: `History retention applied (${info.retentionDays} days)`,
        body: `${deleted} old rows deleted.`,
      });
    } catch (e) {
      const err = e as AppError;
      set({ error: err, cleaning: false });
      push({ tone: "danger", title: "Retention not applied", body: `${err.code}: ${err.message}` });
    }
  },
}));
