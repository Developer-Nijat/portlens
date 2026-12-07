import { create } from "zustand";

import { commands, events } from "../lib/ipc";
import type { AppError } from "../types/generated/AppError";
import type { ExecutableInfo } from "../types/generated/ExecutableInfo";

/** Windows paths are case-insensitive. */
export const pathKey = (path: string) => path.toLowerCase();

interface IntelState {
  byPath: Record<string, ExecutableInfo>;
  error: AppError | null;
  load: () => Promise<void>;
  put: (info: ExecutableInfo) => void;
  startLive: () => Promise<() => void>;
}

export const useIntelStore = create<IntelState>((set, get) => ({
  byPath: {},
  error: null,

  load: async () => {
    try {
      const list = await commands.getExecutableInfos();
      set({ byPath: Object.fromEntries(list.map((i) => [pathKey(i.path), i])), error: null });
    } catch (e) {
      set({ error: e as AppError });
    }
  },

  put: (info) => set((s) => ({ byPath: { ...s.byPath, [pathKey(info.path)]: info } })),

  startLive: async () => {
    const off = await events.onIntelUpdated(() => void get().load());
    await get().load();
    return off;
  },
}));

export function lookupIntel(
  byPath: Record<string, ExecutableInfo>,
  path: string | null,
): ExecutableInfo | undefined {
  return path ? byPath[pathKey(path)] : undefined;
}
