import { create } from "zustand";

import { commands, events } from "../lib/ipc";
import type { AppError } from "../types/generated/AppError";
import type { NetworkSnapshot } from "../types/generated/NetworkSnapshot";
import type { NetworkSummary } from "../types/generated/NetworkSummary";

interface NetworkState {
  /** Pushed after every refresh (feeds the Dashboard). */
  summary: NetworkSummary | null;
  /** Full list; fetched only while a view that needs it is open. */
  snapshot: NetworkSnapshot | null;
  error: AppError | null;
  paused: boolean;
  watchers: number;
  refresh: () => Promise<void>;
  setPaused: (paused: boolean) => void;
  watch: () => () => void;
  applySummary: (s: NetworkSummary) => void;
  startLive: () => Promise<() => void>;
}

export const useNetworkStore = create<NetworkState>((set, get) => ({
  summary: null,
  snapshot: null,
  error: null,
  paused: false,
  watchers: 0,

  refresh: async () => {
    try {
      const snapshot = await commands.getNetworkSnapshot();
      if (get().paused) return;
      if (snapshot) set({ snapshot, summary: snapshot.summary, error: null });
    } catch (e) {
      set({ error: e as AppError });
    }
  },

  setPaused: (paused) => {
    set({ paused });
    if (!paused) void get().refresh();
  },

  watch: () => {
    set((s) => ({ watchers: s.watchers + 1 }));
    void get().refresh();
    return () => set((s) => ({ watchers: Math.max(0, s.watchers - 1) }));
  },

  applySummary: (summary) => {
    set({ summary, error: null });
    const { watchers, paused, refresh } = get();
    if (watchers > 0 && !paused) void refresh();
  },

  startLive: async () => {
    const offUpdated = await events.onNetworkUpdated((s) => get().applySummary(s));
    const offError = await events.onNetworkError((error) => set({ error }));
    try {
      const snapshot = await commands.getNetworkSnapshot();
      if (snapshot) set({ summary: snapshot.summary });
    } catch (e) {
      set({ error: e as AppError });
    }
    return () => {
      offUpdated();
      offError();
    };
  },
}));
