import { create } from "zustand";

import { commands, events } from "../lib/ipc";
import type { AppError } from "../types/generated/AppError";
import type { ProcessDetails } from "../types/generated/ProcessDetails";
import type { ProcessInfo } from "../types/generated/ProcessInfo";
import type { ProcessSnapshot } from "../types/generated/ProcessSnapshot";
import type { ProcessSummary } from "../types/generated/ProcessSummary";
import type { Loadable } from "./systemStore";

/** Details are cached per process instance; the cache is dropped when it grows past this. */
export const DETAILS_CACHE_LIMIT = 100;

interface ProcessState {
  /** Latest summary pushed by the backend after every refresh (feeds the Dashboard). */
  summary: ProcessSummary | null;
  /** Full list; fetched only while the Processes view is open. */
  snapshot: ProcessSnapshot | null;
  /** Error from the background snapshot or from fetching it. Cleared on the next success. */
  error: AppError | null;
  paused: boolean;
  /** Number of mounted views that need the full list. */
  watchers: number;
  details: Record<string, Loadable<ProcessDetails>>;
  refresh: () => Promise<void>;
  setPaused: (paused: boolean) => void;
  /** Starts fetching full snapshots on every update. Returns the stop function. */
  watch: () => () => void;
  loadDetails: (p: ProcessInfo) => Promise<void>;
  applySummary: (s: ProcessSummary) => void;
  /** Subscribes to backend process events. Returns the unsubscribe function. */
  startLive: () => Promise<() => void>;
}

export const useProcessStore = create<ProcessState>((set, get) => ({
  summary: null,
  snapshot: null,
  error: null,
  paused: false,
  watchers: 0,
  details: {},

  refresh: async () => {
    try {
      const snapshot = await commands.getProcessSnapshot();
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

  loadDetails: async (p) => {
    const cached = get().details[p.uid];
    if (cached && cached.status !== "error") return;
    const put = (v: Loadable<ProcessDetails>) =>
      set((s) => {
        const base = Object.keys(s.details).length >= DETAILS_CACHE_LIMIT ? {} : s.details;
        return { details: { ...base, [p.uid]: v } };
      });
    put({ status: "loading" });
    try {
      put({ status: "ready", data: await commands.getProcessDetails(p.pid, p.createdAtMs) });
    } catch (e) {
      put({ status: "error", error: e as AppError });
    }
  },

  applySummary: (summary) => {
    set({ summary, error: null });
    const { watchers, paused, refresh } = get();
    if (watchers > 0 && !paused) void refresh();
  },

  startLive: async () => {
    const offUpdated = await events.onProcessesUpdated((s) => get().applySummary(s));
    const offError = await events.onProcessesError((error) => set({ error }));
    try {
      const snapshot = await commands.getProcessSnapshot();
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
