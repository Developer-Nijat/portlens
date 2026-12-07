import { create } from "zustand";

import { commands, events } from "../lib/ipc";
import type { AppError } from "../types/generated/AppError";
import type { AppStatus } from "../types/generated/AppStatus";
import type { SystemInfo } from "../types/generated/SystemInfo";
import type { SystemMetrics } from "../types/generated/SystemMetrics";

/** Rolling window kept for the live chart (at 2 s per sample: 3 minutes). */
export const METRICS_HISTORY_LIMIT = 90;

type Loadable<T> =
  | { status: "idle" }
  | { status: "loading" }
  | { status: "ready"; data: T }
  | { status: "error"; error: AppError };

interface SystemState {
  info: Loadable<SystemInfo>;
  appStatus: Loadable<AppStatus>;
  metrics: SystemMetrics[];
  metricsError: AppError | null;
  loadInfo: () => Promise<void>;
  loadAppStatus: () => Promise<void>;
  pushMetrics: (m: SystemMetrics) => void;
  setMetricsError: (e: AppError) => void;
  /** Loads the current sample and subscribes to live updates. Returns the unsubscribe function. */
  startLive: () => Promise<() => void>;
}

export function appendBounded<T>(list: readonly T[], item: T, limit: number): T[] {
  const next = list.length >= limit ? list.slice(list.length - limit + 1) : list.slice();
  next.push(item);
  return next;
}

export const useSystemStore = create<SystemState>((set, get) => ({
  info: { status: "idle" },
  appStatus: { status: "idle" },
  metrics: [],
  metricsError: null,

  loadInfo: async () => {
    set({ info: { status: "loading" } });
    try {
      set({ info: { status: "ready", data: await commands.getSystemInfo() } });
    } catch (e) {
      set({ info: { status: "error", error: e as AppError } });
    }
  },

  loadAppStatus: async () => {
    if (get().appStatus.status === "idle") set({ appStatus: { status: "loading" } });
    try {
      set({ appStatus: { status: "ready", data: await commands.getAppStatus() } });
    } catch (e) {
      set({ appStatus: { status: "error", error: e as AppError } });
    }
  },

  pushMetrics: (m) => {
    const last = get().metrics.at(-1);
    // The initial fetch and the first event can carry the same sample.
    if (last && last.collectedAtMs >= m.collectedAtMs) return;
    set((s) => ({
      metrics: appendBounded(s.metrics, m, METRICS_HISTORY_LIMIT),
      metricsError: null,
    }));
  },

  setMetricsError: (e) => set({ metricsError: e }),

  startLive: async () => {
    const offMetrics = await events.onSystemMetrics((m) => get().pushMetrics(m));
    const offError = await events.onSystemMetricsError((e) => get().setMetricsError(e));
    try {
      get().pushMetrics(await commands.getSystemMetrics());
    } catch (e) {
      get().setMetricsError(e as AppError);
    }
    return () => {
      offMetrics();
      offError();
    };
  },
}));

export type { Loadable };
