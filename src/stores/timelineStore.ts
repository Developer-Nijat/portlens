import { create } from "zustand";

import {
  DEFAULT_FILTERS,
  PAGE_SIZE,
  buildQuery,
  mergePage,
  nextBefore,
  type TimelineFilters,
} from "../features/timeline/timelineModel";
import { commands } from "../lib/ipc";
import type { AppError } from "../types/generated/AppError";
import type { EventSources } from "../types/generated/EventSources";
import type { TimelineEntry } from "../types/generated/TimelineEntry";

interface TimelineState {
  filters: TimelineFilters;
  entries: TimelineEntry[];
  loading: boolean;
  /** True when the last page was full, so older entries may exist. */
  hasMore: boolean;
  /** Pages loaded beyond the first; live refresh only runs on the first page. */
  extraPages: number;
  error: AppError | null;
  sources: EventSources | null;
  /** Incremented per request so a slow, outdated response never overwrites a newer one. */
  requestId: number;
  setFilters: (f: Partial<TimelineFilters>) => void;
  load: () => Promise<void>;
  loadMore: () => Promise<void>;
  loadSources: () => Promise<void>;
}

export const useTimelineStore = create<TimelineState>((set, get) => ({
  filters: DEFAULT_FILTERS,
  entries: [],
  loading: false,
  hasMore: false,
  extraPages: 0,
  error: null,
  sources: null,
  requestId: 0,

  setFilters: (f) => {
    set((s) => ({ filters: { ...s.filters, ...f } }));
    void get().load();
  },

  load: async () => {
    const id = get().requestId + 1;
    set({ requestId: id, loading: true });
    try {
      const entries = await commands.getTimeline(buildQuery(get().filters, Date.now()));
      if (get().requestId !== id) return;
      set({
        entries,
        hasMore: entries.length >= PAGE_SIZE,
        extraPages: 0,
        error: null,
        loading: false,
      });
    } catch (e) {
      if (get().requestId !== id) return;
      set({ error: e as AppError, loading: false });
    }
  },

  loadMore: async () => {
    const { entries, filters, hasMore, loading } = get();
    if (!hasMore || loading) return;
    const id = get().requestId + 1;
    set({ requestId: id, loading: true });
    try {
      const page = await commands.getTimeline(buildQuery(filters, Date.now(), nextBefore(entries)));
      if (get().requestId !== id) return;
      const merged = mergePage(get().entries, page);
      set((s) => ({
        entries: merged.entries,
        hasMore: page.length >= PAGE_SIZE && merged.added > 0,
        extraPages: s.extraPages + 1,
        error: null,
        loading: false,
      }));
    } catch (e) {
      if (get().requestId !== id) return;
      set({ error: e as AppError, loading: false });
    }
  },

  loadSources: async () => {
    try {
      set({ sources: await commands.getEventSources() });
    } catch {
      // The sources panel is informational; the timeline itself reports errors.
    }
  },
}));
