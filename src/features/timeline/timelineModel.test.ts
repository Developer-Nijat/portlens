import { describe, expect, it } from "vitest";

import type { TimelineEntry } from "../../types/generated/TimelineEntry";
import {
  DEFAULT_FILTERS,
  PAGE_SIZE,
  buildQuery,
  bucketTotal,
  groupByDay,
  mergePage,
  nextBefore,
  toggleKind,
} from "./timelineModel";

const entry = (id: string, t: number): TimelineEntry => ({
  id,
  kind: "processStarted",
  occurredAtMs: t,
  approximate: false,
  pid: 1,
  processName: "a.exe",
  executablePath: null,
  detail: "PID 1",
  source: "snapshot",
  severity: null,
});

describe("timeline model", () => {
  it("builds a validated query from filters", () => {
    const q = buildQuery({ ...DEFAULT_FILTERS, search: "  chrome  " }, 100_000_000);
    expect(q).toEqual({
      beforeMs: null,
      sinceMs: 100_000_000 - 86_400_000,
      kinds: [],
      search: "chrome",
      limit: PAGE_SIZE,
    });
    const all = buildQuery({ kinds: ["securityAlert"], search: " ", range: "all" }, 5, 42);
    expect(all.sinceMs).toBeNull();
    expect(all.search).toBeNull();
    expect(all.beforeMs).toBe(42);
    expect(buildQuery({ ...DEFAULT_FILTERS, search: "x".repeat(300) }, 1).search).toHaveLength(200);
  });

  it("pages without skipping entries that share a millisecond", () => {
    const first = [entry("a", 30), entry("b", 20)];
    expect(nextBefore(first)).toBe(21);
    const merged = mergePage(first, [entry("b", 20), entry("c", 20), entry("d", 10)]);
    expect(merged.entries.map((e) => e.id)).toEqual(["a", "b", "c", "d"]);
    expect(merged.added).toBe(2);
    expect(nextBefore([])).toBeNull();
  });

  it("toggles kinds and groups by local day", () => {
    expect(toggleKind([], "processExited")).toEqual(["processExited"]);
    expect(toggleKind(["processExited"], "processExited")).toEqual([]);
    const day1 = new Date(2026, 11, 8, 10).getTime();
    const day0 = new Date(2026, 11, 7, 23).getTime();
    const groups = groupByDay([entry("a", day1), entry("b", day1 - 1000), entry("c", day0)]);
    expect(groups.map((g) => g.entries.length)).toEqual([2, 1]);
  });

  it("sums activity buckets", () => {
    expect(
      bucketTotal({
        startMs: 0,
        processStarted: 1,
        processExited: 2,
        connectionsOpened: 3,
        listeningChanges: 4,
        securityAlerts: 5,
        startupChanges: 6,
        deviceSessions: 7,
      }),
    ).toBe(28);
  });
});
