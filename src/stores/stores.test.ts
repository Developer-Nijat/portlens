import { beforeEach, describe, expect, it } from "vitest";

import { describePrivileges } from "../lib/privileges";
import type { AppSettings } from "../types/generated/AppSettings";
import type { SystemMetrics } from "../types/generated/SystemMetrics";
import { validateSettings } from "./settingsStore";
import { appendBounded, METRICS_HISTORY_LIMIT, useSystemStore } from "./systemStore";

const metrics = (t: number, cpu: number | null = 10): SystemMetrics => ({
  collectedAtMs: t,
  cpuPercent: cpu,
  memory: { totalBytes: 100, availableBytes: 50, usedPercent: 50 },
  uptimeMs: t,
});

describe("appendBounded", () => {
  it("keeps at most `limit` newest items", () => {
    let list: number[] = [];
    for (let i = 0; i < 10; i++) list = appendBounded(list, i, 3);
    expect(list).toEqual([7, 8, 9]);
  });
});

describe("system store", () => {
  beforeEach(() => useSystemStore.setState({ metrics: [], metricsError: null }));

  it("ignores duplicate or out-of-order samples", () => {
    const { pushMetrics } = useSystemStore.getState();
    pushMetrics(metrics(1000));
    pushMetrics(metrics(1000));
    pushMetrics(metrics(900));
    pushMetrics(metrics(2000));
    expect(useSystemStore.getState().metrics.map((m) => m.collectedAtMs)).toEqual([1000, 2000]);
  });

  it("bounds history and clears a previous error on new data", () => {
    useSystemStore.setState({ metricsError: { code: "PL-SYS-002", message: "x" } });
    const { pushMetrics } = useSystemStore.getState();
    for (let i = 1; i <= METRICS_HISTORY_LIMIT + 5; i++) pushMetrics(metrics(i));
    const s = useSystemStore.getState();
    expect(s.metrics).toHaveLength(METRICS_HISTORY_LIMIT);
    expect(s.metricsError).toBeNull();
  });
});

describe("validateSettings", () => {
  const ok: AppSettings = {
    networkRefreshSecs: 2,
    processRefreshSecs: 3,
    metricsRefreshSecs: 2,
    retentionDays: 30,
    recordCommandLines: false,
    notificationsEnabled: true,
  };

  it("accepts defaults", () => {
    expect(validateSettings(ok)).toEqual({});
  });

  it("flags out-of-range and non-integer values", () => {
    const errors = validateSettings({
      ...ok,
      networkRefreshSecs: 6,
      processRefreshSecs: 1,
      retentionDays: 2.5,
    });
    expect(Object.keys(errors).sort()).toEqual([
      "networkRefreshSecs",
      "processRefreshSecs",
      "retentionDays",
    ]);
  });
});

describe("describePrivileges", () => {
  it("labels standard and elevated tokens", () => {
    expect(describePrivileges({ isElevated: false, elevationType: "limited" }).label).toBe(
      "Standard user",
    );
    expect(describePrivileges({ isElevated: true, elevationType: "full" }).label).toBe(
      "Administrator",
    );
    expect(describePrivileges(null).label).toBe("Permission level unknown");
  });
});
