import { describe, expect, it } from "vitest";

import type { DeviceAppUsage } from "../../types/generated/DeviceAppUsage";
import type { StartupItem } from "../../types/generated/StartupItem";
import {
  consentLabel,
  enabledLabel,
  filterStartup,
  isWindowsTask,
  sortUsage,
} from "./privacyModel";

const item = (over: Partial<StartupItem>): StartupItem => ({
  fingerprint: over.name ?? "x",
  firstSeenMs: 1,
  addedSinceBaseline: false,
  source: "registryRun",
  scope: "user",
  location: "HKCU Run",
  name: "x",
  command: null,
  executablePath: null,
  arguments: null,
  enabled: true,
  detail: null,
  ...over,
});

const usage = (appId: string, inUse: boolean, start: number): DeviceAppUsage => ({
  device: "camera",
  appId,
  displayName: appId,
  packaged: false,
  consent: null,
  lastStartMs: start,
  lastStopMs: inUse ? null : start + 1,
  inUse,
  stale: false,
});

describe("privacy model", () => {
  const items = [
    item({ name: "a" }),
    item({ name: "b", addedSinceBaseline: true }),
    item({ name: "t1", source: "scheduledTask", location: "\\Microsoft\\Windows\\X" }),
    item({ name: "t2", source: "scheduledTask", location: "\\Vendor" }),
  ];

  it("filters by source, new items and Windows' own tasks", () => {
    const all = { source: "all" as const, onlyNew: false, hideWindowsTasks: false };
    expect(filterStartup(items, all)).toHaveLength(4);
    expect(filterStartup(items, { ...all, hideWindowsTasks: true }).map((i) => i.name)).toEqual([
      "a",
      "b",
      "t2",
    ]);
    expect(filterStartup(items, { ...all, onlyNew: true }).map((i) => i.name)).toEqual(["b"]);
    expect(filterStartup(items, { ...all, source: "scheduledTask" })).toHaveLength(2);
    const [, , windowsTask, vendorTask] = items;
    expect(windowsTask && isWindowsTask(windowsTask)).toBe(true);
    expect(vendorTask && isWindowsTask(vendorTask)).toBe(false);
  });

  it("orders device usage by in-use, then recency", () => {
    const sorted = sortUsage([
      usage("old", false, 1),
      usage("live", true, 2),
      usage("new", false, 3),
    ]);
    expect(sorted.map((a) => a.appId)).toEqual(["live", "new", "old"]);
  });

  it("labels unknown values honestly", () => {
    expect(consentLabel(null)).toBe("Not recorded");
    expect(consentLabel("deny")).toBe("Blocked");
    expect(enabledLabel(null)).toBe("Not recorded");
    expect(enabledLabel(false)).toBe("Disabled");
  });
});
