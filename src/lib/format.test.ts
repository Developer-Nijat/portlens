import { describe, expect, it } from "vitest";

import { formatBuild, formatBytes, formatDuration, formatPercent, MISSING } from "./format";

describe("formatBytes", () => {
  it("scales by 1024", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1536)).toBe("1.5 KB");
    expect(formatBytes(16 * 1024 ** 3)).toBe("16.0 GB");
  });
  it("renders missing values as a placeholder, not zero", () => {
    expect(formatBytes(null)).toBe(MISSING);
    expect(formatBytes(undefined)).toBe(MISSING);
    expect(formatBytes(-1)).toBe(MISSING);
    expect(formatBytes(Number.NaN)).toBe(MISSING);
  });
});

describe("formatPercent", () => {
  it("formats and handles null", () => {
    expect(formatPercent(12.345)).toBe("12.3%");
    expect(formatPercent(null)).toBe(MISSING);
  });
});

describe("formatDuration", () => {
  it("picks the largest units", () => {
    expect(formatDuration(65_000)).toBe("1m 5s");
    expect(formatDuration(2 * 3_600_000 + 5 * 60_000)).toBe("2h 5m");
    expect(formatDuration(3 * 86_400_000 + 4 * 3_600_000 + 12 * 60_000)).toBe("3d 4h 12m");
    expect(formatDuration(-5)).toBe(MISSING);
  });
});

describe("formatBuild", () => {
  it("appends the UBR when known", () => {
    expect(formatBuild(26100, 2605)).toBe("26100.2605");
    expect(formatBuild(19045, null)).toBe("19045");
  });
});
