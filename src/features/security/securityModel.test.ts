import { describe, expect, it } from "vitest";

import type { SecurityAlert } from "../../types/generated/SecurityAlert";
import {
  RULE_BASE,
  SEVERITY_FLOOR,
  alertProgram,
  formatWeight,
  scoreAddsUp,
  severityAtLeast,
  sortAlerts,
  trustScope,
} from "./securityModel";

function alert(over: Partial<SecurityAlert>): SecurityAlert {
  return {
    id: 1,
    rule: "SEC-001",
    ruleName: "Unsigned program connects",
    subject: "c:/tools/x.exe",
    severity: "low",
    riskScore: 40,
    title: "t",
    explanation: "e",
    suggestedAction: "a",
    signals: [{ label: "Executable is not signed", weight: 15 }],
    evidence: [],
    status: "open",
    userDecision: null,
    occurrences: 1,
    occurredAtMs: 1,
    lastSeenMs: 1,
    resolvedAtMs: null,
    pid: 7,
    processName: null,
    executablePath: "C:\\tools\\x.exe",
    ...over,
  };
}

describe("securityModel", () => {
  it("sorts by severity, then by latest activity", () => {
    const sorted = sortAlerts([
      alert({ id: 1, severity: "low", lastSeenMs: 9 }),
      alert({ id: 2, severity: "high", lastSeenMs: 1 }),
      alert({ id: 3, severity: "low", lastSeenMs: 20 }),
    ]);
    expect(sorted.map((a) => a.id)).toEqual([2, 3, 1]);
  });

  it("compares severities", () => {
    expect(severityAtLeast("high", "medium")).toBe(true);
    expect(severityAtLeast("low", "medium")).toBe(false);
    expect(SEVERITY_FLOOR.critical).toBe(80);
  });

  it("formats signed weights", () => {
    expect(formatWeight(15)).toBe("+15");
    expect(formatWeight(-10)).toBe("-10");
    expect(formatWeight(0)).toBe("0");
  });

  it("checks the score arithmetic against the rule base weight", () => {
    expect(RULE_BASE["SEC-001"]).toBe(25);
    expect(scoreAddsUp(alert({}))).toBe(true);
    expect(scoreAddsUp(alert({ riskScore: 0, signals: [{ label: "x", weight: -40 }] }))).toBe(
      false,
    );
  });

  it("names the program from the process name, the path or the PID", () => {
    expect(alertProgram(alert({ processName: "x.exe" }))).toBe("x.exe");
    expect(alertProgram(alert({}))).toBe("x.exe");
    expect(alertProgram(alert({ executablePath: null }))).toBe("PID 7");
    expect(alertProgram(alert({ executablePath: null, pid: null }))).toBe("Unknown program");
  });
});

describe("trustScope", () => {
  it("names what a trust entry covers", () => {
    expect(trustScope("SEC-002")).toBe("this program on this port");
    expect(trustScope("SEC-003")).toBe("this startup entry");
    expect(trustScope("SEC-001")).toBe("this program");
  });
});
