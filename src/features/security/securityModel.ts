import type { Tone } from "../../components/shared/Badge";
import type { AlertStatus } from "../../types/generated/AlertStatus";
import type { RuleId } from "../../types/generated/RuleId";
import type { SecurityAlert } from "../../types/generated/SecurityAlert";
import type { Severity } from "../../types/generated/Severity";

export const SEVERITY_LABEL: Record<Severity, string> = {
  informational: "Info",
  low: "Low",
  medium: "Medium",
  high: "High",
  critical: "Critical",
};

export const SEVERITY_TONE: Record<Severity, Tone> = {
  informational: "neutral",
  low: "info",
  medium: "warning",
  high: "danger",
  critical: "danger",
};

/** Lowest score of each band (mirrors `Severity::from_score` in Rust). */
export const SEVERITY_FLOOR: Record<Severity, number> = {
  informational: 0,
  low: 20,
  medium: 40,
  high: 60,
  critical: 80,
};

const SEVERITY_RANK: Record<Severity, number> = {
  informational: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export const STATUS_LABEL: Record<AlertStatus, string> = {
  open: "Open",
  acknowledged: "Acknowledged",
  resolved: "Resolved",
  dismissed: "Dismissed",
};

export const STATUS_TONE: Record<AlertStatus, Tone> = {
  open: "danger",
  acknowledged: "warning",
  resolved: "success",
  dismissed: "neutral",
};

export type StatusFilter = "active" | "closed" | "all";

export const STATUS_FILTERS: { id: StatusFilter; label: string; statuses: AlertStatus[] }[] = [
  { id: "active", label: "Open and acknowledged", statuses: ["open", "acknowledged"] },
  { id: "closed", label: "Resolved and dismissed", statuses: ["resolved", "dismissed"] },
  { id: "all", label: "All statuses", statuses: [] },
];

export const SEVERITY_FILTERS: { id: Severity | "any"; label: string }[] = [
  { id: "any", label: "Any severity" },
  { id: "low", label: "Low and above" },
  { id: "medium", label: "Medium and above" },
  { id: "high", label: "High and above" },
];

/** What each rule looks for, in plain words (shown in the rule reference). */
export const RULE_HELP: Record<RuleId, string> = {
  "SEC-001": "A program without a valid signature opens a new outbound connection.",
  "SEC-002": "A program started after PortLens begins listening on a new port.",
  "SEC-003": "A program is added to a startup location, or a startup command changes.",
  "SEC-004": "A program opens 30 or more new connections within a minute.",
  "SEC-005": "A program running from Temp, Downloads, Desktop or similar uses the network.",
  "SEC-006": "A program with at least a day of history listens on a port it never used before.",
};

export function severityAtLeast(s: Severity, min: Severity): boolean {
  return SEVERITY_RANK[s] >= SEVERITY_RANK[min];
}

/** Highest severity first, then most recent activity. */
export function sortAlerts(alerts: readonly SecurityAlert[]): SecurityAlert[] {
  return [...alerts].sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || b.lastSeenMs - a.lastSeenMs,
  );
}

/** "+15" / "-10": the signed contribution of a signal to the score. */
export function formatWeight(weight: number): string {
  return weight > 0 ? `+${weight}` : `${weight}`;
}

/** Base weight of each rule (mirrors `RuleId::base_weight` in Rust). */
export const RULE_BASE: Record<RuleId, number> = {
  "SEC-001": 25,
  "SEC-002": 25,
  "SEC-003": 20,
  "SEC-004": 15,
  "SEC-005": 20,
  "SEC-006": 25,
};

/** True when base + signals equals the stored score (false only when clamped to 0..100). */
export function scoreAddsUp(a: SecurityAlert): boolean {
  return RULE_BASE[a.rule] + a.signals.reduce((sum, s) => sum + s.weight, 0) === a.riskScore;
}

/** Display name of the program an alert is about. */
export function alertProgram(a: SecurityAlert): string {
  if (a.processName) return a.processName;
  if (a.executablePath) return a.executablePath.split(/[\\/]/).pop() ?? a.executablePath;
  return a.pid != null ? `PID ${a.pid}` : "Unknown program";
}

/** Tone for a severity stored as text (e.g. on timeline entries); `fallback` if unknown. */
export function severityTone(s: string | null, fallback: Tone): Tone {
  return s != null && Object.hasOwn(SEVERITY_TONE, s) ? SEVERITY_TONE[s as Severity] : fallback;
}

/** What "trust" covers for an alert: the rule's subject in plain words. */
export function trustScope(rule: RuleId): string {
  switch (rule) {
    case "SEC-002":
    case "SEC-006":
      return "this program on this port";
    case "SEC-003":
      return "this startup entry";
    default:
      return "this program";
  }
}

/**
 * Alerts newer than the last one seen, for notifications. The first call (`lastSeenId`
 * null) only records a baseline, so alerts already stored at start-up do not pop up.
 */
export function alertsToNotify(
  recent: readonly SecurityAlert[],
  lastSeenId: number | null,
): { notify: SecurityAlert[]; lastSeenId: number } {
  const maxId = recent.reduce<number | null>((m, a) => (m == null || a.id > m ? a.id : m), null);
  // An empty first list is still a baseline (0): every later alert is new.
  if (lastSeenId == null) return { notify: [], lastSeenId: maxId ?? 0 };
  const next = maxId == null ? lastSeenId : Math.max(maxId, lastSeenId);
  const notify = recent
    .filter((a) => a.id > lastSeenId && a.status === "open")
    .sort((a, b) => b.id - a.id);
  return { notify, lastSeenId: next };
}
