/** Pure helpers for the Processes view (unit tested). */
import type { Tone } from "../../components/shared/Badge";
import type { ParentState } from "../../types/generated/ParentState";
import type { ProcessInfo } from "../../types/generated/ProcessInfo";
import type { ProcessStatus } from "../../types/generated/ProcessStatus";

export type AccessFilter = "all" | "full" | "limited";

export const ACCESS_FILTERS: readonly { id: AccessFilter; label: string }[] = [
  { id: "all", label: "All processes" },
  { id: "full", label: "Full metadata" },
  { id: "limited", label: "Limited access" },
];

export function isLimited(p: ProcessInfo): boolean {
  return p.status === "accessDenied" || p.status === "metadataUnavailable";
}

export function filterByAccess(rows: readonly ProcessInfo[], filter: AccessFilter): ProcessInfo[] {
  if (filter === "all") return rows.slice();
  return rows.filter((p) => (filter === "limited" ? isLimited(p) : !isLimited(p)));
}

export const STATUS_LABEL: Record<ProcessStatus, string> = {
  running: "Full metadata",
  accessDenied: "Access denied",
  metadataUnavailable: "Metadata unavailable",
  exited: "Exited",
};

export const STATUS_TONE: Record<ProcessStatus, Tone> = {
  running: "success",
  accessDenied: "warning",
  metadataUnavailable: "neutral",
  exited: "neutral",
};

export const STATUS_HELP: Record<ProcessStatus, string> = {
  running: "Windows allowed PortLens to read this process' metadata.",
  accessDenied:
    "Windows denied access (protected process or another user's process). Name and PID come from the system process list; the rest is not available without more privileges, and some processes stay protected even when elevated.",
  metadataUnavailable:
    "This is a system pseudo-process; Windows does not expose an executable or creation time for it.",
  exited: "The process exited.",
};

/** Human-readable parent relation. PID reuse is called out instead of showing a wrong name. */
export function describeParent(p: ProcessInfo): string {
  const states: Record<ParentState, string> = {
    running: `${p.parentName ?? "Unknown"} (PID ${p.parentPid})`,
    exited: `PID ${p.parentPid} (exited)`,
    reused: `PID ${p.parentPid} (exited; PID now reused by ${p.parentName ?? "another process"})`,
    unconfirmed: `PID ${p.parentPid} (${p.parentName ?? "unknown"}, not confirmed)`,
    none: "None",
  };
  return states[p.parentState];
}

/** Live children of a process, matched by instance (uid), not by PID alone. */
export function childrenOf(rows: readonly ProcessInfo[], parent: ProcessInfo): ProcessInfo[] {
  return rows
    .filter((p) => p.parentUid === parent.uid && p.uid !== parent.uid)
    .sort((a, b) => a.name.localeCompare(b.name) || a.pid - b.pid);
}
