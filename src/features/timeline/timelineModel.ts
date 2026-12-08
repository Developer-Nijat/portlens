import type { Tone } from "../../components/shared/Badge";
import type { ActivityBucket } from "../../types/generated/ActivityBucket";
import type { TimelineEntry } from "../../types/generated/TimelineEntry";
import type { TimelineKind } from "../../types/generated/TimelineKind";
import type { TimelineQuery } from "../../types/generated/TimelineQuery";

export const PAGE_SIZE = 200;

export const KIND_META: Record<TimelineKind, { label: string; short: string; tone: Tone }> = {
  processStarted: { label: "Process started", short: "Start", tone: "success" },
  processExited: { label: "Process exited", short: "Exit", tone: "neutral" },
  listeningOpened: { label: "Port opened", short: "Listen", tone: "primary" },
  listeningClosed: { label: "Port closed", short: "Unlisten", tone: "neutral" },
  connectionOpened: { label: "Connection opened", short: "Connect", tone: "info" },
  connectionClosed: { label: "Connection closed", short: "Close", tone: "neutral" },
  securityAlert: { label: "Security alert", short: "Alert", tone: "danger" },
  startupAdded: { label: "Startup item added", short: "Startup+", tone: "warning" },
  startupRemoved: { label: "Startup item removed", short: "Startup-", tone: "neutral" },
  startupModified: { label: "Startup item changed", short: "Startup~", tone: "warning" },
  deviceUsed: { label: "Camera/microphone used", short: "Device", tone: "info" },
  firewallChange: { label: "Firewall change", short: "Firewall", tone: "primary" },
};

export const ALL_KINDS = Object.keys(KIND_META) as TimelineKind[];

export type RangeId = "1h" | "24h" | "7d" | "all";

export const RANGES: readonly { id: RangeId; label: string; ms: number | null }[] = [
  { id: "1h", label: "Last hour", ms: 3_600_000 },
  { id: "24h", label: "Last 24 hours", ms: 86_400_000 },
  { id: "7d", label: "Last 7 days", ms: 7 * 86_400_000 },
  { id: "all", label: "All stored", ms: null },
];

export interface TimelineFilters {
  kinds: readonly TimelineKind[];
  search: string;
  range: RangeId;
}

export const DEFAULT_FILTERS: TimelineFilters = { kinds: [], search: "", range: "24h" };

/** Builds the IPC query; `beforeMs` pages backwards from the oldest loaded entry. */
export function buildQuery(
  f: TimelineFilters,
  now: number,
  beforeMs: number | null = null,
): TimelineQuery {
  const range = RANGES.find((r) => r.id === f.range)?.ms ?? null;
  const search = f.search.trim().slice(0, 200);
  return {
    beforeMs,
    sinceMs: range == null ? null : now - range,
    kinds: [...f.kinds],
    search: search === "" ? null : search,
    limit: PAGE_SIZE,
  };
}

/**
 * Appends an older page. The next page is requested with `beforeMs = oldest + 1` so entries
 * that share the oldest millisecond are not skipped; duplicates are dropped by id.
 */
export function mergePage(
  current: readonly TimelineEntry[],
  page: readonly TimelineEntry[],
): { entries: TimelineEntry[]; added: number } {
  const ids = new Set(current.map((e) => e.id));
  const fresh = page.filter((e) => !ids.has(e.id));
  return { entries: [...current, ...fresh], added: fresh.length };
}

export function nextBefore(entries: readonly TimelineEntry[]): number | null {
  const last = entries.at(-1);
  return last ? last.occurredAtMs + 1 : null;
}

export function toggleKind(kinds: readonly TimelineKind[], kind: TimelineKind): TimelineKind[] {
  return kinds.includes(kind) ? kinds.filter((k) => k !== kind) : [...kinds, kind];
}

/** Groups newest-first entries by local calendar day, keeping order. */
export function groupByDay(
  entries: readonly TimelineEntry[],
): { day: string; entries: TimelineEntry[] }[] {
  const groups: { day: string; entries: TimelineEntry[] }[] = [];
  for (const e of entries) {
    const day = new Date(e.occurredAtMs).toLocaleDateString(undefined, {
      weekday: "short",
      year: "numeric",
      month: "short",
      day: "2-digit",
    });
    const last = groups.at(-1);
    if (last && last.day === day) last.entries.push(e);
    else groups.push({ day, entries: [e] });
  }
  return groups;
}

export function bucketTotal(b: ActivityBucket): number {
  return (
    b.processStarted +
    b.processExited +
    b.connectionsOpened +
    b.listeningChanges +
    b.securityAlerts +
    b.startupChanges +
    b.deviceSessions
  );
}
