import type { Tone } from "../../components/shared/Badge";
import type { Availability } from "../../types/generated/Availability";
import type { Consent } from "../../types/generated/Consent";
import type { DeviceAppUsage } from "../../types/generated/DeviceAppUsage";
import type { StartupChangeKind } from "../../types/generated/StartupChangeKind";
import type { StartupItem } from "../../types/generated/StartupItem";
import type { StartupSource } from "../../types/generated/StartupSource";

export const SOURCE_LABEL: Record<StartupSource, string> = {
  registryRun: "Registry Run",
  registryRunOnce: "Registry RunOnce",
  startupFolder: "Startup folder",
  scheduledTask: "Scheduled task",
};

export const AVAILABILITY_LABEL: Record<Availability, string> = {
  available: "Read",
  notPresent: "Not present",
  accessDenied: "Access denied",
  failed: "Read failed",
};

export const AVAILABILITY_TONE: Record<Availability, Tone> = {
  available: "success",
  notPresent: "neutral",
  accessDenied: "warning",
  failed: "danger",
};

export const CHANGE_LABEL: Record<StartupChangeKind, string> = {
  added: "Added",
  removed: "Removed",
  modified: "Changed",
};

export const CHANGE_TONE: Record<StartupChangeKind, Tone> = {
  added: "warning",
  removed: "neutral",
  modified: "warning",
};

export function consentLabel(c: Consent | null): string {
  if (c === "allow") return "Allowed";
  if (c === "deny") return "Blocked";
  if (c === "other") return "Unrecognised value";
  return "Not recorded";
}

export function enabledLabel(e: boolean | null): string {
  if (e === null) return "Not recorded";
  return e ? "Enabled" : "Disabled";
}

export type SourceFilter = "all" | StartupSource;

export const SOURCE_FILTERS: readonly { id: SourceFilter; label: string }[] = [
  { id: "all", label: "All sources" },
  { id: "registryRun", label: SOURCE_LABEL.registryRun },
  { id: "registryRunOnce", label: SOURCE_LABEL.registryRunOnce },
  { id: "startupFolder", label: SOURCE_LABEL.startupFolder },
  { id: "scheduledTask", label: SOURCE_LABEL.scheduledTask },
];

export interface StartupFilters {
  source: SourceFilter;
  onlyNew: boolean;
  /** Hide tasks under \Microsoft\ (Windows' own maintenance tasks). */
  hideWindowsTasks: boolean;
}

export function isWindowsTask(i: StartupItem): boolean {
  return i.source === "scheduledTask" && i.location.toLowerCase().startsWith("\\microsoft\\");
}

export function filterStartup(items: readonly StartupItem[], f: StartupFilters): StartupItem[] {
  return items.filter(
    (i) =>
      (f.source === "all" || i.source === f.source) &&
      (!f.onlyNew || i.addedSinceBaseline) &&
      (!f.hideWindowsTasks || !isWindowsTask(i)),
  );
}

/** Apps currently using the device first, then most recently used. */
export function sortUsage(apps: readonly DeviceAppUsage[]): DeviceAppUsage[] {
  return [...apps].sort(
    (a, b) => Number(b.inUse) - Number(a.inUse) || (b.lastStartMs ?? 0) - (a.lastStartMs ?? 0),
  );
}
