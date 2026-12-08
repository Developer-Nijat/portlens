/**
 * The only module allowed to talk to the Rust backend (enforced by ESLint).
 * Every command and event is typed with the DTOs generated from Rust (src/types/generated).
 */
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { UserAttentionType, getCurrentWindow } from "@tauri-apps/api/window";

import type { ActivityBucket } from "../types/generated/ActivityBucket";
import type { AlertDecision } from "../types/generated/AlertDecision";
import type { AlertQuery } from "../types/generated/AlertQuery";
import type { AppError } from "../types/generated/AppError";
import type { AppSettings } from "../types/generated/AppSettings";
import type { AppStatus } from "../types/generated/AppStatus";
import type { BlockRequest } from "../types/generated/BlockRequest";
import type { ConnectionExplanation } from "../types/generated/ConnectionExplanation";
import type { DeviceSnapshot } from "../types/generated/DeviceSnapshot";
import type { ErrorCode } from "../types/generated/ErrorCode";
import type { EventSources } from "../types/generated/EventSources";
import type { ExecutableInfo } from "../types/generated/ExecutableInfo";
import type { ExportRequest } from "../types/generated/ExportRequest";
import type { ExportResult } from "../types/generated/ExportResult";
import type { FirewallActionRecord } from "../types/generated/FirewallActionRecord";
import type { FirewallChangeResult } from "../types/generated/FirewallChangeResult";
import type { FirewallSnapshot } from "../types/generated/FirewallSnapshot";
import type { NetworkSnapshot } from "../types/generated/NetworkSnapshot";
import type { NetworkSummary } from "../types/generated/NetworkSummary";
import type { PortHistoryEntry } from "../types/generated/PortHistoryEntry";
import type { Protocol } from "../types/generated/Protocol";
import type { ProcessDetails } from "../types/generated/ProcessDetails";
import type { ProcessSnapshot } from "../types/generated/ProcessSnapshot";
import type { ProcessSummary } from "../types/generated/ProcessSummary";
import type { RulePreview } from "../types/generated/RulePreview";
import type { SecurityAlert } from "../types/generated/SecurityAlert";
import type { SecuritySummary } from "../types/generated/SecuritySummary";
import type { StartupInventory } from "../types/generated/StartupInventory";
import type { StorageInfo } from "../types/generated/StorageInfo";
import type { Suppression } from "../types/generated/Suppression";
import type { SystemInfo } from "../types/generated/SystemInfo";
import type { SystemMetrics } from "../types/generated/SystemMetrics";
import type { TimelineEntry } from "../types/generated/TimelineEntry";
import type { TimelineQuery } from "../types/generated/TimelineQuery";

export const EVENTS = {
  systemMetrics: "portlens://system-metrics",
  systemMetricsError: "portlens://system-metrics-error",
  processesUpdated: "portlens://processes-updated",
  processesError: "portlens://processes-error",
  networkUpdated: "portlens://network-updated",
  networkError: "portlens://network-error",
  intelUpdated: "portlens://intel-updated",
  startupUpdated: "portlens://startup-updated",
  devicesUpdated: "portlens://devices-updated",
  securityUpdated: "portlens://security-updated",
  firewallUpdated: "portlens://firewall-updated",
  settingsChanged: "portlens://settings-changed",
  navigate: "portlens://navigate",
} as const;

const KNOWN_CODES: ReadonlySet<string> = new Set<ErrorCode>([
  "PL-NET-001",
  "PL-NET-002",
  "PL-PROC-001",
  "PL-PROC-002",
  "PL-PRIV-001",
  "PL-FW-001",
  "PL-FW-002",
  "PL-DB-001",
  "PL-DB-002",
  "PL-ETW-001",
  "PL-SYS-001",
  "PL-SYS-002",
  "PL-VAL-001",
  "PL-APP-001",
]);

export function isAppError(value: unknown): value is AppError {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  return typeof v.code === "string" && KNOWN_CODES.has(v.code) && typeof v.message === "string";
}

/** Normalizes anything thrown by `invoke` (or the runtime) into an `AppError`. */
export function toAppError(value: unknown): AppError {
  if (isAppError(value)) return value;
  const detail = value instanceof Error ? value.message : typeof value === "string" ? value : "";
  const err: AppError = { code: "PL-APP-001", message: "Unexpected error" };
  return detail ? { ...err, detail } : err;
}

/** True inside the PortLens desktop shell; false in a plain browser (e.g. `npm run dev`). */
export function isDesktopRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

const NOT_DESKTOP: AppError = {
  code: "PL-SYS-001",
  message: "This view needs the PortLens desktop app",
  detail: "The UI is running in a plain browser, where Windows data is not available.",
};

async function call<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  if (!isDesktopRuntime()) throw NOT_DESKTOP;
  try {
    return await invoke<T>(command, args);
  } catch (e) {
    throw toAppError(e);
  }
}

export const commands = {
  getAppStatus: () => call<AppStatus>("get_app_status"),
  /**
   * Keeps the damaged database file aside and restarts PortLens with a new database.
   * Only accepted when `AppStatus.databaseRecoverable` is true; ask the user first.
   */
  recoverDatabase: () => call<string>("recover_database"),
  getSystemInfo: () => call<SystemInfo>("get_system_info"),
  getSystemMetrics: () => call<SystemMetrics>("get_system_metrics"),
  getSettings: () => call<AppSettings>("get_settings"),
  updateSettings: (settings: AppSettings) => call<AppSettings>("update_settings", { settings }),
  /** `null` until the first background snapshot has completed. */
  getProcessSnapshot: () => call<ProcessSnapshot | null>("get_process_snapshot"),
  /** `createdAtMs` binds the request to one process instance (PID reuse returns PL-PROC-002). */
  getProcessDetails: (pid: number, createdAtMs: number | null) =>
    call<ProcessDetails>("get_process_details", { pid, createdAtMs }),
  /** `null` until the first background snapshot has completed. */
  getNetworkSnapshot: () => call<NetworkSnapshot | null>("get_network_snapshot"),
  /** Cached hash/signature results of every executable checked so far. */
  getExecutableInfos: () => call<ExecutableInfo[]>("get_executable_infos"),
  /** Hash/signature of a running process instance's executable (checked now if needed). */
  getProcessExecutable: (pid: number, createdAtMs: number | null) =>
    call<ExecutableInfo>("get_process_executable", { pid, createdAtMs }),
  getPortHistory: (protocol: Protocol, port: number) =>
    call<PortHistoryEntry[]>("get_port_history", { protocol, port }),
  /** One page of stored activity, newest first. */
  getTimeline: (query: TimelineQuery) => call<TimelineEntry[]>("get_timeline", { query }),
  /** Hourly event counts for the last `hours` hours, oldest first. */
  getActivityStats: (hours: number) => call<ActivityBucket[]>("get_activity_stats", { hours }),
  /** Event source in use, ETW probe result and retention state. */
  getEventSources: () => call<EventSources>("get_event_sources"),
  /** `null` until the first startup scan has completed. */
  getStartupInventory: () => call<StartupInventory | null>("get_startup_inventory"),
  /** Reads the startup locations now (read-only). */
  refreshStartupInventory: () => call<StartupInventory>("refresh_startup_inventory"),
  /** `null` until camera/microphone metadata was read once. */
  getDeviceUsage: () => call<DeviceSnapshot | null>("get_device_usage"),
  /** Counts of open and acknowledged alerts by severity. */
  getSecuritySummary: () => call<SecuritySummary>("get_security_summary"),
  listAlerts: (query: AlertQuery) => call<SecurityAlert[]>("list_alerts", { query }),
  /** Records a decision on an alert; changes nothing on the system. */
  updateAlert: (decision: AlertDecision) => call<SecurityAlert>("update_alert", { decision }),
  listSuppressions: () => call<Suppression[]>("list_suppressions"),
  removeSuppression: (id: number) => call<null>("remove_suppression", { id }),
  /** Plain-language facts about an open connection, by its uid. */
  explainConnection: (uid: string) => call<ConnectionExplanation>("explain_connection", { uid }),
  /** `null` until the firewall was read once. */
  getFirewallSnapshot: () => call<FirewallSnapshot | null>("get_firewall_snapshot"),
  refreshFirewall: () => call<FirewallSnapshot>("refresh_firewall"),
  /** Builds the exact rule for confirmation; changes nothing. */
  previewBlockRule: (request: BlockRequest) => call<RulePreview>("preview_block_rule", { request }),
  /** Creates a previewed rule by name; Windows asks for administrator approval. */
  applyBlockRule: (name: string) => call<FirewallChangeResult>("apply_block_rule", { name }),
  setFirewallRuleEnabled: (name: string, enabled: boolean) =>
    call<FirewallChangeResult>("set_firewall_rule_enabled", { name, enabled }),
  removeFirewallRule: (name: string) =>
    call<FirewallChangeResult>("remove_firewall_rule", { name }),
  listFirewallActions: () => call<FirewallActionRecord[]>("list_firewall_actions"),
  /** Row counts per table and the last retention run. */
  getStorageInfo: () => call<StorageInfo>("get_storage_info"),
  /** Deletes history older than the retention setting now. */
  runRetentionNow: () => call<StorageInfo>("run_retention_now"),
  /** Writes rows as CSV to the Downloads folder; the file name is chosen by the backend. */
  exportCsv: (request: ExportRequest) => call<ExportResult>("export_csv", { request }),
};

/** Flashes the taskbar button when the window is not in front (new alerts). */
export async function requestAttention(): Promise<void> {
  if (!isDesktopRuntime() || document.hasFocus()) return;
  try {
    await getCurrentWindow().requestUserAttention(UserAttentionType.Informational);
  } catch {
    // Not essential: the in-app notification is still shown.
  }
}

async function on<T>(event: string, handler: (payload: T) => void): Promise<UnlistenFn> {
  if (!isDesktopRuntime()) return () => {};
  return listen<T>(event, (e) => handler(e.payload));
}

export const events = {
  onSystemMetrics: (h: (m: SystemMetrics) => void) => on(EVENTS.systemMetrics, h),
  onSystemMetricsError: (h: (e: AppError) => void) => on(EVENTS.systemMetricsError, h),
  onSettingsChanged: (h: (s: AppSettings) => void) => on(EVENTS.settingsChanged, h),
  onProcessesUpdated: (h: (s: ProcessSummary) => void) => on(EVENTS.processesUpdated, h),
  onProcessesError: (h: (e: AppError) => void) => on(EVENTS.processesError, h),
  onNetworkUpdated: (h: (s: NetworkSummary) => void) => on(EVENTS.networkUpdated, h),
  onNetworkError: (h: (e: AppError) => void) => on(EVENTS.networkError, h),
  onIntelUpdated: (h: (count: number) => void) => on(EVENTS.intelUpdated, h),
  onStartupUpdated: (h: (changes: number) => void) => on(EVENTS.startupUpdated, h),
  onDevicesUpdated: (h: (s: DeviceSnapshot) => void) => on(EVENTS.devicesUpdated, h),
  onSecurityUpdated: (h: (created: number) => void) => on(EVENTS.securityUpdated, h),
  onFirewallUpdated: (h: (n: number) => void) => on(EVENTS.firewallUpdated, h),
  /** The notification-area menu asks to open a view. */
  onNavigate: (h: (view: string) => void) => on(EVENTS.navigate, h),
};
