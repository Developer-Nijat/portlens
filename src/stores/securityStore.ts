import { create } from "zustand";

import {
  STATUS_FILTERS,
  type StatusFilter,
  alertProgram,
  alertsToNotify,
} from "../features/security/securityModel";
import { commands, events, requestAttention } from "../lib/ipc";
import type { AlertDecision } from "../types/generated/AlertDecision";
import type { AppError } from "../types/generated/AppError";
import type { SecurityAlert } from "../types/generated/SecurityAlert";
import type { SecuritySummary } from "../types/generated/SecuritySummary";
import type { Severity } from "../types/generated/Severity";
import type { Suppression } from "../types/generated/Suppression";
import { useSettingsStore } from "./settingsStore";
import { useToastStore } from "./toastStore";

const ALERT_LIMIT = 500;
const RECENT_LIMIT = 6;
/** Alerts shown one by one; more than this are summarized in one notification. */
const NOTIFY_INDIVIDUALLY = 3;
const ALERT_TOAST_MS = 15_000;

/** Id of the newest alert already seen (notification baseline). */
let lastSeenAlertId: number | null = null;

function notifyNewAlerts(recent: SecurityAlert[]) {
  const { notify, lastSeenId } = alertsToNotify(recent, lastSeenAlertId);
  lastSeenAlertId = lastSeenId;
  if (notify.length === 0 || useSettingsStore.getState().saved?.notificationsEnabled !== true) {
    return;
  }
  const push = useToastStore.getState().push;
  const action = { label: "Open Security Center", view: "security" as const };
  for (const a of notify.slice(0, NOTIFY_INDIVIDUALLY)) {
    push(
      {
        tone: a.severity === "high" || a.severity === "critical" ? "danger" : "warning",
        title: `${a.rule}: ${a.title}`,
        body: `${alertProgram(a)}, ${a.severity}, risk ${a.riskScore}`,
        action,
      },
      ALERT_TOAST_MS,
    );
  }
  if (notify.length > NOTIFY_INDIVIDUALLY) {
    push(
      {
        tone: "warning",
        title: `${notify.length - NOTIFY_INDIVIDUALLY} more new alerts`,
        action,
      },
      ALERT_TOAST_MS,
    );
  }
  void requestAttention();
}

interface SecurityState {
  summary: SecuritySummary | null;
  /** Alerts matching the filters of the Security Center. */
  alerts: SecurityAlert[] | null;
  /** Newest active alerts, for the dashboard. */
  recent: SecurityAlert[] | null;
  suppressions: Suppression[];
  statusFilter: StatusFilter;
  minSeverity: Severity | null;
  error: AppError | null;
  /** Id of the alert a decision is being saved for. */
  saving: number | null;
  setFilters: (f: { statusFilter?: StatusFilter; minSeverity?: Severity | null }) => void;
  load: () => Promise<void>;
  decide: (decision: AlertDecision) => Promise<boolean>;
  removeSuppression: (id: number) => Promise<void>;
  startLive: () => Promise<() => void>;
}

export const useSecurityStore = create<SecurityState>((set, get) => ({
  summary: null,
  alerts: null,
  recent: null,
  suppressions: [],
  statusFilter: "active",
  minSeverity: null,
  error: null,
  saving: null,

  setFilters: (f) => {
    set(f);
    void get().load();
  },

  load: async () => {
    const { statusFilter, minSeverity } = get();
    const statuses = STATUS_FILTERS.find((s) => s.id === statusFilter)?.statuses ?? [];
    try {
      const [summary, alerts, recent, suppressions] = await Promise.all([
        commands.getSecuritySummary(),
        commands.listAlerts({ statuses, minSeverity, limit: ALERT_LIMIT }),
        commands.listAlerts({
          statuses: ["open", "acknowledged"],
          minSeverity: null,
          limit: RECENT_LIMIT,
        }),
        commands.listSuppressions(),
      ]);
      set({ summary, alerts, recent, suppressions, error: null });
      notifyNewAlerts(recent);
    } catch (e) {
      set({ error: e as AppError });
    }
  },

  decide: async (decision) => {
    set({ saving: decision.id });
    try {
      await commands.updateAlert(decision);
      set({ saving: null });
      await get().load();
      return true;
    } catch (e) {
      set({ error: e as AppError, saving: null });
      return false;
    }
  },

  removeSuppression: async (id) => {
    try {
      await commands.removeSuppression(id);
      await get().load();
    } catch (e) {
      set({ error: e as AppError });
    }
  },

  startLive: async () => {
    const off = await events.onSecurityUpdated(() => void get().load());
    await get().load();
    return off;
  },
}));
