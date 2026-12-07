import { create } from "zustand";

import { STATUS_FILTERS, type StatusFilter } from "../features/security/securityModel";
import { commands, events } from "../lib/ipc";
import type { AlertDecision } from "../types/generated/AlertDecision";
import type { AppError } from "../types/generated/AppError";
import type { SecurityAlert } from "../types/generated/SecurityAlert";
import type { SecuritySummary } from "../types/generated/SecuritySummary";
import type { Severity } from "../types/generated/Severity";
import type { Suppression } from "../types/generated/Suppression";

const ALERT_LIMIT = 500;
const RECENT_LIMIT = 6;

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
