import { create } from "zustand";

import { commands, events } from "../lib/ipc";
import type { AppError } from "../types/generated/AppError";
import type { BlockRequest } from "../types/generated/BlockRequest";
import type { FirewallActionRecord } from "../types/generated/FirewallActionRecord";
import type { FirewallChangeResult } from "../types/generated/FirewallChangeResult";
import type { FirewallRule } from "../types/generated/FirewallRule";
import type { FirewallSnapshot } from "../types/generated/FirewallSnapshot";
import type { RulePreview } from "../types/generated/RulePreview";

/** A change to an existing PortLens rule, waiting for the user's confirmation. */
export interface PendingChange {
  kind: "enable" | "disable" | "remove";
  rule: FirewallRule;
}

interface FirewallState {
  snapshot: FirewallSnapshot | null;
  actions: FirewallActionRecord[];
  error: AppError | null;
  /** New-rule confirmation dialog: the exact rule Windows will receive. */
  preview: RulePreview | null;
  previewError: AppError | null;
  /** Existing-rule confirmation dialog. */
  pendingChange: PendingChange | null;
  /** A change is running (administrator prompt, then read-back). */
  busy: boolean;
  lastResult: FirewallChangeResult | null;
  lastError: AppError | null;
  load: () => Promise<void>;
  refresh: () => Promise<void>;
  /** Opens the confirmation dialog for a new block rule (nothing is changed yet). */
  requestBlock: (request: BlockRequest) => Promise<void>;
  confirmBlock: () => Promise<void>;
  requestChange: (change: PendingChange) => void;
  confirmChange: () => Promise<void>;
  cancel: () => void;
  dismissResult: () => void;
  startLive: () => Promise<() => void>;
}

export const useFirewallStore = create<FirewallState>((set, get) => {
  const run = async (op: () => Promise<FirewallChangeResult>) => {
    set({ busy: true, lastResult: null, lastError: null });
    try {
      const result = await op();
      set({ busy: false, preview: null, pendingChange: null, lastResult: result });
    } catch (e) {
      set({ busy: false, preview: null, pendingChange: null, lastError: e as AppError });
    }
    await get().load();
  };

  return {
    snapshot: null,
    actions: [],
    error: null,
    preview: null,
    previewError: null,
    pendingChange: null,
    busy: false,
    lastResult: null,
    lastError: null,

    load: async () => {
      try {
        const [snapshot, actions] = await Promise.all([
          commands.getFirewallSnapshot(),
          commands.listFirewallActions(),
        ]);
        set({ ...(snapshot ? { snapshot } : {}), actions, error: null });
      } catch (e) {
        set({ error: e as AppError });
      }
    },

    refresh: async () => {
      try {
        set({ snapshot: await commands.refreshFirewall(), error: null });
      } catch (e) {
        set({ error: e as AppError });
      }
    },

    requestBlock: async (request) => {
      set({ previewError: null, preview: null, pendingChange: null });
      try {
        set({ preview: await commands.previewBlockRule(request) });
      } catch (e) {
        set({ previewError: e as AppError });
      }
    },

    confirmBlock: async () => {
      const p = get().preview;
      if (!p) return;
      await run(() => commands.applyBlockRule(p.spec.name));
    },

    requestChange: (change) => set({ pendingChange: change, preview: null, previewError: null }),

    confirmChange: async () => {
      const c = get().pendingChange;
      if (!c) return;
      const name = c.rule.name;
      await run(() =>
        c.kind === "remove"
          ? commands.removeFirewallRule(name)
          : commands.setFirewallRuleEnabled(name, c.kind === "enable"),
      );
    },

    cancel: () => set({ preview: null, previewError: null, pendingChange: null }),
    dismissResult: () => set({ lastResult: null, lastError: null }),

    startLive: async () => {
      const off = await events.onFirewallUpdated(() => void get().load());
      await get().load();
      return off;
    },
  };
});
