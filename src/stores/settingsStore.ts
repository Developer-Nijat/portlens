import { create } from "zustand";

import { commands } from "../lib/ipc";
import type { AppError } from "../types/generated/AppError";
import type { AppSettings } from "../types/generated/AppSettings";

/** Mirrors the ranges enforced in Rust (`portlens_core::settings`). Rust remains the authority. */
export const SETTINGS_LIMITS = {
  networkRefreshSecs: { min: 1, max: 5 },
  processRefreshSecs: { min: 2, max: 5 },
  metricsRefreshSecs: { min: 1, max: 10 },
  retentionDays: { min: 1, max: 365 },
} as const;

export type NumericSettingKey = keyof typeof SETTINGS_LIMITS;

export function validateSettings(s: AppSettings): Partial<Record<NumericSettingKey, string>> {
  const errors: Partial<Record<NumericSettingKey, string>> = {};
  for (const key of Object.keys(SETTINGS_LIMITS) as NumericSettingKey[]) {
    const { min, max } = SETTINGS_LIMITS[key];
    const v = s[key];
    if (!Number.isInteger(v) || v < min || v > max) {
      errors[key] = `Must be a whole number between ${min} and ${max}`;
    }
  }
  return errors;
}

interface SettingsState {
  saved: AppSettings | null;
  loadError: AppError | null;
  saveError: AppError | null;
  saving: boolean;
  load: () => Promise<void>;
  save: (s: AppSettings) => Promise<boolean>;
  applyExternal: (s: AppSettings) => void;
}

export const useSettingsStore = create<SettingsState>((set) => ({
  saved: null,
  loadError: null,
  saveError: null,
  saving: false,

  load: async () => {
    try {
      set({ saved: await commands.getSettings(), loadError: null });
    } catch (e) {
      set({ loadError: e as AppError });
    }
  },

  save: async (s) => {
    set({ saving: true, saveError: null });
    try {
      const saved = await commands.updateSettings(s);
      set({ saved, saving: false });
      return true;
    } catch (e) {
      set({ saveError: e as AppError, saving: false });
      return false;
    }
  },

  applyExternal: (s) => set({ saved: s }),
}));
