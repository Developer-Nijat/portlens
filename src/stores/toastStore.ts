import { create } from "zustand";

import type { ViewId } from "../app/navigation";
import type { Tone } from "../components/shared/Badge";

export interface Toast {
  id: number;
  tone: Tone;
  title: string;
  body?: string;
  /** Optional button that opens a view. */
  action?: { label: string; view: ViewId };
}

const MAX_TOASTS = 4;
const DEFAULT_MS = 8_000;

interface ToastState {
  toasts: Toast[];
  push: (t: Omit<Toast, "id">, durationMs?: number) => number;
  dismiss: (id: number) => void;
}

let nextId = 1;

/** In-app notifications, shown bottom-right. The newest four are kept. */
export const useToastStore = create<ToastState>((set, get) => ({
  toasts: [],
  push: (t, durationMs = DEFAULT_MS) => {
    const id = nextId++;
    set({ toasts: [...get().toasts, { ...t, id }].slice(-MAX_TOASTS) });
    if (durationMs > 0) window.setTimeout(() => get().dismiss(id), durationMs);
    return id;
  },
  dismiss: (id) => set({ toasts: get().toasts.filter((t) => t.id !== id) }),
}));
