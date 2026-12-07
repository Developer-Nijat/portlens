import { create } from "zustand";

import { type ViewId, DEFAULT_VIEW } from "../app/navigation";

/** A cross-view link: open a view with one item selected (e.g. a process from a port). */
export interface Focus {
  view: ViewId;
  /** Process uid, connection uid or "protocol:port", depending on the view. */
  key: string;
}

interface UiState {
  activeView: ViewId;
  focus: Focus | null;
  navigate: (view: ViewId) => void;
  /** Navigates and asks the target view to select `key`. */
  focusOn: (view: ViewId, key: string) => void;
  /** Returns and clears the pending focus for `view`. */
  takeFocus: (view: ViewId) => string | null;
}

export const useUiStore = create<UiState>((set, get) => ({
  activeView: DEFAULT_VIEW,
  focus: null,
  navigate: (view) => set({ activeView: view, focus: null }),
  focusOn: (view, key) => set({ activeView: view, focus: { view, key } }),
  takeFocus: (view) => {
    const f = get().focus;
    if (!f || f.view !== view) return null;
    set({ focus: null });
    return f.key;
  },
}));
