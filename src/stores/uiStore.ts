import { create } from "zustand";

import { type ViewId, DEFAULT_VIEW } from "../app/navigation";

interface UiState {
  activeView: ViewId;
  navigate: (view: ViewId) => void;
}

export const useUiStore = create<UiState>((set) => ({
  activeView: DEFAULT_VIEW,
  navigate: (view) => set({ activeView: view }),
}));
