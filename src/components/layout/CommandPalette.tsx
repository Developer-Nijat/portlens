import { Search } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";

import { VIEWS } from "../../app/navigation";
import { useFirewallStore } from "../../stores/firewallStore";
import { useNetworkStore } from "../../stores/networkStore";
import { usePrivacyStore } from "../../stores/privacyStore";
import { useProcessStore } from "../../stores/processStore";
import { useStorageStore } from "../../stores/storageStore";
import { useUiStore } from "../../stores/uiStore";
import { type PaletteItem, buildPaletteItems, filterPalette } from "./paletteModel";

function run(item: PaletteItem) {
  const ui = useUiStore.getState();
  const t = item.target;
  if (t.type === "view") ui.navigate(t.view);
  else if (t.type === "focus") ui.focusOn(t.view, t.key);
  else if (t.id === "refreshFirewall") {
    ui.navigate("firewall");
    void useFirewallStore.getState().refresh();
  } else if (t.id === "refreshStartup") {
    ui.navigate("privacy");
    void usePrivacyStore.getState().rescan();
  } else {
    ui.navigate("settings");
    void useStorageStore.getState().cleanupNow();
  }
}

function Palette({ onClose }: { onClose: () => void }) {
  const processes = useProcessStore((s) => s.snapshot?.processes);
  const connections = useNetworkStore((s) => s.snapshot?.connections);
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  // Fresh lists for searching processes and ports, even if their views were never opened.
  useEffect(() => {
    inputRef.current?.focus();
    void useProcessStore.getState().refresh();
    void useNetworkStore.getState().refresh();
  }, []);

  const items = useMemo(
    () => buildPaletteItems(VIEWS, processes ?? [], connections ?? []),
    [processes, connections],
  );
  const results = useMemo(() => filterPalette(items, query), [items, query]);
  const current = Math.min(active, Math.max(results.length - 1, 0));

  const choose = (item: PaletteItem | undefined) => {
    if (!item) return;
    onClose();
    run(item);
  };

  return (
    <div
      className="dialog-backdrop palette-backdrop"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="dialog palette" role="dialog" aria-modal="true" aria-label="Command palette">
        <label className="search palette__search">
          <Search size={15} aria-hidden />
          <input
            ref={inputRef}
            className="input"
            type="search"
            placeholder="Go to a view, run an action, find a process or port"
            aria-label="Search commands"
            aria-controls="palette-results"
            aria-activedescendant={results[current] ? `palette-${current}` : undefined}
            maxLength={200}
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActive(0);
            }}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setActive(Math.min(current + 1, results.length - 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActive(Math.max(current - 1, 0));
              } else if (e.key === "Enter") {
                e.preventDefault();
                choose(results[current]);
              } else if (e.key === "Escape") {
                e.preventDefault();
                onClose();
              }
            }}
          />
        </label>
        <ul className="palette__list" id="palette-results" role="listbox">
          {results.map((item, i) => (
            <li
              key={item.id}
              id={`palette-${i}`}
              role="option"
              aria-selected={i === current}
              className="palette__item"
              onMouseEnter={() => setActive(i)}
              onMouseDown={(e) => {
                e.preventDefault();
                choose(item);
              }}
            >
              <span className="palette__group">{item.group}</span>
              <span className="palette__label">{item.label}</span>
              <span className="palette__hint">{item.hint}</span>
            </li>
          ))}
          {results.length === 0 && <li className="palette__empty">No matches</li>}
        </ul>
        <div className="palette__foot">
          Enter to open, arrows to move, Esc to close. Type a name to search running processes and
          listening ports.
        </div>
      </div>
    </div>
  );
}

/** Ctrl+K (or Ctrl+P) opens a searchable list of views, actions, processes and ports. */
export function CommandPalette() {
  const open = useUiStore((s) => s.paletteOpen);
  const setOpen = useUiStore((s) => s.setPaletteOpen);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.ctrlKey && !e.altKey && !e.shiftKey && (e.key === "k" || e.key === "p")) {
        e.preventDefault();
        setOpen(!useUiStore.getState().paletteOpen);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [setOpen]);

  return open ? <Palette onClose={() => setOpen(false)} /> : null;
}
