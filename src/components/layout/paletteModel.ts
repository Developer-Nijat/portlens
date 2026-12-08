import type { ViewDefinition, ViewId } from "../../app/navigation";
import type { ConnectionInfo } from "../../types/generated/ConnectionInfo";
import type { ProcessInfo } from "../../types/generated/ProcessInfo";

export type PaletteTarget =
  | { type: "view"; view: ViewId }
  | { type: "focus"; view: ViewId; key: string }
  | { type: "action"; id: "refreshFirewall" | "refreshStartup" | "cleanupNow" };

export interface PaletteItem {
  id: string;
  group: "Views" | "Actions" | "Processes" | "Ports";
  label: string;
  hint: string;
  target: PaletteTarget;
}

/** Most results shown; typing narrows the list. */
export const PALETTE_LIMIT = 40;

const ACTIONS: readonly PaletteItem[] = [
  {
    id: "a:fw",
    group: "Actions",
    label: "Read the firewall again",
    hint: "Firewall Manager",
    target: { type: "action", id: "refreshFirewall" },
  },
  {
    id: "a:startup",
    group: "Actions",
    label: "Scan startup items again",
    hint: "Privacy Monitor",
    target: { type: "action", id: "refreshStartup" },
  },
  {
    id: "a:cleanup",
    group: "Actions",
    label: "Apply history retention now",
    hint: "Settings, local storage",
    target: { type: "action", id: "cleanupNow" },
  },
];

export function buildPaletteItems(
  views: readonly ViewDefinition[],
  processes: readonly ProcessInfo[],
  connections: readonly ConnectionInfo[],
): PaletteItem[] {
  const items: PaletteItem[] = views.map((v, i) => ({
    id: `v:${v.id}`,
    group: "Views",
    label: v.label,
    hint: i < 9 ? `Ctrl+${i + 1}` : v.subtitle,
    target: { type: "view", view: v.id },
  }));
  items.push(...ACTIONS);
  for (const p of processes) {
    if (p.status === "exited") continue;
    items.push({
      id: `p:${p.uid}`,
      group: "Processes",
      label: p.name,
      hint: `PID ${p.pid}${p.executablePath ? `, ${p.executablePath}` : ""}`,
      target: { type: "focus", view: "processes", key: p.uid },
    });
  }
  const seen = new Set<string>();
  for (const c of connections) {
    if (c.state !== "listen" && c.state !== "endpoint") continue;
    const key = `${c.protocol}:${c.localPort}`;
    if (seen.has(key)) continue;
    seen.add(key);
    items.push({
      id: `o:${key}`,
      group: "Ports",
      label: `${c.protocol.toUpperCase()} ${c.localPort}`,
      hint: c.processName ?? `PID ${c.pid}`,
      target: { type: "focus", view: "ports", key },
    });
  }
  return items;
}

/**
 * Every whitespace-separated term must appear in the label or hint. Label prefix matches
 * rank first; otherwise the original order (views, actions, processes, ports) is kept.
 */
export function filterPalette(items: readonly PaletteItem[], query: string): PaletteItem[] {
  const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (terms.length === 0)
    return items.filter((i) => i.group !== "Processes" && i.group !== "Ports");
  const first = terms[0] ?? "";
  return items
    .map((item, index) => ({ item, index, text: `${item.label} ${item.hint}`.toLowerCase() }))
    .filter((x) => terms.every((t) => x.text.includes(t)))
    .sort((a, b) => {
      const ap = a.item.label.toLowerCase().startsWith(first) ? 0 : 1;
      const bp = b.item.label.toLowerCase().startsWith(first) ? 0 : 1;
      return ap - bp || a.index - b.index;
    })
    .slice(0, PALETTE_LIMIT)
    .map((x) => x.item);
}
