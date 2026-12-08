import {
  BrickWall,
  Cable,
  Cpu,
  Eye,
  History,
  LayoutDashboard,
  Network,
  Settings,
  ShieldAlert,
  type LucideIcon,
} from "lucide-react";

export type ViewId =
  | "dashboard"
  | "timeline"
  | "security"
  | "network"
  | "ports"
  | "processes"
  | "privacy"
  | "firewall"
  | "settings";

export interface ViewDefinition {
  id: ViewId;
  label: string;
  group: "OVERVIEW" | "MONITORING" | "CONTROL";
  icon: LucideIcon;
  /** Phase that delivers the view's real data. Views with phase > CURRENT_PHASE show a planned state. */
  phase: number;
  subtitle: string;
}

/** The implementation phase this build delivers (see docs/ROADMAP.md). */
export const CURRENT_PHASE = 10;

export const VIEWS: readonly ViewDefinition[] = [
  {
    id: "dashboard",
    label: "Dashboard",
    group: "OVERVIEW",
    icon: LayoutDashboard,
    phase: 1,
    subtitle: "System overview and live resource usage",
  },
  {
    id: "timeline",
    label: "Activity Timeline",
    group: "OVERVIEW",
    icon: History,
    phase: 5,
    subtitle: "Chronological local event history",
  },
  {
    id: "security",
    label: "Security Center",
    group: "OVERVIEW",
    icon: ShieldAlert,
    phase: 7,
    subtitle: "Rule-based detections with evidence and explainable risk",
  },
  {
    id: "network",
    label: "Network Monitor",
    group: "MONITORING",
    icon: Network,
    phase: 3,
    subtitle: "TCP connections and UDP endpoints, IPv4 and IPv6",
  },
  {
    id: "ports",
    label: "Port Manager",
    group: "MONITORING",
    icon: Cable,
    phase: 3,
    subtitle: "Listening ports and the processes that own them",
  },
  {
    id: "processes",
    label: "Processes",
    group: "MONITORING",
    icon: Cpu,
    phase: 2,
    subtitle: "Process inventory, identity, resources and signatures",
  },
  {
    id: "privacy",
    label: "Privacy Monitor",
    group: "MONITORING",
    icon: Eye,
    phase: 6,
    subtitle: "Startup items and camera/microphone metadata",
  },
  {
    id: "firewall",
    label: "Firewall Manager",
    group: "CONTROL",
    icon: BrickWall,
    phase: 8,
    subtitle: "User-approved Windows Defender Firewall rules",
  },
  {
    id: "settings",
    label: "Settings",
    group: "CONTROL",
    icon: Settings,
    phase: 1,
    subtitle: "Monitoring, retention, privacy and storage",
  },
];

export const DEFAULT_VIEW: ViewId = "dashboard";

export const NAV_GROUPS = ["OVERVIEW", "MONITORING", "CONTROL"] as const;

export function getView(id: ViewId): ViewDefinition {
  const v = VIEWS.find((x) => x.id === id);
  if (!v) throw new Error(`Unknown view ${id}`);
  return v;
}

export function isPlanned(v: ViewDefinition): boolean {
  return v.phase > CURRENT_PHASE;
}
