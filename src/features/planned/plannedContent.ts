import type { ViewId } from "../../app/navigation";

export interface PlannedContent {
  willShow: string[];
  sources: string[];
  limits: string[];
}

/** Honest description of modules that are not built yet: what they will do and their known limits. */
export const PLANNED_CONTENT: Partial<Record<ViewId, PlannedContent>> = {
  timeline: {
    willShow: [
      "Process starts and exits, new and closed connections, listening port changes",
      "Startup configuration changes and firewall changes made through PortLens",
      "Filtering by time, process, event type and severity",
    ],
    sources: ["Snapshot comparison (primary)", "ETW providers where available (incremental)"],
    limits: [
      "Some ETW kernel providers require administrator rights; snapshot monitoring keeps working without them.",
      "Events shorter than the refresh interval can be missed by snapshot monitoring.",
    ],
  },
  security: {
    willShow: [
      "Alerts from deterministic rules (SEC-001 to SEC-006) with evidence",
      "An explainable 0-100 risk score and suggested action per alert",
      "Your decision and the resolution status of each alert",
    ],
    sources: ["Process, network, startup and signature data collected by the other engines"],
    limits: [
      "Risk scores are heuristic prioritisation, not malware detection.",
      "Unsigned does not mean malicious, and signed does not mean safe.",
    ],
  },
  network: {
    willShow: [
      "TCP IPv4/IPv6 connections with state, and UDP IPv4/IPv6 endpoints",
      "Owning process (PID plus creation time), first seen, direction where it can be determined",
      "Search, sorting, filters, CSV export and pause/resume",
    ],
    sources: ["GetExtendedTcpTable", "GetExtendedUdpTable"],
    limits: [
      "UDP is connectionless: endpoints are shown without a remote peer or TCP state.",
      "No packet capture, payload inspection or TLS decryption.",
    ],
  },
  ports: {
    willShow: [
      "Listening TCP ports and bound UDP ports with the owning process",
      "Bind address, executable path and publisher",
      "Port history and a firewall rule wizard (with confirmation)",
    ],
    sources: ["GetExtendedTcpTable", "GetExtendedUdpTable", "Process engine metadata"],
    limits: [
      "A firewall rule filters traffic; it does not close the port, and the process can still listen.",
    ],
  },
  processes: {
    willShow: [
      "Running processes with PID, parent, executable path and creation time",
      "CPU (delta-based) and working-set memory",
      "Status: running, exited, access denied or metadata unavailable",
    ],
    sources: [
      "CreateToolhelp32Snapshot / Process32FirstW / Process32NextW",
      "OpenProcess, QueryFullProcessImageNameW, GetProcessTimes, GetProcessMemoryInfo",
    ],
    limits: [
      "Protected and other users' processes may deny access to a standard user; this is shown, not hidden.",
    ],
  },
  privacy: {
    willShow: [
      "Startup items from Run/RunOnce keys, Startup folders and selected Scheduled Tasks",
      "Camera and microphone usage metadata recorded by Windows",
      "Availability status for every source",
    ],
    sources: [
      "Registry (Run, RunOnce, CapabilityAccessManager ConsentStore)",
      "Startup folders",
      "Task Scheduler",
    ],
    limits: [
      "Windows has no public API for universal real-time camera/microphone monitoring. This view is best-effort and shows 'Limited visibility' when data is missing.",
    ],
  },
  firewall: {
    willShow: [
      "Firewall profile status and rules created by PortLens",
      "Block application, block remote IP and block local port, each with a confirmation dialog",
      "Enable, disable and remove PortLens-owned rules, verified by reading back from Windows",
    ],
    sources: ["INetFwPolicy2, INetFwRules, INetFwRule (Windows Defender Firewall COM API)"],
    limits: [
      "Changing rules requires administrator approval through a narrowly scoped helper.",
      "PortLens never modifies rules it did not create and never blocks automatically.",
    ],
  },
};
