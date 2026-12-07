import type { ViewId } from "../../app/navigation";

export interface PlannedContent {
  willShow: string[];
  sources: string[];
  limits: string[];
}

/** Honest description of modules that are not built yet: what they will do and their known limits. */
export const PLANNED_CONTENT: Partial<Record<ViewId, PlannedContent>> = {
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
};
