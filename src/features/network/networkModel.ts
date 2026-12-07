/** Pure helpers for the Network Monitor and Port Manager (unit tested). */
import type { Tone } from "../../components/shared/Badge";
import type { AddressScope } from "../../types/generated/AddressScope";
import type { ConnectionInfo } from "../../types/generated/ConnectionInfo";
import type { ConnectionState } from "../../types/generated/ConnectionState";
import type { Direction } from "../../types/generated/Direction";
import type { Protocol } from "../../types/generated/Protocol";

export type ProtocolFilter = "all" | "tcp" | "udp";
export type StateFilter = "all" | "established" | "listening" | "closing" | "endpoint";
export type ScopeFilter = "all" | "public" | "private" | "loopback";

export const PROTOCOL_FILTERS: readonly { id: ProtocolFilter; label: string }[] = [
  { id: "all", label: "TCP and UDP" },
  { id: "tcp", label: "TCP only" },
  { id: "udp", label: "UDP only" },
];

export const STATE_FILTERS: readonly { id: StateFilter; label: string }[] = [
  { id: "all", label: "All states" },
  { id: "established", label: "Established" },
  { id: "listening", label: "Listening" },
  { id: "closing", label: "Closing (TIME_WAIT, CLOSE_WAIT...)" },
  { id: "endpoint", label: "UDP endpoints" },
];

export const SCOPE_FILTERS: readonly { id: ScopeFilter; label: string }[] = [
  { id: "all", label: "Any remote" },
  { id: "public", label: "Public remote" },
  { id: "private", label: "Private / LAN remote" },
  { id: "loopback", label: "Loopback" },
];

const CLOSING: ReadonlySet<ConnectionState> = new Set<ConnectionState>([
  "finWait1",
  "finWait2",
  "closeWait",
  "closing",
  "lastAck",
  "timeWait",
  "deleteTcb",
  "closed",
]);

export function isTcp(p: Protocol): boolean {
  return p === "tcp" || p === "tcp6";
}

export interface ConnectionFilters {
  protocol: ProtocolFilter;
  state: StateFilter;
  scope: ScopeFilter;
}

export function filterConnections(
  rows: readonly ConnectionInfo[],
  f: ConnectionFilters,
): ConnectionInfo[] {
  return rows.filter((c) => {
    if (f.protocol === "tcp" && !isTcp(c.protocol)) return false;
    if (f.protocol === "udp" && isTcp(c.protocol)) return false;
    if (f.state === "established" && c.state !== "established") return false;
    if (f.state === "listening" && c.state !== "listen") return false;
    if (f.state === "endpoint" && c.state !== "endpoint") return false;
    if (f.state === "closing" && !CLOSING.has(c.state)) return false;
    if (f.scope !== "all") {
      // Loopback also matches listeners bound to loopback; the other scopes need a peer.
      const scope = c.remoteScope ?? (f.scope === "loopback" ? c.localScope : null);
      if (scope !== f.scope) return false;
    }
    return true;
  });
}

const STATE_LABEL: Record<ConnectionState, string> = {
  closed: "CLOSED",
  listen: "LISTENING",
  synSent: "SYN_SENT",
  synReceived: "SYN_RECEIVED",
  established: "ESTABLISHED",
  finWait1: "FIN_WAIT_1",
  finWait2: "FIN_WAIT_2",
  closeWait: "CLOSE_WAIT",
  closing: "CLOSING",
  lastAck: "LAST_ACK",
  timeWait: "TIME_WAIT",
  deleteTcb: "DELETE_TCB",
  unknown: "UNKNOWN",
  endpoint: "UDP endpoint",
};

export function stateLabel(s: ConnectionState): string {
  return STATE_LABEL[s];
}

export function stateTone(s: ConnectionState): Tone {
  if (s === "established") return "success";
  if (s === "listen") return "primary";
  if (s === "endpoint") return "info";
  if (s === "synSent" || s === "synReceived") return "warning";
  return "neutral";
}

export const DIRECTION_LABEL: Record<Direction, string> = {
  inbound: "Inbound",
  outbound: "Outbound",
  listening: "Listening",
  unknown: "-",
};

export const SCOPE_LABEL: Record<AddressScope, string> = {
  unspecified: "All interfaces",
  loopback: "Loopback",
  private: "Private",
  linkLocal: "Link-local",
  multicast: "Multicast",
  public: "Public",
};

export const PROTOCOL_LABEL: Record<Protocol, string> = {
  tcp: "TCP",
  tcp6: "TCPv6",
  udp: "UDP",
  udp6: "UDPv6",
};

/** `1.2.3.4:443`, `[::1]:80`; `*` for wildcard ports. */
export function endpoint(address: string | null, port: number | null): string {
  if (address == null) return "-";
  const host = address.includes(":") ? `[${address}]` : address;
  return port == null ? host : `${host}:${port}`;
}

/** Owner label that never names PID 0 as a process. */
export function ownerLabel(c: Pick<ConnectionInfo, "pid" | "processName">): string {
  if (c.pid === 0) return "No owner";
  return c.processName ?? `PID ${c.pid}`;
}

/** Port Manager rows: TCP listeners and UDP endpoints. */
export function portBindings(rows: readonly ConnectionInfo[]): ConnectionInfo[] {
  return rows.filter((c) => c.state === "listen" || c.state === "endpoint");
}

/** Connections owned by one process instance. */
export function connectionsOf(
  rows: readonly ConnectionInfo[],
  pid: number,
  processUid: string,
): ConnectionInfo[] {
  return rows.filter(
    (c) => c.pid === pid && (c.processUid === null || c.processUid === processUid),
  );
}

export function portKey(c: Pick<ConnectionInfo, "protocol" | "localPort">): string {
  return `${c.protocol}:${c.localPort}`;
}
