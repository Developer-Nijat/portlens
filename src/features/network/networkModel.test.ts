import { describe, expect, it } from "vitest";

import type { ConnectionInfo } from "../../types/generated/ConnectionInfo";
import {
  connectionsOf,
  endpoint,
  filterConnections,
  ownerLabel,
  portBindings,
} from "./networkModel";

export function conn(over: Partial<ConnectionInfo> = {}): ConnectionInfo {
  return {
    uid: over.uid ?? Math.random().toString(36),
    protocol: "tcp",
    localAddress: "10.0.0.2",
    localPort: 50000,
    localScope: "private",
    remoteAddress: "1.1.1.1",
    remotePort: 443,
    remoteScope: "public",
    state: "established",
    direction: "outbound",
    pid: 10,
    processName: "app.exe",
    processUid: "10-1",
    executablePath: null,
    firstSeenMs: 1,
    ...over,
  };
}

const rows = [
  conn({ uid: "a" }),
  conn({
    uid: "b",
    state: "listen",
    remoteAddress: null,
    remotePort: null,
    remoteScope: null,
    localAddress: "127.0.0.1",
    localScope: "loopback",
  }),
  conn({
    uid: "c",
    protocol: "udp6",
    state: "endpoint",
    remoteAddress: null,
    remotePort: null,
    remoteScope: null,
  }),
  conn({
    uid: "d",
    state: "timeWait",
    pid: 0,
    processName: null,
    processUid: null,
    remoteScope: "private",
  }),
];

const ids = (r: ConnectionInfo[]) => r.map((c) => c.uid);

describe("network model", () => {
  it("filters by protocol, state and remote scope", () => {
    const all = { protocol: "all", state: "all", scope: "all" } as const;
    expect(ids(filterConnections(rows, all))).toEqual(["a", "b", "c", "d"]);
    expect(ids(filterConnections(rows, { ...all, protocol: "udp" }))).toEqual(["c"]);
    expect(ids(filterConnections(rows, { ...all, state: "closing" }))).toEqual(["d"]);
    expect(ids(filterConnections(rows, { ...all, scope: "public" }))).toEqual(["a"]);
    expect(ids(filterConnections(rows, { ...all, scope: "loopback" }))).toEqual(["b"]);
  });

  it("formats endpoints and never names PID 0", () => {
    expect(endpoint("::1", 80)).toBe("[::1]:80");
    expect(endpoint("1.2.3.4", null)).toBe("1.2.3.4");
    expect(endpoint(null, 1)).toBe("-");
    expect(ownerLabel({ pid: 0, processName: "System Idle Process" })).toBe("No owner");
    expect(ownerLabel({ pid: 7, processName: null })).toBe("PID 7");
  });

  it("selects port bindings and per-process connections", () => {
    expect(ids(portBindings(rows))).toEqual(["b", "c"]);
    expect(ids(connectionsOf(rows, 10, "10-1"))).toEqual(["a", "b", "c"]);
    expect(ids(connectionsOf(rows, 10, "10-2"))).toEqual([]);
  });
});
