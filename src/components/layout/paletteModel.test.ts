import { describe, expect, it } from "vitest";

import { VIEWS } from "../../app/navigation";
import type { ConnectionInfo } from "../../types/generated/ConnectionInfo";
import type { ProcessInfo } from "../../types/generated/ProcessInfo";
import { buildPaletteItems, filterPalette } from "./paletteModel";

const proc = (over: Partial<ProcessInfo>) =>
  ({
    uid: "u1",
    pid: 10,
    name: "python.exe",
    status: "running",
    executablePath: "C:\\Python\\python.exe",
    ...over,
  }) as ProcessInfo;

const conn = (over: Partial<ConnectionInfo>) =>
  ({
    uid: "c1",
    protocol: "tcp",
    localPort: 8080,
    state: "listen",
    pid: 10,
    processName: "python.exe",
    ...over,
  }) as ConnectionInfo;

describe("paletteModel", () => {
  const items = buildPaletteItems(
    VIEWS,
    [proc({}), proc({ uid: "u2", name: "gone.exe", status: "exited" })],
    [
      conn({}),
      conn({ uid: "c2" }),
      conn({ uid: "c3", state: "established", localPort: 50000 }),
      conn({ uid: "c4", protocol: "udp", localPort: 53, state: "endpoint" }),
    ],
  );

  it("lists views and actions when nothing is typed", () => {
    const empty = filterPalette(items, "");
    expect(empty.every((i) => i.group === "Views" || i.group === "Actions")).toBe(true);
    expect(empty[0]?.label).toBe("Dashboard");
    expect(empty[0]?.hint).toBe("Ctrl+1");
  });

  it("finds running processes and listening ports, once each", () => {
    expect(items.filter((i) => i.group === "Processes").map((i) => i.label)).toEqual([
      "python.exe",
    ]);
    expect(items.filter((i) => i.group === "Ports").map((i) => i.label)).toEqual([
      "TCP 8080",
      "UDP 53",
    ]);
    const hits = filterPalette(items, "python");
    expect(hits[0]?.target).toEqual({ type: "focus", view: "processes", key: "u1" });
    expect(filterPalette(items, "8080")[0]?.target).toEqual({
      type: "focus",
      view: "ports",
      key: "tcp:8080",
    });
  });

  it("requires every term and ranks label prefixes first", () => {
    expect(filterPalette(items, "fire man").map((i) => i.label)).toEqual([
      "Firewall Manager",
      "Read the firewall again",
    ]);
    const fw = filterPalette(items, "firewall");
    expect(fw[0]?.label).toBe("Firewall Manager");
    expect(filterPalette(items, "zzz")).toEqual([]);
  });
});
