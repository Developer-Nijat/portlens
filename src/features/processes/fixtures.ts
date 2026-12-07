import type { ProcessInfo } from "../../types/generated/ProcessInfo";
import type { ProcessSnapshot } from "../../types/generated/ProcessSnapshot";

export function proc(pid: number, over: Partial<ProcessInfo> = {}): ProcessInfo {
  return {
    uid: `${pid}-1000`,
    pid,
    parentPid: 0,
    parentName: null,
    parentUid: null,
    parentState: "none",
    name: `p${pid}.exe`,
    status: "running",
    createdAtMs: 1000,
    executablePath: String.raw`C:\Apps\p` + `${pid}.exe`,
    cpuPercent: 1,
    cpuTimeMs: 10,
    workingSetBytes: 1024,
    privateBytes: 2048,
    threadCount: 4,
    handleCount: 50,
    sessionId: 1,
    firstSeenMs: 1000,
    ...over,
  };
}

export function snapshotOf(processes: ProcessInfo[]): ProcessSnapshot {
  return {
    summary: {
      collectedAtMs: 5000,
      total: processes.length,
      accessDenied: processes.filter((p) => p.status === "accessDenied").length,
      metadataUnavailable: processes.filter((p) => p.status === "metadataUnavailable").length,
      startedSinceLaunch: 0,
      exitedSinceLaunch: 0,
    },
    processes,
    recentEvents: [],
  };
}
