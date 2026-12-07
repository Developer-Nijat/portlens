import { describe, expect, it } from "vitest";

import { proc } from "./fixtures";
import { childrenOf, describeParent, filterByAccess, isLimited } from "./processModel";

describe("process model", () => {
  const rows = [
    proc(4, { status: "running" }),
    proc(8, { status: "accessDenied", executablePath: null }),
    proc(0, { status: "metadataUnavailable", createdAtMs: null }),
  ];

  it("treats denied and metadata-unavailable processes as limited", () => {
    expect(rows.map(isLimited)).toEqual([false, true, true]);
  });

  it("filters by access level", () => {
    expect(filterByAccess(rows, "all")).toHaveLength(3);
    expect(filterByAccess(rows, "full").map((p) => p.pid)).toEqual([4]);
    expect(filterByAccess(rows, "limited").map((p) => p.pid)).toEqual([8, 0]);
  });

  it("matches children by instance uid, not by PID alone", () => {
    const parent = proc(100);
    const child = proc(200, { parentPid: 100, parentUid: parent.uid, parentState: "running" });
    // Same parent PID but the old parent exited: not a child of the current PID 100.
    const orphan = proc(300, { parentPid: 100, parentUid: null, parentState: "reused" });
    expect(childrenOf([parent, child, orphan], parent).map((p) => p.pid)).toEqual([200]);
  });

  it("calls out PID reuse instead of naming the wrong parent", () => {
    const p = proc(300, { parentPid: 100, parentName: "new.exe", parentState: "reused" });
    expect(describeParent(p)).toContain("reused");
    expect(
      describeParent(proc(5, { parentPid: 1, parentName: "a.exe", parentState: "running" })),
    ).toBe("a.exe (PID 1)");
    expect(describeParent(proc(5, { parentPid: 9, parentState: "exited" }))).toBe("PID 9 (exited)");
  });
});
