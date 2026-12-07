import { describe, expect, it } from "vitest";

import { commands, isAppError, isDesktopRuntime, toAppError } from "./ipc";

describe("toAppError", () => {
  it("passes typed backend errors through unchanged", () => {
    const err = { code: "PL-DB-001", message: "The local database is unavailable", detail: "x" };
    expect(isAppError(err)).toBe(true);
    expect(toAppError(err)).toBe(err);
  });

  it("rejects objects with unknown codes", () => {
    expect(isAppError({ code: "PL-NOPE-9", message: "m" })).toBe(false);
  });

  it("wraps strings and Errors as PL-APP-001 with the original text as detail", () => {
    expect(toAppError("boom")).toEqual({
      code: "PL-APP-001",
      message: "Unexpected error",
      detail: "boom",
    });
    expect(toAppError(new Error("bad"))).toMatchObject({ code: "PL-APP-001", detail: "bad" });
    expect(toAppError(undefined)).toEqual({ code: "PL-APP-001", message: "Unexpected error" });
  });
});

describe("outside the desktop runtime", () => {
  it("reports an explicit unsupported state instead of returning data", async () => {
    expect(isDesktopRuntime()).toBe(false);
    await expect(commands.getSystemInfo()).rejects.toMatchObject({ code: "PL-SYS-001" });
  });
});
