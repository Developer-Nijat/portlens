import { describe, expect, it } from "vitest";

import { exportColumns, type Column } from "../components/shared/DataTable";
import { cellText, isoTime, toExportRows } from "./exportTable";

interface Row {
  name: string;
  pid: number;
  at: number | null;
}

describe("exportTable", () => {
  it("formats cells without quoting (Rust quotes and neutralizes)", () => {
    expect(cellText(null)).toBe("");
    expect(cellText(undefined)).toBe("");
    expect(cellText(true)).toBe("yes");
    expect(cellText(42)).toBe("42");
    expect(cellText("=x")).toBe("=x");
    expect(isoTime(0)).toBe("1970-01-01T00:00:00.000Z");
    expect(isoTime(null)).toBe("");
  });

  it("exports sortable or explicitly exported columns with a header", () => {
    const columns: Column<Row>[] = [
      { id: "name", header: "Name", sortValue: (r) => r.name },
      { id: "pid", header: "PID", sortValue: (r) => r.pid },
      { id: "at", header: "Started", sortValue: (r) => r.at, exportValue: (r) => isoTime(r.at) },
      { id: "actions", header: "", render: () => null },
      { id: "icon", header: "Icon", render: () => null },
    ];
    const cols = exportColumns(columns);
    expect(cols.map((c) => c.header)).toEqual(["Name", "PID", "Started"]);
    expect(toExportRows(cols, [{ name: "a.exe", pid: 4, at: null }])).toEqual({
      columns: ["Name", "PID", "Started"],
      rows: [["a.exe", "4", ""]],
    });
  });
});
