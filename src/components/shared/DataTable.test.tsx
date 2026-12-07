import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { DataTable, filterRows, sortRows, type Column } from "./DataTable";

interface Row {
  name: string;
  port: number | null;
}

const rows: Row[] = [
  { name: "node.exe", port: 3000 },
  { name: "mongod.exe", port: 27017 },
  { name: "chrome.exe", port: null },
  { name: "System", port: 445 },
];

const columns: Column<Row>[] = [
  { id: "name", header: "Process", sortValue: (r) => r.name },
  { id: "port", header: "Port", sortValue: (r) => r.port },
];

describe("sortRows", () => {
  it("sorts numbers numerically and keeps nulls last in both directions", () => {
    const asc = sortRows(rows, columns, { columnId: "port", direction: "asc" }).map((r) => r.port);
    expect(asc).toEqual([445, 3000, 27017, null]);
    const desc = sortRows(rows, columns, { columnId: "port", direction: "desc" }).map(
      (r) => r.port,
    );
    expect(desc).toEqual([27017, 3000, 445, null]);
  });

  it("returns a copy in original order without a sort", () => {
    const out = sortRows(rows, columns, null);
    expect(out).toEqual(rows);
    expect(out).not.toBe(rows);
  });
});

describe("filterRows", () => {
  it("matches every term case-insensitively across columns", () => {
    expect(filterRows(rows, columns, "NODE").map((r) => r.name)).toEqual(["node.exe"]);
    expect(filterRows(rows, columns, "exe 270").map((r) => r.name)).toEqual(["mongod.exe"]);
    expect(filterRows(rows, columns, "   ")).toHaveLength(4);
  });
});

describe("<DataTable>", () => {
  it("toggles sort direction from the header and exposes aria-sort", () => {
    render(<DataTable ariaLabel="Ports" columns={columns} rows={rows} rowKey={(r) => r.name} />);
    const header = screen.getByRole("button", { name: /Port/ });
    fireEvent.click(header);
    expect(header.closest("th")?.getAttribute("aria-sort")).toBe("ascending");
    const firstCell = () => {
      const row = screen.getAllByRole("row")[1];
      return row ? within(row).getAllByRole("cell")[1]?.textContent : undefined;
    };
    expect(firstCell()).toBe("445");
    fireEvent.click(header);
    expect(header.closest("th")?.getAttribute("aria-sort")).toBe("descending");
    expect(firstCell()).toBe("27017");
  });

  it("shows the empty message when the filter matches nothing", () => {
    render(
      <DataTable
        ariaLabel="Ports"
        columns={columns}
        rows={rows}
        rowKey={(r) => r.name}
        filterable
        emptyMessage="Nothing matches"
      />,
    );
    fireEvent.change(screen.getByLabelText("Ports filter"), { target: { value: "zzz" } });
    expect(screen.getByText("Nothing matches")).toBeTruthy();
  });
});
