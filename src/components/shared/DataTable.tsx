import { ArrowDown, ArrowUp, ChevronsUpDown, Download, Search } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";

import { type CellValue, type ExportColumn, exportTable } from "../../lib/exportTable";
import type { ExportKind } from "../../types/generated/ExportKind";

export interface Column<T> {
  id: string;
  header: string;
  /** Cell content. Defaults to `String(sortValue(row))`. */
  render?: (row: T) => ReactNode;
  /** Value used for sorting and text filtering. Omit to make the column unsortable. */
  sortValue?: (row: T) => string | number | null;
  align?: "left" | "right";
  mono?: boolean;
  width?: number | string;
  /** CSV value. Defaults to `sortValue`; columns with neither are not exported. */
  exportValue?: (row: T) => CellValue;
}

export type SortDirection = "asc" | "desc";
export interface SortState {
  columnId: string;
  direction: SortDirection;
}

interface DataTableProps<T> {
  columns: readonly Column<T>[];
  rows: readonly T[];
  rowKey: (row: T) => string;
  initialSort?: SortState;
  filterable?: boolean;
  filterPlaceholder?: string;
  /** Extra controls rendered in the toolbar next to the filter. */
  toolbar?: ReactNode;
  /** Rendered above the rows, e.g. "312 of 340 rows". Receives the visible row count. */
  caption?: (visible: number) => ReactNode;
  emptyMessage?: string;
  selectedKey?: string | null;
  onSelect?: (row: T) => void;
  ariaLabel: string;
  /** Shows an "Export CSV" button that writes the visible rows (filtered and sorted). */
  exportKind?: ExportKind;
}

/** Columns that go into a CSV export, in display order. */
export function exportColumns<T>(columns: readonly Column<T>[]): ExportColumn<T>[] {
  return columns.flatMap((c) => {
    const value = c.exportValue ?? c.sortValue;
    return value && c.header.trim() !== "" ? [{ header: c.header, value }] : [];
  });
}

/** Sorts rows by a column. `null` values always sort last. Stable for equal keys. */
export function sortRows<T>(
  rows: readonly T[],
  columns: readonly Column<T>[],
  sort: SortState | null,
): T[] {
  const col = sort && columns.find((c) => c.id === sort.columnId);
  if (!sort || !col?.sortValue) return rows.slice();
  const get = col.sortValue;
  const dir = sort.direction === "asc" ? 1 : -1;
  return rows
    .map((row, index) => ({ row, index, key: get(row) }))
    .sort((a, b) => {
      if (a.key == null && b.key == null) return a.index - b.index;
      if (a.key == null) return 1;
      if (b.key == null) return -1;
      const cmp =
        typeof a.key === "number" && typeof b.key === "number"
          ? a.key - b.key
          : String(a.key).localeCompare(String(b.key), undefined, { numeric: true });
      return cmp === 0 ? a.index - b.index : cmp * dir;
    })
    .map((x) => x.row);
}

/** Case-insensitive match of every whitespace-separated term against any sortable column. */
export function filterRows<T>(
  rows: readonly T[],
  columns: readonly Column<T>[],
  query: string,
): T[] {
  const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (terms.length === 0) return rows.slice();
  const getters = columns.flatMap((c) => (c.sortValue ? [c.sortValue] : []));
  return rows.filter((row) => {
    const haystack = getters
      .map((g) => g(row))
      .filter((v) => v != null)
      .join(" ")
      .toLowerCase();
    return terms.every((t) => haystack.includes(t));
  });
}

export function DataTable<T>({
  columns,
  rows,
  rowKey,
  initialSort,
  filterable,
  filterPlaceholder = "Filter",
  toolbar,
  caption,
  emptyMessage = "No rows",
  selectedKey,
  onSelect,
  ariaLabel,
  exportKind,
}: DataTableProps<T>) {
  const [sort, setSort] = useState<SortState | null>(initialSort ?? null);
  const [query, setQuery] = useState("");
  const [exporting, setExporting] = useState(false);

  const visible = useMemo(
    () => sortRows(filterRows(rows, columns, query), columns, sort),
    [rows, columns, query, sort],
  );

  const toggleSort = (id: string) =>
    setSort((s) =>
      s?.columnId === id
        ? { columnId: id, direction: s.direction === "asc" ? "desc" : "asc" }
        : { columnId: id, direction: "asc" },
    );

  return (
    <div>
      {(filterable || toolbar || caption || exportKind) && (
        <div className="table-toolbar">
          {filterable && (
            <label className="search">
              <Search size={14} aria-hidden />
              <input
                className="input"
                type="search"
                value={query}
                placeholder={filterPlaceholder}
                aria-label={`${ariaLabel} filter`}
                onChange={(e) => setQuery(e.target.value)}
              />
            </label>
          )}
          {toolbar}
          {caption && <span className="table-toolbar__caption">{caption(visible.length)}</span>}
          {exportKind && (
            <button
              type="button"
              className="btn btn--sm btn--ghost"
              disabled={exporting || visible.length === 0}
              title="Write the visible rows to a CSV file in your Downloads folder"
              onClick={() => {
                setExporting(true);
                void exportTable(exportKind, exportColumns(columns), visible).finally(() =>
                  setExporting(false),
                );
              }}
            >
              <Download size={13} aria-hidden /> {exporting ? "Exporting" : "Export CSV"}
            </button>
          )}
        </div>
      )}
      <div className="table-wrap">
        <table className="table" aria-label={ariaLabel}>
          <thead>
            <tr>
              {columns.map((c) => {
                const active = sort?.columnId === c.id;
                const ariaSort = active
                  ? sort.direction === "asc"
                    ? "ascending"
                    : "descending"
                  : undefined;
                const SortIcon = !active
                  ? ChevronsUpDown
                  : sort.direction === "asc"
                    ? ArrowUp
                    : ArrowDown;
                return (
                  <th
                    key={c.id}
                    aria-sort={ariaSort}
                    className={c.align === "right" ? "align-right" : undefined}
                    style={c.width != null ? { width: c.width } : undefined}
                  >
                    {c.sortValue ? (
                      <button type="button" onClick={() => toggleSort(c.id)}>
                        {c.header}
                        <SortIcon size={12} aria-hidden style={{ opacity: active ? 1 : 0.4 }} />
                      </button>
                    ) : (
                      <span className="th-static">{c.header}</span>
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {visible.map((row) => {
              const key = rowKey(row);
              return (
                <tr
                  key={key}
                  aria-selected={selectedKey === key ? true : undefined}
                  onClick={onSelect ? () => onSelect(row) : undefined}
                  style={onSelect ? { cursor: "pointer" } : undefined}
                >
                  {columns.map((c) => (
                    <td
                      key={c.id}
                      className={[c.align === "right" ? "align-right" : "", c.mono ? "mono" : ""]
                        .filter(Boolean)
                        .join(" ")}
                    >
                      {c.render ? c.render(row) : String(c.sortValue?.(row) ?? "-")}
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        </table>
        {visible.length === 0 && <div className="table-empty">{emptyMessage}</div>}
      </div>
    </div>
  );
}
