import { useToastStore } from "../stores/toastStore";
import type { AppError } from "../types/generated/AppError";
import type { ExportKind } from "../types/generated/ExportKind";
import { formatBytes } from "./format";
import { commands } from "./ipc";

export type CellValue = string | number | boolean | null | undefined;

export interface ExportColumn<T> {
  header: string;
  value: (row: T) => CellValue;
}

/** Text of one exported cell. Quoting and formula neutralization happen in Rust. */
export function cellText(v: CellValue): string {
  if (v == null) return "";
  if (typeof v === "boolean") return v ? "yes" : "no";
  return String(v);
}

/** Exported timestamps are ISO 8601 UTC so spreadsheets and scripts read them alike. */
export function isoTime(ms: number | null | undefined): string {
  return ms == null ? "" : new Date(ms).toISOString();
}

export function toExportRows<T>(columns: readonly ExportColumn<T>[], rows: readonly T[]) {
  return {
    columns: columns.map((c) => c.header),
    rows: rows.map((r) => columns.map((c) => cellText(c.value(r)))),
  };
}

/** Writes the rows as a CSV file in Downloads and reports the result as a notification. */
export async function exportTable<T>(
  kind: ExportKind,
  columns: readonly ExportColumn<T>[],
  rows: readonly T[],
): Promise<void> {
  const toast = useToastStore.getState().push;
  try {
    const r = await commands.exportCsv({ kind, ...toExportRows(columns, rows) });
    toast({
      tone: "success",
      title: `Exported ${r.rows} rows (${formatBytes(r.bytes)})`,
      body: r.path,
    });
  } catch (e) {
    const err = e as AppError;
    toast({ tone: "danger", title: "Export failed", body: `${err.code}: ${err.message}` }, 12_000);
  }
}
