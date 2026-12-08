import { Pause, Play } from "lucide-react";
import { useEffect, useMemo, useState } from "react";

import { Badge, StatusDot } from "../../components/shared/Badge";
import { Card } from "../../components/shared/Card";
import { DataTable, type Column } from "../../components/shared/DataTable";
import { ErrorPanel, StatePanel } from "../../components/shared/StatePanel";
import {
  formatBytes,
  formatClock,
  formatCompactTime,
  formatPercent,
  formatTimestamp,
} from "../../lib/format";
import { lookupIntel, useIntelStore } from "../../stores/intelStore";
import { useProcessStore } from "../../stores/processStore";
import { isoTime } from "../../lib/exportTable";
import type { ExecutableInfo } from "../../types/generated/ExecutableInfo";
import { useUiStore } from "../../stores/uiStore";
import type { ProcessInfo } from "../../types/generated/ProcessInfo";
import { ProcessDetailPanel } from "./ProcessDetailPanel";
import { RecentProcessEvents } from "./RecentProcessEvents";
import {
  ACCESS_FILTERS,
  STATUS_LABEL,
  STATUS_TONE,
  filterByAccess,
  isLimited,
  type AccessFilter,
} from "./processModel";
import { SIGNATURE_LABEL, SIGNATURE_TONE, signatureSortValue } from "./signatureModel";

function signatureColumn(byPath: Record<string, ExecutableInfo>): Column<ProcessInfo> {
  return {
    id: "signature",
    header: "Signature",
    sortValue: (p) => signatureSortValue(lookupIntel(byPath, p.executablePath)),
    render: (p) => {
      const info = lookupIntel(byPath, p.executablePath);
      if (!info) return <span className="muted">{p.executablePath ? "Pending" : "-"}</span>;
      const s = info.signature;
      return (
        <span title={s.publisher ?? SIGNATURE_LABEL[s.status]}>
          <Badge tone={SIGNATURE_TONE[s.status]}>{SIGNATURE_LABEL[s.status]}</Badge>
        </span>
      );
    },
    width: 130,
  };
}

const COLUMNS: readonly Column<ProcessInfo>[] = [
  {
    id: "name",
    header: "Name",
    sortValue: (p) => p.name,
    render: (p) => (
      <span className="cell-name" title={STATUS_LABEL[p.status]}>
        <StatusDot tone={STATUS_TONE[p.status]} label={STATUS_LABEL[p.status]} />
        <span>{p.name}</span>
      </span>
    ),
  },
  { id: "pid", header: "PID", sortValue: (p) => p.pid, align: "right", mono: true, width: 72 },
  {
    id: "cpu",
    header: "CPU",
    sortValue: (p) => p.cpuPercent,
    render: (p) => formatPercent(p.cpuPercent),
    align: "right",
    width: 72,
  },
  {
    id: "ws",
    header: "Memory",
    sortValue: (p) => p.workingSetBytes,
    render: (p) => formatBytes(p.workingSetBytes),
    align: "right",
    width: 92,
  },
  {
    id: "threads",
    header: "Threads",
    sortValue: (p) => p.threadCount,
    align: "right",
    width: 76,
  },
  {
    id: "started",
    header: "Started",
    sortValue: (p) => p.createdAtMs,
    exportValue: (p) => isoTime(p.createdAtMs),
    render: (p) => (
      <span title={formatTimestamp(p.createdAtMs)}>{formatCompactTime(p.createdAtMs)}</span>
    ),
    width: 110,
  },
  {
    id: "path",
    header: "Executable",
    sortValue: (p) => p.executablePath,
    render: (p) => (
      <span className="cell-path" title={p.executablePath ?? undefined}>
        {p.executablePath ?? "-"}
      </span>
    ),
  },
];

export function ProcessesView() {
  const snapshot = useProcessStore((s) => s.snapshot);
  const error = useProcessStore((s) => s.error);
  const paused = useProcessStore((s) => s.paused);
  const setPaused = useProcessStore((s) => s.setPaused);
  const [filter, setFilter] = useState<AccessFilter>("all");
  const [selected, setSelected] = useState<ProcessInfo | null>(null);

  useEffect(() => useProcessStore.getState().watch(), []);
  // A link from another view (e.g. a port's owner) selects that process instance.
  const [focusUid, setFocusUid] = useState(() => useUiStore.getState().takeFocus("processes"));
  const focused = focusUid ? snapshot?.processes.find((p) => p.uid === focusUid) : undefined;
  if (focused) {
    setFocusUid(null);
    setSelected(focused);
  }

  const byPath = useIntelStore((s) => s.byPath);
  const columns = useMemo(
    () => [...COLUMNS.slice(0, 2), signatureColumn(byPath), ...COLUMNS.slice(2)],
    [byPath],
  );
  const rows = useMemo(() => filterByAccess(snapshot?.processes ?? [], filter), [snapshot, filter]);
  // Keep the panel on the same instance: refresh its live values, or keep the last values
  // with an "exited" note when it disappeared from the snapshot.
  const live = selected && snapshot?.processes.find((p) => p.uid === selected.uid);

  if (!snapshot) {
    return (
      <div className="page">
        {error ? (
          <ErrorPanel error={error} title="The process list is unavailable" />
        ) : (
          <StatePanel variant="info" title="Taking the first process snapshot" />
        )}
      </div>
    );
  }

  const limited = snapshot.processes.filter(isLimited).length;

  return (
    <div className="page">
      {error && (
        <ErrorPanel error={error} title="Process updates failed; showing the last snapshot" />
      )}
      {limited > 0 && (
        <StatePanel variant="warning" title={`${limited} processes have limited metadata`}>
          Windows does not let PortLens open protected processes and, without elevation, other
          users&apos; processes. For those, PortLens shows the name and PID from the system process
          list and marks the rest as unavailable instead of guessing.
        </StatePanel>
      )}

      <div className="split">
        <Card
          className="process-table"
          flush
          title="Processes"
          subtitle={
            paused
              ? `Paused. Snapshot from ${formatClock(snapshot.summary.collectedAtMs)}`
              : `Live. Updated ${formatClock(snapshot.summary.collectedAtMs)}`
          }
          actions={
            <>
              <Badge tone="neutral">{snapshot.summary.total} total</Badge>
              <button
                type="button"
                className="btn btn--sm"
                onClick={() => setPaused(!paused)}
                aria-pressed={paused}
              >
                {paused ? <Play size={14} aria-hidden /> : <Pause size={14} aria-hidden />}
                {paused ? "Resume" : "Pause"}
              </button>
            </>
          }
        >
          <DataTable
            ariaLabel="Processes"
            exportKind="processes"
            columns={columns}
            rows={rows}
            rowKey={(p) => p.uid}
            initialSort={{ columnId: "cpu", direction: "desc" }}
            filterable
            filterPlaceholder="Filter by name, PID or path"
            toolbar={
              <select
                className="select"
                aria-label="Access filter"
                value={filter}
                onChange={(e) => setFilter(e.target.value as AccessFilter)}
              >
                {ACCESS_FILTERS.map((f) => (
                  <option key={f.id} value={f.id}>
                    {f.label}
                  </option>
                ))}
              </select>
            }
            caption={(n) => `${n} shown`}
            emptyMessage="No process matches the filter"
            selectedKey={selected?.uid ?? null}
            onSelect={(p) => setSelected(p)}
          />
        </Card>

        <aside className="split__aside">
          {selected ? (
            <ProcessDetailPanel
              process={live ?? selected}
              exited={!live}
              all={snapshot.processes}
              onSelect={setSelected}
              onClose={() => setSelected(null)}
            />
          ) : (
            <RecentProcessEvents snapshot={snapshot} />
          )}
        </aside>
      </div>
    </div>
  );
}
