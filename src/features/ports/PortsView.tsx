import { useEffect, useMemo, useState } from "react";

import { Badge } from "../../components/shared/Badge";
import { Card } from "../../components/shared/Card";
import { DataTable, type Column } from "../../components/shared/DataTable";
import { ErrorPanel, StatePanel } from "../../components/shared/StatePanel";
import { formatClock, formatTimestamp } from "../../lib/format";
import { commands } from "../../lib/ipc";
import { useFirewallStore } from "../../stores/firewallStore";
import { lookupIntel, useIntelStore } from "../../stores/intelStore";
import { useNetworkStore } from "../../stores/networkStore";
import type { ExecutableInfo } from "../../types/generated/ExecutableInfo";
import { SIGNATURE_LABEL, SIGNATURE_TONE } from "../processes/signatureModel";
import { useUiStore } from "../../stores/uiStore";
import type { AppError } from "../../types/generated/AppError";
import type { ConnectionInfo } from "../../types/generated/ConnectionInfo";
import type { PortHistoryEntry } from "../../types/generated/PortHistoryEntry";
import type { Loadable } from "../../stores/systemStore";
import {
  PROTOCOL_LABEL,
  SCOPE_LABEL,
  ownerLabel,
  portBindings,
  portKey,
  stateLabel,
  stateTone,
} from "../network/networkModel";

function publisherColumn(byPath: Record<string, ExecutableInfo>): Column<ConnectionInfo> {
  return {
    id: "publisher",
    header: "Publisher",
    sortValue: (c) => {
      const i = lookupIntel(byPath, c.executablePath);
      return i ? (i.signature.publisher ?? SIGNATURE_LABEL[i.signature.status]) : null;
    },
    render: (c) => {
      const i = lookupIntel(byPath, c.executablePath);
      if (!i) return <span className="muted">-</span>;
      return i.signature.publisher ? (
        <span title={SIGNATURE_LABEL[i.signature.status]}>{i.signature.publisher}</span>
      ) : (
        <Badge tone={SIGNATURE_TONE[i.signature.status]}>
          {SIGNATURE_LABEL[i.signature.status]}
        </Badge>
      );
    },
  };
}

const COLUMNS: readonly Column<ConnectionInfo>[] = [
  {
    id: "port",
    header: "Port",
    sortValue: (c) => c.localPort,
    align: "right",
    mono: true,
    width: 72,
  },
  {
    id: "protocol",
    header: "Protocol",
    sortValue: (c) => c.protocol,
    render: (c) => PROTOCOL_LABEL[c.protocol],
    width: 84,
  },
  {
    id: "state",
    header: "State",
    sortValue: (c) => stateLabel(c.state),
    render: (c) => <Badge tone={stateTone(c.state)}>{stateLabel(c.state)}</Badge>,
    width: 120,
  },
  {
    id: "address",
    header: "Bind address",
    sortValue: (c) => c.localAddress,
    render: (c) => (
      <span title={SCOPE_LABEL[c.localScope]}>
        {c.localAddress} <span className="muted">({SCOPE_LABEL[c.localScope]})</span>
      </span>
    ),
    mono: true,
  },
  { id: "pid", header: "PID", sortValue: (c) => c.pid, align: "right", mono: true, width: 70 },
  { id: "process", header: "Process", sortValue: (c) => ownerLabel(c) },
  {
    id: "path",
    header: "Executable",
    sortValue: (c) => c.executablePath,
    render: (c) => (
      <span className="cell-path" title={c.executablePath ?? undefined}>
        {c.executablePath ?? "-"}
      </span>
    ),
  },
];

function PortHistory({ c }: { c: ConnectionInfo }) {
  const [history, setHistory] = useState<Loadable<PortHistoryEntry[]>>({ status: "loading" });
  const focusOn = useUiStore((s) => s.focusOn);
  const intel = useIntelStore((s) => lookupIntel(s.byPath, c.executablePath));

  useEffect(() => {
    let alive = true;
    commands
      .getPortHistory(c.protocol, c.localPort)
      .then((data) => alive && setHistory({ status: "ready", data }))
      .catch((e: unknown) => alive && setHistory({ status: "error", error: e as AppError }));
    return () => {
      alive = false;
    };
  }, [c.protocol, c.localPort]);

  return (
    <Card
      title={`${PROTOCOL_LABEL[c.protocol]} port ${c.localPort}`}
      subtitle={`${ownerLabel(c)} | bound to ${c.localAddress}`}
    >
      <dl className="kv">
        <dt>Process</dt>
        <dd>
          {c.processUid ? (
            <button
              type="button"
              className="link-btn"
              onClick={() => c.processUid && focusOn("processes", c.processUid)}
            >
              {ownerLabel(c)} (PID {c.pid})
            </button>
          ) : (
            `${ownerLabel(c)} (PID ${c.pid})`
          )}
        </dd>
        <dt>Executable</dt>
        <dd title={c.executablePath ?? undefined}>{c.executablePath ?? "-"}</dd>
        <dt>Publisher</dt>
        <dd>
          {intel
            ? (intel.signature.publisher ?? SIGNATURE_LABEL[intel.signature.status])
            : c.executablePath
              ? "Not checked yet"
              : "-"}
        </dd>
      </dl>

      <div className="detail-section">
        <h3 className="detail-section__title">History on this machine</h3>
        {history.status === "loading" && <p className="muted">Loading</p>}
        {history.status === "error" && <ErrorPanel error={history.error} />}
        {history.status === "ready" && (
          <ul className="event-list" aria-label="Port history">
            {history.data.map((h, i) => (
              <li key={`${h.firstSeenMs}:${i}`}>
                <Badge tone={h.closedAtMs == null ? "success" : "neutral"}>
                  {h.closedAtMs == null ? "Open" : "Closed"}
                </Badge>
                <span className="event-list__name" title={h.executablePath ?? ""}>
                  {h.processName ?? (h.pid != null ? `PID ${h.pid}` : "Unknown process")}{" "}
                  <span className="muted">{h.localAddress}</span>
                </span>
                <span className="event-list__time" title={formatTimestamp(h.firstSeenMs)}>
                  {formatClock(h.firstSeenMs)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>

      <button
        type="button"
        className="btn btn--sm"
        style={{ marginTop: 12 }}
        onClick={() =>
          void useFirewallStore.getState().requestBlock({
            target: {
              kind: "localPort",
              protocol: c.protocol === "udp" || c.protocol === "udp6" ? "udp" : "tcp",
              port: c.localPort,
            },
            direction: "inbound",
            profiles: [],
          })
        }
      >
        Block inbound connections
      </button>
      <p className="muted" style={{ fontSize: 12, marginBottom: 0 }}>
        A firewall rule filters traffic to this port; it does not close the port, and the process
        can keep or reopen it.
      </p>
    </Card>
  );
}

export function PortsView() {
  const snapshot = useNetworkStore((s) => s.snapshot);
  const error = useNetworkStore((s) => s.error);
  // A link from another view (e.g. a process' listener) preselects "protocol:port".
  const [selected, setSelected] = useState<string | null>(() =>
    useUiStore.getState().takeFocus("ports"),
  );

  useEffect(() => useNetworkStore.getState().watch(), []);

  const byPath = useIntelStore((s) => s.byPath);
  const columns = useMemo(() => [...COLUMNS, publisherColumn(byPath)], [byPath]);
  const rows = useMemo(() => portBindings(snapshot?.connections ?? []), [snapshot]);
  const current = selected ? rows.find((c) => c.uid === selected || portKey(c) === selected) : null;

  if (!snapshot) {
    return (
      <div className="page">
        {error ? (
          <ErrorPanel error={error} title="The TCP/UDP tables are unavailable" />
        ) : (
          <StatePanel variant="info" title="Reading the TCP and UDP tables" />
        )}
      </div>
    );
  }

  const tcp = rows.filter((c) => c.state === "listen").length;
  const exposed = rows.filter((c) => c.localScope !== "loopback").length;

  return (
    <div className="page">
      <StatePanel variant="info" title={`${tcp} TCP listeners, ${rows.length - tcp} UDP endpoints`}>
        {exposed} are bound to a non-loopback address and can be reachable from the network,
        depending on Windows Defender Firewall rules. UDP endpoints have no connection state.
      </StatePanel>
      <div className="split">
        <Card
          className="process-table"
          flush
          title="Bound ports"
          subtitle={`Updated ${formatClock(snapshot.summary.collectedAtMs)}`}
        >
          <DataTable
            ariaLabel="Ports"
            exportKind="ports"
            columns={columns}
            rows={rows}
            rowKey={(c) => c.uid}
            initialSort={{ columnId: "port", direction: "asc" }}
            filterable
            filterPlaceholder="Filter by port, process or address"
            caption={(n) => `${n} shown`}
            emptyMessage="No port matches the filter"
            selectedKey={current?.uid ?? null}
            onSelect={(c) => setSelected(c.uid)}
          />
        </Card>
        <aside className="split__aside">
          {current ? (
            <PortHistory key={current.uid} c={current} />
          ) : (
            <StatePanel variant="info" title="Select a port">
              See the owning process and every listener this port has had since PortLens started
              recording.
            </StatePanel>
          )}
        </aside>
      </div>
    </div>
  );
}
