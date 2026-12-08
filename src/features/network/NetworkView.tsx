import { Pause, Play } from "lucide-react";
import { useEffect, useMemo, useState } from "react";

import { Badge } from "../../components/shared/Badge";
import { Card } from "../../components/shared/Card";
import { DataTable, type Column } from "../../components/shared/DataTable";
import { ErrorPanel, StatePanel } from "../../components/shared/StatePanel";
import { formatClock, formatCompactTime, formatTimestamp } from "../../lib/format";
import { useFirewallStore } from "../../stores/firewallStore";
import { useNetworkStore } from "../../stores/networkStore";
import { useUiStore } from "../../stores/uiStore";
import { isoTime } from "../../lib/exportTable";
import type { ConnectionInfo } from "../../types/generated/ConnectionInfo";
import type { NetworkSnapshot } from "../../types/generated/NetworkSnapshot";
import { ExplainPanel } from "./ExplainPanel";
import {
  DIRECTION_LABEL,
  PROTOCOL_FILTERS,
  PROTOCOL_LABEL,
  SCOPE_FILTERS,
  SCOPE_LABEL,
  STATE_FILTERS,
  endpoint,
  filterConnections,
  ownerLabel,
  stateLabel,
  stateTone,
  type ProtocolFilter,
  type ScopeFilter,
  type StateFilter,
} from "./networkModel";

const COLUMNS: readonly Column<ConnectionInfo>[] = [
  {
    id: "process",
    header: "Process",
    sortValue: (c) => ownerLabel(c),
    render: (c) => <span className="cell-name">{ownerLabel(c)}</span>,
  },
  { id: "pid", header: "PID", sortValue: (c) => c.pid, align: "right", mono: true, width: 70 },
  {
    id: "protocol",
    header: "Proto",
    sortValue: (c) => c.protocol,
    render: (c) => PROTOCOL_LABEL[c.protocol],
    width: 70,
  },
  {
    id: "local",
    header: "Local",
    sortValue: (c) => endpoint(c.localAddress, c.localPort),
    mono: true,
  },
  {
    id: "remote",
    header: "Remote",
    sortValue: (c) => (c.remoteAddress ? endpoint(c.remoteAddress, c.remotePort) : null),
    render: (c) => (c.remoteAddress ? endpoint(c.remoteAddress, c.remotePort) : "-"),
    mono: true,
  },
  {
    id: "state",
    header: "State",
    sortValue: (c) => stateLabel(c.state),
    render: (c) => <Badge tone={stateTone(c.state)}>{stateLabel(c.state)}</Badge>,
    width: 130,
  },
  {
    id: "direction",
    header: "Direction",
    sortValue: (c) => DIRECTION_LABEL[c.direction],
    width: 90,
  },
  {
    id: "seen",
    header: "First seen",
    sortValue: (c) => c.firstSeenMs,
    exportValue: (c) => isoTime(c.firstSeenMs),
    render: (c) => (
      <span title={formatTimestamp(c.firstSeenMs)}>{formatCompactTime(c.firstSeenMs)}</span>
    ),
    width: 96,
  },
];

function ConnectionDetail({ c, onClose }: { c: ConnectionInfo; onClose: () => void }) {
  const focusOn = useUiStore((s) => s.focusOn);
  return (
    <Card
      title={endpoint(c.remoteAddress ?? c.localAddress, c.remotePort ?? c.localPort)}
      subtitle={`${PROTOCOL_LABEL[c.protocol]} | ${stateLabel(c.state)}`}
      actions={
        <button type="button" className="btn btn--ghost btn--sm" onClick={onClose}>
          Close
        </button>
      }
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
            `${ownerLabel(c)}${c.pid ? ` (PID ${c.pid})` : ""}`
          )}
        </dd>
        <dt>Executable</dt>
        <dd title={c.executablePath ?? undefined}>{c.executablePath ?? "-"}</dd>
        <dt>Local</dt>
        <dd className="mono">{endpoint(c.localAddress, c.localPort)}</dd>
        <dt>Local scope</dt>
        <dd>{SCOPE_LABEL[c.localScope]}</dd>
        <dt>Remote</dt>
        <dd className="mono">{endpoint(c.remoteAddress, c.remotePort)}</dd>
        <dt>Remote scope</dt>
        <dd>{c.remoteScope ? SCOPE_LABEL[c.remoteScope] : "-"}</dd>
        <dt>Direction</dt>
        <dd>{DIRECTION_LABEL[c.direction]}</dd>
        <dt>First seen</dt>
        <dd>{formatTimestamp(c.firstSeenMs)}</dd>
      </dl>
      <p className="muted" style={{ fontSize: 12, marginBottom: 0 }}>
        Direction is inferred: inbound when the same process listens on the local port. PortLens
        does not resolve host names and sends nothing off this machine.
      </p>
      <ExplainPanel key={c.uid} uid={c.uid} />
      {c.remoteAddress &&
        (c.remoteScope === "public" ||
          c.remoteScope === "private" ||
          c.remoteScope === "linkLocal") && (
          <button
            type="button"
            className="btn btn--sm"
            style={{ marginTop: 8, marginLeft: 8 }}
            onClick={() =>
              void useFirewallStore.getState().requestBlock({
                target: { kind: "remoteAddress", address: c.remoteAddress ?? "" },
                direction: "outbound",
                profiles: [],
              })
            }
          >
            Block this remote address
          </button>
        )}
    </Card>
  );
}

function RecentNetworkEvents({ snapshot }: { snapshot: NetworkSnapshot }) {
  const { summary, recentEvents } = snapshot;
  return (
    <Card
      title="Recently opened and closed"
      subtitle={`Since PortLens started: ${summary.openedSinceLaunch} opened, ${summary.closedSinceLaunch} closed`}
    >
      {recentEvents.length === 0 ? (
        <p className="muted" style={{ margin: 0, fontSize: 12 }}>
          No connection has opened or closed since the first snapshot. Connections that were already
          open are the baseline and are not reported as new.
        </p>
      ) : (
        <ul className="event-list" aria-label="Recent connection events">
          {recentEvents.slice(0, 40).map((e, i) => (
            <li key={`${e.kind}:${e.connection.uid}:${e.occurredAtMs}:${i}`}>
              <Badge tone={e.kind === "opened" ? "success" : "neutral"}>
                {e.kind === "opened" ? "Open" : "Close"}
              </Badge>
              <span className="event-list__name" title={e.connection.executablePath ?? ""}>
                {ownerLabel(e.connection)}{" "}
                <span className="muted">
                  {e.connection.remoteAddress
                    ? endpoint(e.connection.remoteAddress, e.connection.remotePort)
                    : `${PROTOCOL_LABEL[e.connection.protocol]} ${e.connection.localPort}`}
                </span>
              </span>
              <span className="event-list__time">~{formatClock(e.occurredAtMs)}</span>
            </li>
          ))}
        </ul>
      )}
      <p className="muted" style={{ margin: "12px 0 0", fontSize: 11 }}>
        Times are detection times (snapshots every few seconds). Connections that open and close
        between two snapshots are not seen.
      </p>
    </Card>
  );
}

export function NetworkView() {
  const snapshot = useNetworkStore((s) => s.snapshot);
  const error = useNetworkStore((s) => s.error);
  const paused = useNetworkStore((s) => s.paused);
  const setPaused = useNetworkStore((s) => s.setPaused);
  const [protocol, setProtocol] = useState<ProtocolFilter>("all");
  const [state, setState] = useState<StateFilter>("all");
  const [scope, setScope] = useState<ScopeFilter>("all");
  const [selected, setSelected] = useState<ConnectionInfo | null>(null);

  useEffect(() => useNetworkStore.getState().watch(), []);

  const rows = useMemo(
    () => filterConnections(snapshot?.connections ?? [], { protocol, state, scope }),
    [snapshot, protocol, state, scope],
  );
  const live = selected && snapshot?.connections.find((c) => c.uid === selected.uid);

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
  const s = snapshot.summary;

  return (
    <div className="page">
      {error && (
        <ErrorPanel error={error} title="Network updates failed; showing the last snapshot" />
      )}
      {s.unavailable.length > 0 && (
        <StatePanel variant="warning" title="Some network tables could not be read">
          {s.unavailable.join("; ")}. Rows from the other tables are shown.
        </StatePanel>
      )}
      <div className="chip-row">
        <Badge tone="neutral">{s.tcpConnections} TCP connections</Badge>
        <Badge tone="success">{s.tcpEstablished} established</Badge>
        <Badge tone="primary">{s.listeningPorts} listening</Badge>
        <Badge tone="info">{s.udpEndpoints} UDP endpoints</Badge>
        <Badge tone="neutral">{s.networkProcesses} processes</Badge>
      </div>

      <div className="split">
        <Card
          className="process-table"
          flush
          title="Connections and endpoints"
          subtitle={
            paused
              ? `Paused. Snapshot from ${formatClock(s.collectedAtMs)}`
              : `Live. Updated ${formatClock(s.collectedAtMs)}`
          }
          actions={
            <button
              type="button"
              className="btn btn--sm"
              onClick={() => setPaused(!paused)}
              aria-pressed={paused}
            >
              {paused ? <Play size={14} aria-hidden /> : <Pause size={14} aria-hidden />}
              {paused ? "Resume" : "Pause"}
            </button>
          }
        >
          <DataTable
            ariaLabel="Connections"
            exportKind="connections"
            columns={COLUMNS}
            rows={rows}
            rowKey={(c) => c.uid}
            initialSort={{ columnId: "state", direction: "asc" }}
            filterable
            filterPlaceholder="Filter by process, address or port"
            toolbar={
              <>
                <select
                  className="select"
                  aria-label="Protocol filter"
                  value={protocol}
                  onChange={(e) => setProtocol(e.target.value as ProtocolFilter)}
                >
                  {PROTOCOL_FILTERS.map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.label}
                    </option>
                  ))}
                </select>
                <select
                  className="select"
                  aria-label="State filter"
                  value={state}
                  onChange={(e) => setState(e.target.value as StateFilter)}
                >
                  {STATE_FILTERS.map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.label}
                    </option>
                  ))}
                </select>
                <select
                  className="select"
                  aria-label="Remote scope filter"
                  value={scope}
                  onChange={(e) => setScope(e.target.value as ScopeFilter)}
                >
                  {SCOPE_FILTERS.map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.label}
                    </option>
                  ))}
                </select>
              </>
            }
            caption={(n) => `${n} shown`}
            emptyMessage="No connection matches the filters"
            selectedKey={selected?.uid ?? null}
            onSelect={setSelected}
          />
        </Card>
        <aside className="split__aside">
          {selected ? (
            <ConnectionDetail c={live ?? selected} onClose={() => setSelected(null)} />
          ) : (
            <RecentNetworkEvents snapshot={snapshot} />
          )}
          {selected && !live && (
            <StatePanel variant="info" title="This connection has closed">
              Values are from the last snapshot that contained it.
            </StatePanel>
          )}
        </aside>
      </div>
    </div>
  );
}
