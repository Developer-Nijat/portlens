import { Download, RefreshCw } from "lucide-react";
import { useEffect, useMemo, useState } from "react";

import { Badge } from "../../components/shared/Badge";
import { Card } from "../../components/shared/Card";
import { ErrorPanel, StatePanel } from "../../components/shared/StatePanel";
import { type ExportColumn, exportTable, isoTime } from "../../lib/exportTable";
import { formatClock, formatTimestamp } from "../../lib/format";
import { useTimelineStore } from "../../stores/timelineStore";
import type { EventSources } from "../../types/generated/EventSources";
import type { TimelineEntry } from "../../types/generated/TimelineEntry";
import { severityTone } from "../security/securityModel";
import {
  ALL_KINDS,
  KIND_META,
  RANGES,
  groupByDay,
  toggleKind,
  type RangeId,
} from "./timelineModel";

/** The first page is reloaded this often while the view is open. */
const LIVE_REFRESH_MS = 10_000;
const SEARCH_DEBOUNCE_MS = 300;

function TimelineRow({ e, onProcess }: { e: TimelineEntry; onProcess: (name: string) => void }) {
  const meta = KIND_META[e.kind];
  return (
    <li className="timeline__row">
      <span
        className="timeline__time"
        title={
          e.approximate
            ? `${formatTimestamp(e.occurredAtMs)} (detection time; the exact time is not available)`
            : formatTimestamp(e.occurredAtMs)
        }
      >
        {e.approximate ? "~" : ""}
        {formatClock(e.occurredAtMs)}
      </span>
      <Badge tone={e.kind === "securityAlert" ? severityTone(e.severity, meta.tone) : meta.tone}>
        {meta.short}
      </Badge>
      <span className="timeline__main">
        {e.processName ? (
          <button
            type="button"
            className="link-btn"
            title={e.executablePath ?? `Show events of ${e.processName}`}
            onClick={() => e.processName && onProcess(e.processName)}
          >
            {e.processName}
          </button>
        ) : e.pid === 0 ? (
          <span className="muted" title="Windows reports no owning process (e.g. TIME_WAIT)">
            No owning process
          </span>
        ) : (
          <span className="muted">Unknown process</span>
        )}
        {e.pid != null && e.pid !== 0 && <span className="muted"> PID {e.pid}</span>}
        <span className="timeline__detail">{e.detail}</span>
      </span>
      <span className="timeline__source">{e.source}</span>
    </li>
  );
}

function SourcesCard({ sources }: { sources: EventSources | null }) {
  if (!sources) {
    return (
      <Card title="Event sources">
        <p className="muted" style={{ margin: 0, fontSize: 12 }}>
          Loading
        </p>
      </Card>
    );
  }
  const etw = sources.etw;
  return (
    <Card title="Event sources" subtitle="Where these events come from">
      <dl className="kv">
        <dt>In use</dt>
        <dd>Snapshot comparison</dd>
        <dt>Processes</dt>
        <dd>Every {sources.processIntervalSecs} s</dd>
        <dt>Connections</dt>
        <dd>Every {sources.networkIntervalSecs} s</dd>
        <dt>ETW session</dt>
        <dd>
          {etw == null
            ? (sources.etwError ?? "Probe pending")
            : etw.sessionAccess === "allowed"
              ? "Allowed (not used yet)"
              : etw.sessionAccess === "denied"
                ? "Denied for this user"
                : "Probe failed"}
        </dd>
        <dt>Retention</dt>
        <dd>{sources.retentionDays} days</dd>
        <dt>Last cleanup</dt>
        <dd>
          {sources.lastRetentionAtMs != null && sources.lastRetention
            ? `${formatClock(sources.lastRetentionAtMs)}, ${
                sources.lastRetention.processEvents +
                sources.lastRetention.connections +
                sources.lastRetention.processes +
                sources.lastRetention.securityEvents
              } rows removed`
            : "Not run yet"}
        </dd>
      </dl>
      {etw && (
        <div className="detail-section">
          <h3 className="detail-section__title">ETW providers on this machine</h3>
          <ul className="link-list">
            {etw.providers.map((p) => (
              <li key={p.guid} style={{ fontSize: 12 }}>
                <Badge tone={p.registered ? "success" : "neutral"}>
                  {p.registered ? "Registered" : "Missing"}
                </Badge>{" "}
                {p.name}
              </li>
            ))}
          </ul>
        </div>
      )}
      {etw?.sessionAccess === "denied" && (
        <div style={{ marginTop: 12 }}>
          <StatePanel variant="info" title="Limited by Windows permissions" code="PL-ETW-001">
            Real-time ETW sessions need administrator rights or the Performance Log Users group.
            PortLens keeps working from snapshots: exit and connection times are detection times,
            and very short-lived processes or connections can be missed.
          </StatePanel>
        </div>
      )}
    </Card>
  );
}

const EXPORT_COLUMNS: readonly ExportColumn<TimelineEntry>[] = [
  { header: "Time (UTC)", value: (e) => isoTime(e.occurredAtMs) },
  { header: "Approximate time", value: (e) => e.approximate },
  { header: "Event", value: (e) => KIND_META[e.kind].label },
  { header: "Severity", value: (e) => e.severity },
  { header: "PID", value: (e) => e.pid },
  { header: "Process", value: (e) => e.processName },
  { header: "Executable", value: (e) => e.executablePath },
  { header: "Detail", value: (e) => e.detail },
  { header: "Source", value: (e) => e.source },
];

export function TimelineView() {
  const filters = useTimelineStore((s) => s.filters);
  const entries = useTimelineStore((s) => s.entries);
  const loading = useTimelineStore((s) => s.loading);
  const hasMore = useTimelineStore((s) => s.hasMore);
  const error = useTimelineStore((s) => s.error);
  const sources = useTimelineStore((s) => s.sources);
  const setFilters = useTimelineStore((s) => s.setFilters);
  const [search, setSearch] = useState(filters.search);

  useEffect(() => {
    const store = useTimelineStore.getState();
    void store.load();
    void store.loadSources();
    const timer = window.setInterval(() => {
      const s = useTimelineStore.getState();
      if (s.extraPages === 0 && !s.loading) void s.load();
      void s.loadSources();
    }, LIVE_REFRESH_MS);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    if (search === useTimelineStore.getState().filters.search) return;
    const t = window.setTimeout(() => setFilters({ search }), SEARCH_DEBOUNCE_MS);
    return () => window.clearTimeout(t);
  }, [search, setFilters]);

  const groups = useMemo(() => groupByDay(entries), [entries]);
  const showProcess = (name: string) => {
    setSearch(name);
    setFilters({ search: name });
  };

  return (
    <div className="page">
      {error && <ErrorPanel error={error} title="The activity history could not be read" />}
      <div className="split">
        <Card
          title="Activity"
          subtitle={`${entries.length} events${hasMore ? " loaded" : ""}, newest first`}
          actions={
            <>
              <button
                type="button"
                className="btn btn--sm btn--ghost"
                disabled={entries.length === 0}
                title="Write the loaded events to a CSV file in your Downloads folder"
                onClick={() => void exportTable("timeline", EXPORT_COLUMNS, entries)}
              >
                <Download size={14} aria-hidden />
                Export CSV
              </button>
              <button
                type="button"
                className="btn btn--sm"
                onClick={() => void useTimelineStore.getState().load()}
                disabled={loading}
              >
                <RefreshCw size={14} aria-hidden />
                Refresh
              </button>
            </>
          }
        >
          <div className="timeline__toolbar">
            <input
              className="input"
              type="search"
              aria-label="Search events"
              placeholder="Search process, path, address or port"
              maxLength={200}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            <select
              className="select"
              aria-label="Time range"
              value={filters.range}
              onChange={(e) => setFilters({ range: e.target.value as RangeId })}
            >
              {RANGES.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.label}
                </option>
              ))}
            </select>
          </div>
          <div className="chip-row" role="group" aria-label="Event types" style={{ marginTop: 8 }}>
            {ALL_KINDS.map((k) => {
              const on = filters.kinds.includes(k);
              return (
                <button
                  key={k}
                  type="button"
                  className={`chip${on ? " chip--on" : ""}`}
                  aria-pressed={on}
                  onClick={() => setFilters({ kinds: toggleKind(filters.kinds, k) })}
                >
                  {KIND_META[k].label}
                </button>
              );
            })}
            {filters.kinds.length > 0 && (
              <button
                type="button"
                className="btn btn--ghost btn--sm"
                onClick={() => setFilters({ kinds: [] })}
              >
                All types
              </button>
            )}
          </div>

          {entries.length === 0 && !loading && !error ? (
            <div style={{ marginTop: 16 }}>
              <StatePanel variant="info" title="No events match">
                Processes and connections that were already running when PortLens started are the
                baseline and are not listed as new. Widen the time range or clear the filters.
              </StatePanel>
            </div>
          ) : (
            groups.map((g) => (
              <section key={g.day} className="timeline__day">
                <h3 className="detail-section__title">{g.day}</h3>
                <ul className="timeline" aria-label={`Events on ${g.day}`}>
                  {g.entries.map((e) => (
                    <TimelineRow key={e.id} e={e} onProcess={showProcess} />
                  ))}
                </ul>
              </section>
            ))
          )}
          {hasMore && (
            <div style={{ marginTop: 12, textAlign: "center" }}>
              <button
                type="button"
                className="btn btn--sm"
                disabled={loading}
                onClick={() => void useTimelineStore.getState().loadMore()}
              >
                Load older events
              </button>
            </div>
          )}
          <p className="muted" style={{ margin: "12px 0 0", fontSize: 11 }}>
            A "~" marks a detection time. UDP endpoints are not listed as connections because UDP is
            connectionless; they appear in Port Manager.
          </p>
        </Card>
        <aside className="split__aside">
          <SourcesCard sources={sources} />
        </aside>
      </div>
    </div>
  );
}
