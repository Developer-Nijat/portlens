import { ShieldAlert, ShieldCheck, ShieldQuestion, TriangleAlert } from "lucide-react";
import { useMemo, useState } from "react";

import { Badge } from "../../components/shared/Badge";
import { Card } from "../../components/shared/Card";
import { DataTable, type Column } from "../../components/shared/DataTable";
import { KpiCard } from "../../components/shared/KpiCard";
import { ErrorPanel, StatePanel } from "../../components/shared/StatePanel";
import { formatCompactTime, formatTimestamp } from "../../lib/format";
import { useSecurityStore } from "../../stores/securityStore";
import { isoTime } from "../../lib/exportTable";
import type { AlertStatus } from "../../types/generated/AlertStatus";
import type { RuleId } from "../../types/generated/RuleId";
import type { SecurityAlert } from "../../types/generated/SecurityAlert";
import type { Severity } from "../../types/generated/Severity";
import {
  RULE_BASE,
  RULE_HELP,
  SEVERITY_FILTERS,
  SEVERITY_LABEL,
  SEVERITY_TONE,
  STATUS_FILTERS,
  STATUS_LABEL,
  STATUS_TONE,
  alertProgram,
  formatWeight,
  scoreAddsUp,
  trustScope,
  type StatusFilter,
} from "./securityModel";

const SEVERITY_ORDER: Record<Severity, number> = {
  informational: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const COLUMNS: readonly Column<SecurityAlert>[] = [
  {
    id: "severity",
    header: "Severity",
    sortValue: (a) => SEVERITY_ORDER[a.severity] * 1000 + a.riskScore,
    render: (a) => (
      <Badge tone={SEVERITY_TONE[a.severity]}>
        {SEVERITY_LABEL[a.severity]} {a.riskScore}
      </Badge>
    ),
    width: 110,
  },
  {
    id: "title",
    header: "Alert",
    sortValue: (a) => a.title.toLowerCase(),
    render: (a) => (
      <span className="cell-name" title={a.explanation}>
        <span className="mono muted">{a.rule}</span>
        <span>{a.title}</span>
      </span>
    ),
  },
  {
    id: "program",
    header: "Program",
    sortValue: (a) => alertProgram(a).toLowerCase(),
    render: (a) => <span title={a.executablePath ?? ""}>{alertProgram(a)}</span>,
    width: 160,
  },
  {
    id: "occurrences",
    header: "Seen",
    sortValue: (a) => a.occurrences,
    render: (a) => (a.occurrences > 1 ? `${a.occurrences}x` : "1x"),
    align: "right",
    width: 60,
  },
  {
    id: "last",
    header: "Last seen",
    sortValue: (a) => a.lastSeenMs,
    exportValue: (a) => isoTime(a.lastSeenMs),
    render: (a) => (
      <span title={formatTimestamp(a.lastSeenMs)}>{formatCompactTime(a.lastSeenMs)}</span>
    ),
    width: 100,
  },
  {
    id: "status",
    header: "Status",
    sortValue: (a) => a.status,
    render: (a) => <Badge tone={STATUS_TONE[a.status]}>{STATUS_LABEL[a.status]}</Badge>,
    width: 120,
  },
];

function ScoreBreakdown({ a }: { a: SecurityAlert }) {
  return (
    <table className="score-table" aria-label="How the risk score was calculated">
      <tbody>
        <tr>
          <td>Rule {a.rule} base weight</td>
          <td className="mono">{formatWeight(RULE_BASE[a.rule])}</td>
        </tr>
        {a.signals.map((s, i) => (
          <tr key={`${s.label}:${i}`}>
            <td>{s.label}</td>
            <td className={`mono ${s.weight < 0 ? "score-table__minus" : ""}`}>
              {formatWeight(s.weight)}
            </td>
          </tr>
        ))}
        <tr className="score-table__total">
          <td>
            Risk score{scoreAddsUp(a) ? "" : " (limited to 0-100)"} = {SEVERITY_LABEL[a.severity]}
          </td>
          <td className="mono">{a.riskScore}</td>
        </tr>
      </tbody>
    </table>
  );
}

function AlertDetail({ a, onClose }: { a: SecurityAlert; onClose: () => void }) {
  const saving = useSecurityStore((s) => s.saving) === a.id;
  const decide = useSecurityStore((s) => s.decide);
  const [note, setNote] = useState("");
  const [trust, setTrust] = useState(false);
  const active = a.status === "open" || a.status === "acknowledged";

  const apply = (status: AlertStatus) =>
    void decide({
      id: a.id,
      status,
      note: note.trim() ? note.trim() : null,
      trustSubject: status === "dismissed" && trust,
    }).then((ok) => {
      if (ok) {
        setNote("");
        setTrust(false);
      }
    });

  return (
    <Card
      title={a.title}
      subtitle={`${a.rule} ${a.ruleName}`}
      actions={
        <button type="button" className="btn btn--ghost btn--sm" onClick={onClose}>
          Close
        </button>
      }
    >
      <div className="chip-row">
        <Badge tone={SEVERITY_TONE[a.severity]}>
          {SEVERITY_LABEL[a.severity]} risk {a.riskScore}/100
        </Badge>
        <Badge tone={STATUS_TONE[a.status]}>{STATUS_LABEL[a.status]}</Badge>
        {a.occurrences > 1 && <Badge tone="neutral">Seen {a.occurrences} times</Badge>}
      </div>
      <p style={{ fontSize: 13 }}>{a.explanation}</p>

      <div className="detail-section">
        <h3 className="detail-section__title">Why this score</h3>
        <ScoreBreakdown a={a} />
      </div>

      <div className="detail-section">
        <h3 className="detail-section__title">Evidence</h3>
        <dl className="kv">
          {a.evidence.map((e, i) => (
            <div key={`${e.label}:${i}`} style={{ display: "contents" }}>
              <dt>{e.label}</dt>
              <dd style={{ wordBreak: "break-all" }}>{e.value}</dd>
            </div>
          ))}
          <dt>First seen</dt>
          <dd>{formatTimestamp(a.occurredAtMs)}</dd>
          <dt>Last seen</dt>
          <dd>{formatTimestamp(a.lastSeenMs)}</dd>
          {a.resolvedAtMs != null && (
            <>
              <dt>Closed</dt>
              <dd>{formatTimestamp(a.resolvedAtMs)}</dd>
            </>
          )}
          {a.userDecision && (
            <>
              <dt>Your note</dt>
              <dd>{a.userDecision}</dd>
            </>
          )}
        </dl>
      </div>

      <div className="detail-section">
        <h3 className="detail-section__title">Suggested action</h3>
        <p style={{ fontSize: 13, margin: 0 }}>{a.suggestedAction}</p>
      </div>

      <div className="detail-section">
        <h3 className="detail-section__title">Your decision</h3>
        <input
          className="input"
          type="text"
          maxLength={200}
          placeholder="Optional note, e.g. 'my own build tool'"
          aria-label="Decision note"
          value={note}
          onChange={(e) => setNote(e.target.value)}
          style={{ width: "100%", marginBottom: 8 }}
        />
        <label className="check" style={{ marginBottom: 8 }}>
          <input type="checkbox" checked={trust} onChange={(e) => setTrust(e.target.checked)} />
          When dismissing, trust {trustScope(a.rule)} for {a.rule} (no further {a.rule} alerts about
          it until you remove the trust)
        </label>
        <div className="chip-row">
          {a.status === "open" && (
            <button
              type="button"
              className="btn btn--sm"
              disabled={saving}
              onClick={() => apply("acknowledged")}
            >
              Acknowledge
            </button>
          )}
          {active && (
            <button
              type="button"
              className="btn btn--sm"
              disabled={saving}
              onClick={() => apply("resolved")}
            >
              Resolve
            </button>
          )}
          {a.status !== "dismissed" && (
            <button
              type="button"
              className="btn btn--sm btn--ghost"
              disabled={saving}
              onClick={() => apply("dismissed")}
            >
              {trust ? "Dismiss and trust" : "Dismiss"}
            </button>
          )}
          {!active && (
            <button
              type="button"
              className="btn btn--sm btn--ghost"
              disabled={saving}
              onClick={() => apply("open")}
            >
              Reopen
            </button>
          )}
        </div>
        <p className="muted" style={{ fontSize: 11, marginBottom: 0 }}>
          A decision is only recorded in PortLens. Nothing is blocked, removed or changed on this
          PC.
        </p>
      </div>
    </Card>
  );
}

function RulesCard() {
  const suppressions = useSecurityStore((s) => s.suppressions);
  const remove = useSecurityStore((s) => s.removeSuppression);
  return (
    <>
      <Card title="Detection rules" subtitle="Deterministic and local; base weight in brackets">
        <ul className="event-list" aria-label="Detection rules">
          {(Object.keys(RULE_HELP) as RuleId[]).map((r) => (
            <li key={r}>
              <span className="mono muted">{r}</span>
              <span className="event-list__name" style={{ whiteSpace: "normal" }}>
                {RULE_HELP[r]}
              </span>
              <span className="event-list__time">+{RULE_BASE[r]}</span>
            </li>
          ))}
        </ul>
        <p className="muted" style={{ fontSize: 11, marginBottom: 0 }}>
          Connections and listeners open when PortLens started are the baseline and are not
          evaluated. Signature, location and loopback facts add or subtract weight; each alert shows
          its arithmetic.
        </p>
      </Card>
      <Card title="Trusted" subtitle="Rules you silenced for one program, port or startup entry">
        {suppressions.length === 0 ? (
          <p className="muted" style={{ margin: 0, fontSize: 12 }}>
            Nothing trusted. Dismissing an alert with &quot;trust&quot; adds an entry here.
          </p>
        ) : (
          <ul className="event-list" aria-label="Trusted programs">
            {suppressions.map((s) => (
              <li key={s.id}>
                <span className="mono muted">{s.rule}</span>
                <span className="event-list__name" title={s.subject}>
                  {s.subject}
                  {s.reason && <span className="muted"> {s.reason}</span>}
                </span>
                <button
                  type="button"
                  className="btn btn--ghost btn--sm"
                  onClick={() => void remove(s.id)}
                  aria-label={`Stop trusting ${s.subject} for ${s.rule}`}
                >
                  Remove
                </button>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </>
  );
}

export function SecurityView() {
  const summary = useSecurityStore((s) => s.summary);
  const alerts = useSecurityStore((s) => s.alerts);
  const error = useSecurityStore((s) => s.error);
  const statusFilter = useSecurityStore((s) => s.statusFilter);
  const minSeverity = useSecurityStore((s) => s.minSeverity);
  const setFilters = useSecurityStore((s) => s.setFilters);
  const [selectedId, setSelectedId] = useState<number | null>(null);

  const rows = useMemo(() => alerts ?? [], [alerts]);
  const selected = rows.find((a) => a.id === selectedId) ?? null;

  return (
    <div className="page">
      {error && <ErrorPanel error={error} title="Security data could not be read" />}

      <div className="grid grid--kpi">
        <KpiCard
          label="Active alerts"
          icon={ShieldAlert}
          value={summary ? String(summary.active) : null}
          hint="Open or acknowledged"
        />
        <KpiCard
          label="High and critical"
          icon={TriangleAlert}
          value={summary ? String(summary.high + summary.critical) : null}
          hint="Risk score 60 or more"
        />
        <KpiCard
          label="Medium"
          icon={ShieldQuestion}
          value={summary ? String(summary.medium) : null}
          hint="Risk score 40-59"
        />
        <KpiCard
          label="Low and info"
          icon={ShieldCheck}
          value={summary ? String(summary.low + summary.informational) : null}
          hint={
            summary?.lastAlertMs
              ? `Last alert ${formatCompactTime(summary.lastAlertMs)}`
              : "No alert raised yet"
          }
        />
      </div>

      <StatePanel variant="info" title="Detection is advisory">
        Rules flag behaviour worth a look. A risk score is prioritisation, not proof of malware;
        unsigned does not mean malicious and signed does not mean safe. PortLens never blocks or
        removes anything on its own.
      </StatePanel>

      <div className="split">
        <Card
          className="process-table"
          flush
          title="Alerts"
          subtitle="Newest activity first within each severity; repeats are counted on one alert"
        >
          {alerts == null ? (
            <div style={{ padding: 16 }}>
              <StatePanel variant="info" title="Loading alerts" />
            </div>
          ) : (
            <DataTable
              ariaLabel="Security alerts"
              exportKind="alerts"
              columns={COLUMNS}
              rows={rows}
              rowKey={(a) => String(a.id)}
              initialSort={{ columnId: "severity", direction: "desc" }}
              filterable
              filterPlaceholder="Filter by alert or program"
              toolbar={
                <>
                  <select
                    className="select"
                    aria-label="Status filter"
                    value={statusFilter}
                    onChange={(e) => setFilters({ statusFilter: e.target.value as StatusFilter })}
                  >
                    {STATUS_FILTERS.map((f) => (
                      <option key={f.id} value={f.id}>
                        {f.label}
                      </option>
                    ))}
                  </select>
                  <select
                    className="select"
                    aria-label="Severity filter"
                    value={minSeverity ?? "any"}
                    onChange={(e) =>
                      setFilters({
                        minSeverity: e.target.value === "any" ? null : (e.target.value as Severity),
                      })
                    }
                  >
                    {SEVERITY_FILTERS.map((f) => (
                      <option key={f.id} value={f.id}>
                        {f.label}
                      </option>
                    ))}
                  </select>
                </>
              }
              caption={(n) => `${n} shown`}
              emptyMessage={
                statusFilter === "active"
                  ? "No active alert. New connections, listeners and startup changes are evaluated as they appear."
                  : "No alert matches the filters"
              }
              selectedKey={selected ? String(selected.id) : null}
              onSelect={(a) => setSelectedId(a.id)}
            />
          )}
        </Card>
        <aside className="split__aside">
          {selected ? (
            <AlertDetail key={selected.id} a={selected} onClose={() => setSelectedId(null)} />
          ) : (
            <RulesCard />
          )}
        </aside>
      </div>
    </div>
  );
}
