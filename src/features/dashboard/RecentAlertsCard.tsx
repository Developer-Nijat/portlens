import { Badge } from "../../components/shared/Badge";
import { Card } from "../../components/shared/Card";
import { ErrorPanel, StatePanel } from "../../components/shared/StatePanel";
import { formatCompactTime, formatTimestamp } from "../../lib/format";
import { useSecurityStore } from "../../stores/securityStore";
import { useUiStore } from "../../stores/uiStore";
import { SEVERITY_LABEL, SEVERITY_TONE, alertProgram } from "../security/securityModel";

/** Newest active alerts from the rule engine. Never sample data. */
export function RecentAlertsCard() {
  const recent = useSecurityStore((s) => s.recent);
  const summary = useSecurityStore((s) => s.summary);
  const error = useSecurityStore((s) => s.error);
  const navigate = useUiStore((s) => s.navigate);

  return (
    <Card
      title="Recent security alerts"
      subtitle={
        summary
          ? `${summary.active} active (${summary.high + summary.critical} high or critical)`
          : null
      }
      actions={
        <button
          type="button"
          className="btn btn--ghost btn--sm"
          onClick={() => navigate("security")}
        >
          Security Center
        </button>
      }
    >
      {error && <ErrorPanel error={error} title="Alerts could not be read" />}
      {recent == null && !error && <StatePanel variant="info" title="Loading alerts" />}
      {recent != null && recent.length === 0 && (
        <p className="muted" style={{ margin: 0, fontSize: 12 }}>
          No active alert. New connections, listening ports and startup changes are checked by six
          local rules as they appear.
        </p>
      )}
      {recent != null && recent.length > 0 && (
        <ul className="event-list" aria-label="Recent security alerts">
          {recent.map((a) => (
            <li key={a.id}>
              <Badge tone={SEVERITY_TONE[a.severity]}>
                {SEVERITY_LABEL[a.severity]} {a.riskScore}
              </Badge>
              <span className="event-list__name" title={a.explanation}>
                {a.title} <span className="muted">{alertProgram(a)}</span>
              </span>
              <span className="event-list__time" title={formatTimestamp(a.lastSeenMs)}>
                {formatCompactTime(a.lastSeenMs)}
              </span>
            </li>
          ))}
        </ul>
      )}
      <p className="muted" style={{ fontSize: 11, marginBottom: 0, marginTop: 8 }}>
        A risk score prioritises what to look at. It is not proof of malware, and a valid signature
        is not proof of safety.
      </p>
    </Card>
  );
}
