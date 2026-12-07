import { Badge } from "../../components/shared/Badge";
import { Card } from "../../components/shared/Card";
import { formatClock } from "../../lib/format";
import type { ProcessSnapshot } from "../../types/generated/ProcessSnapshot";

const VISIBLE_EVENTS = 40;

export function RecentProcessEvents({ snapshot }: { snapshot: ProcessSnapshot }) {
  const { summary, recentEvents } = snapshot;
  return (
    <Card
      title="Recent starts and exits"
      subtitle={`Since PortLens started: ${summary.startedSinceLaunch} started, ${summary.exitedSinceLaunch} exited`}
    >
      {recentEvents.length === 0 ? (
        <p className="muted" style={{ margin: 0, fontSize: 12 }}>
          No process has started or exited since the first snapshot. Processes that were already
          running are the baseline and are not reported as new.
        </p>
      ) : (
        <ul className="event-list" aria-label="Recent process events">
          {recentEvents.slice(0, VISIBLE_EVENTS).map((e) => (
            <li key={`${e.kind}:${e.uid}:${e.occurredAtMs}`}>
              <Badge tone={e.kind === "started" ? "success" : "neutral"}>
                {e.kind === "started" ? "Start" : "Exit"}
              </Badge>
              <span className="event-list__name" title={e.executablePath ?? e.name}>
                {e.name} <span className="muted">PID {e.pid}</span>
              </span>
              <span
                className="event-list__time"
                title={e.approximateTime ? "Detection time; the exact time is not available" : ""}
              >
                {e.approximateTime ? "~" : ""}
                {formatClock(e.occurredAtMs)}
              </span>
            </li>
          ))}
        </ul>
      )}
      <p className="muted" style={{ margin: "12px 0 0", fontSize: 11 }}>
        Select a process to see its details. Exit times are detection times (snapshots every few
        seconds); processes that start and exit between two snapshots are not seen.
      </p>
    </Card>
  );
}
