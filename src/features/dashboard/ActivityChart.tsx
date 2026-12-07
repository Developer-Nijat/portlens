import { useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  type TooltipContentProps,
} from "recharts";

import { Card } from "../../components/shared/Card";
import { ErrorPanel } from "../../components/shared/StatePanel";
import { commands } from "../../lib/ipc";
import type { ActivityBucket } from "../../types/generated/ActivityBucket";
import type { AppError } from "../../types/generated/AppError";
import { bucketTotal } from "../timeline/timelineModel";

const HOURS = 24;
const REFRESH_MS = 60_000;

const SERIES = [
  { key: "processStarted", label: "Process starts", color: "var(--pl-chart-cpu)" },
  { key: "connectionsOpened", label: "New connections", color: "var(--pl-chart-mem)" },
  { key: "listeningChanges", label: "Port changes", color: "var(--pl-chart-port)" },
  { key: "startupChanges", label: "Startup changes", color: "var(--pl-chart-startup)" },
  { key: "deviceSessions", label: "Camera/mic", color: "var(--pl-chart-device)" },
  { key: "securityAlerts", label: "Alerts", color: "var(--pl-chart-alert)" },
] as const;

function hourLabel(ms: number): string {
  return new Date(ms).toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

function ActivityTooltip({ active, payload }: TooltipContentProps) {
  const b = payload?.[0]?.payload as ActivityBucket | undefined;
  if (!active || !b) return null;
  return (
    <div className="chart-tooltip tabular">
      <div className="muted">
        {hourLabel(b.startMs)} - {hourLabel(b.startMs + 3_600_000)}
      </div>
      <div>{b.processStarted} process starts</div>
      <div>{b.processExited} process exits</div>
      <div>{b.connectionsOpened} new TCP connections</div>
      <div>{b.listeningChanges} listening port changes</div>
      <div>{b.startupChanges} startup changes</div>
      <div>{b.deviceSessions} camera/microphone sessions</div>
      <div>{b.securityAlerts} alerts</div>
    </div>
  );
}

/** Hourly activity of the last 24 hours (FR-008), from the local history only. */
export function ActivityChart() {
  const [data, setData] = useState<ActivityBucket[] | null>(null);
  const [error, setError] = useState<AppError | null>(null);

  useEffect(() => {
    let disposed = false;
    const load = () =>
      commands.getActivityStats(HOURS).then(
        (d) => {
          if (disposed) return;
          setData(d);
          setError(null);
        },
        (e: unknown) => !disposed && setError(e as AppError),
      );
    void load();
    const timer = window.setInterval(() => void load(), REFRESH_MS);
    return () => {
      disposed = true;
      window.clearInterval(timer);
    };
  }, []);

  const total = data?.reduce((n, b) => n + bucketTotal(b), 0) ?? 0;

  return (
    <Card
      title="Activity, last 24 hours"
      subtitle={data ? `${total} events recorded on this PC` : "Loading"}
      actions={
        <div className="chart-legend">
          {SERIES.map((s) => (
            <span key={s.key}>
              <span className="chart-legend__swatch" style={{ background: s.color }} />
              {s.label}
            </span>
          ))}
        </div>
      }
    >
      {error ? (
        <ErrorPanel error={error} title="Activity history unavailable" />
      ) : (
        <div style={{ height: 200 }} role="img" aria-label="Events per hour over the last 24 hours">
          {data && (
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: -18 }}>
                <CartesianGrid stroke="var(--pl-chart-grid)" vertical={false} />
                <XAxis
                  dataKey="startMs"
                  tickFormatter={hourLabel}
                  stroke="var(--pl-text-faint)"
                  tick={{ fontSize: 11 }}
                  minTickGap={32}
                />
                <YAxis
                  allowDecimals={false}
                  stroke="var(--pl-text-faint)"
                  tick={{ fontSize: 11 }}
                />
                <Tooltip content={ActivityTooltip} cursor={{ fill: "var(--pl-chart-grid)" }} />
                {SERIES.map((s) => (
                  <Bar
                    key={s.key}
                    dataKey={s.key}
                    stackId="a"
                    fill={s.color}
                    isAnimationActive={false}
                  />
                ))}
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      )}
    </Card>
  );
}
