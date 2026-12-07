import { useMemo } from "react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  type TooltipContentProps,
} from "recharts";

import { formatClock, formatPercent } from "../../lib/format";
import type { SystemMetrics } from "../../types/generated/SystemMetrics";

interface Point {
  t: number;
  cpu: number | null;
  mem: number;
}

export function toChartPoints(metrics: readonly SystemMetrics[]): Point[] {
  return metrics.map((m) => ({ t: m.collectedAtMs, cpu: m.cpuPercent, mem: m.memory.usedPercent }));
}

function ChartTooltip({ active, payload, label }: TooltipContentProps) {
  if (!active || !payload?.length || typeof label !== "number") return null;
  const p = payload[0]?.payload as Point | undefined;
  if (!p) return null;
  return (
    <div className="chart-tooltip tabular">
      <div className="muted">{formatClock(label)}</div>
      <div>CPU {formatPercent(p.cpu)}</div>
      <div>RAM {formatPercent(p.mem)}</div>
    </div>
  );
}

export function ResourceChart({ metrics }: { metrics: readonly SystemMetrics[] }) {
  const data = useMemo(() => toChartPoints(metrics), [metrics]);
  return (
    <div style={{ height: 240 }} role="img" aria-label="CPU and memory usage over time">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: -12 }}>
          <defs>
            <linearGradient id="pl-cpu" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="var(--pl-chart-cpu)" stopOpacity={0.35} />
              <stop offset="100%" stopColor="var(--pl-chart-cpu)" stopOpacity={0} />
            </linearGradient>
            <linearGradient id="pl-mem" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="var(--pl-chart-mem)" stopOpacity={0.25} />
              <stop offset="100%" stopColor="var(--pl-chart-mem)" stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid stroke="var(--pl-chart-grid)" vertical={false} />
          <XAxis
            dataKey="t"
            type="number"
            domain={["dataMin", "dataMax"]}
            tickFormatter={formatClock}
            stroke="var(--pl-text-faint)"
            tick={{ fontSize: 11 }}
            minTickGap={48}
          />
          <YAxis
            domain={[0, 100]}
            ticks={[0, 25, 50, 75, 100]}
            tickFormatter={(v: number) => `${v}%`}
            stroke="var(--pl-text-faint)"
            tick={{ fontSize: 11 }}
          />
          <Tooltip content={ChartTooltip} />
          <Area
            type="monotone"
            dataKey="mem"
            stroke="var(--pl-chart-mem)"
            strokeWidth={1.5}
            fill="url(#pl-mem)"
            isAnimationActive={false}
          />
          <Area
            type="monotone"
            dataKey="cpu"
            stroke="var(--pl-chart-cpu)"
            strokeWidth={1.75}
            fill="url(#pl-cpu)"
            connectNulls={false}
            isAnimationActive={false}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}
