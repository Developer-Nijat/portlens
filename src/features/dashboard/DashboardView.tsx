import {
  Boxes,
  Cable,
  Camera,
  Clock,
  Cpu,
  MemoryStick,
  Network,
  Radio,
  Rocket,
} from "lucide-react";

import { Card } from "../../components/shared/Card";
import { KpiCard } from "../../components/shared/KpiCard";
import { ErrorPanel, StatePanel } from "../../components/shared/StatePanel";
import { formatBytes, formatDuration, formatPercent } from "../../lib/format";
import { useNetworkStore } from "../../stores/networkStore";
import { usePrivacyStore } from "../../stores/privacyStore";
import { useProcessStore } from "../../stores/processStore";
import { useSystemStore } from "../../stores/systemStore";
import { ActivityChart } from "./ActivityChart";
import { ModuleStatusTable } from "./ModuleStatusTable";
import { ResourceChart } from "./ResourceChart";
import { SystemOverviewCard } from "./SystemOverviewCard";

export function DashboardView() {
  const metrics = useSystemStore((s) => s.metrics);
  const metricsError = useSystemStore((s) => s.metricsError);
  const appStatus = useSystemStore((s) => s.appStatus);
  const latest = metrics.at(-1);
  const processes = useProcessStore((s) => s.summary);
  const net = useNetworkStore((s) => s.summary);
  const startup = usePrivacyStore((s) => s.startup);
  const devices = usePrivacyStore((s) => s.devices);
  const devicesInUse =
    devices?.devices.flatMap((d) => d.apps.filter((a) => a.inUse).map((a) => a.displayName)) ?? [];
  const newStartup = startup?.items.filter((i) => i.addedSinceBaseline).length ?? 0;

  return (
    <div className="page">
      {metricsError && <ErrorPanel error={metricsError} title="Live metrics are unavailable" />}

      <div className="grid grid--kpi">
        <KpiCard
          label="CPU"
          icon={Cpu}
          value={latest?.cpuPercent != null ? formatPercent(latest.cpuPercent) : null}
          meter={latest?.cpuPercent ?? null}
          meterColor="var(--pl-chart-cpu)"
          hint={
            latest && latest.cpuPercent == null
              ? "Needs a second sample"
              : "System-wide utilisation"
          }
        />
        <KpiCard
          label="Memory"
          icon={MemoryStick}
          value={latest ? formatPercent(latest.memory.usedPercent) : null}
          meter={latest?.memory.usedPercent ?? null}
          meterColor="var(--pl-chart-mem)"
          hint={
            latest
              ? `${formatBytes(latest.memory.totalBytes - latest.memory.availableBytes)} of ${formatBytes(latest.memory.totalBytes)}`
              : undefined
          }
        />
        <KpiCard
          label="Uptime"
          icon={Clock}
          value={latest ? formatDuration(latest.uptimeMs) : null}
          hint="Since last Windows start"
        />
        <KpiCard
          label="Processes"
          icon={Boxes}
          value={processes ? String(processes.total) : null}
          hint={
            processes
              ? processes.accessDenied > 0
                ? `${processes.accessDenied} with limited access`
                : "All with full metadata"
              : "Waiting for the first snapshot"
          }
        />
        <KpiCard
          label="TCP connections"
          icon={Network}
          value={net ? String(net.tcpConnections) : null}
          hint={net ? `${net.tcpEstablished} established` : "Waiting for the first snapshot"}
        />
        <KpiCard
          label="Listening ports"
          icon={Cable}
          value={net ? String(net.listeningPorts) : null}
          hint={net ? `${net.networkProcesses} processes use the network` : undefined}
        />
        <KpiCard
          label="UDP endpoints"
          icon={Radio}
          value={net ? String(net.udpEndpoints) : null}
          hint={
            net
              ? `${net.openedSinceLaunch} opened, ${net.closedSinceLaunch} closed since start`
              : undefined
          }
        />
        <KpiCard
          label="Startup items"
          icon={Rocket}
          value={startup ? String(startup.items.length) : null}
          hint={
            startup
              ? newStartup > 0
                ? `${newStartup} added since the first scan`
                : "No new items since the first scan"
              : "Waiting for the first scan"
          }
        />
        <KpiCard
          label="Camera / microphone"
          icon={Camera}
          value={devices ? (devicesInUse.length > 0 ? "In use" : "Idle") : null}
          hint={
            devices
              ? devicesInUse.length > 0
                ? devicesInUse.join(", ")
                : "As recorded by Windows (limited visibility)"
              : undefined
          }
        />
      </div>

      <div className="grid grid--2-1">
        <Card
          title="Resource usage"
          subtitle="Live, sampled by the Rust engine"
          actions={
            <div className="chart-legend">
              <span>
                <span
                  className="chart-legend__swatch"
                  style={{ background: "var(--pl-chart-cpu)" }}
                />
                CPU
              </span>
              <span>
                <span
                  className="chart-legend__swatch"
                  style={{ background: "var(--pl-chart-mem)" }}
                />
                Memory
              </span>
            </div>
          }
        >
          {metrics.length < 2 ? (
            <div className="muted" style={{ height: 240, display: "grid", placeItems: "center" }}>
              Collecting samples
            </div>
          ) : (
            <ResourceChart metrics={metrics} />
          )}
        </Card>
        <SystemOverviewCard />
      </div>

      <ActivityChart />

      <div className="grid grid--2">
        <Card title="Engine status" subtitle="What this build monitors today" flush>
          {appStatus.status === "ready" && <ModuleStatusTable modules={appStatus.data.modules} />}
          {appStatus.status === "error" && (
            <div style={{ padding: 16 }}>
              <ErrorPanel error={appStatus.error} />
            </div>
          )}
        </Card>
        <Card title="Recent security events">
          <StatePanel variant="planned" title="Security detection arrives in phase 7">
            Alerts will appear here with the rule that fired, the evidence and an explainable risk
            score. PortLens does not show sample or placeholder alerts.
          </StatePanel>
          <div style={{ marginTop: 12 }}>
            <StatePanel variant="info" title="Detection is advisory">
              A risk score prioritises what to look at. It is not proof of malware, and a valid
              signature is not proof of safety.
            </StatePanel>
          </div>
        </Card>
      </div>
    </div>
  );
}
