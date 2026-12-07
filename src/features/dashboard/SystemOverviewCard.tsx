import { Card } from "../../components/shared/Card";
import { ErrorPanel, StatePanel } from "../../components/shared/StatePanel";
import { formatBuild, formatBytes, formatTimestamp, MISSING } from "../../lib/format";
import { useSystemStore } from "../../stores/systemStore";

const ARCH_LABEL = { x64: "x64", x86: "x86", arm64: "ARM64", unknown: "Unknown" } as const;

export function SystemOverviewCard() {
  const info = useSystemStore((s) => s.info);

  return (
    <Card title="System" subtitle="Collected from Windows APIs on this machine">
      {info.status === "error" && (
        <ErrorPanel error={info.error} title="System information unavailable" />
      )}
      {(info.status === "idle" || info.status === "loading") && (
        <div className="muted">Reading system information</div>
      )}
      {info.status === "ready" && (
        <>
          {!info.data.os.isSupported && (
            <div style={{ marginBottom: 12 }}>
              <StatePanel variant="warning" title="Unsupported Windows version" code="PL-SYS-001">
                PortLens targets Windows 11, with Windows 10 as a compatibility target. Some data
                may be missing on this build.
              </StatePanel>
            </div>
          )}
          <dl className="kv">
            <dt>Operating system</dt>
            <dd>
              {info.data.os.productName}
              {info.data.os.displayVersion ? ` ${info.data.os.displayVersion}` : ""}
            </dd>
            <dt>Build</dt>
            <dd className="mono">{formatBuild(info.data.os.buildNumber, info.data.os.ubr)}</dd>
            <dt>Edition</dt>
            <dd>{info.data.os.editionId ?? MISSING}</dd>
            <dt>Architecture</dt>
            <dd>{ARCH_LABEL[info.data.hardware.architecture]}</dd>
            <dt>Logical processors</dt>
            <dd className="tabular">{info.data.hardware.logicalProcessors}</dd>
            <dt>Physical memory</dt>
            <dd className="tabular">{formatBytes(info.data.hardware.totalPhysicalMemoryBytes)}</dd>
            <dt>Computer name</dt>
            <dd className="mono">{info.data.computerName ?? MISSING}</dd>
            <dt>Last boot</dt>
            <dd className="tabular">{formatTimestamp(info.data.bootTimeMs)}</dd>
          </dl>
        </>
      )}
    </Card>
  );
}
