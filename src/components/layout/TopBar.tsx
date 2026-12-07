import { Cpu, MemoryStick } from "lucide-react";

import { getView } from "../../app/navigation";
import { formatPercent } from "../../lib/format";
import { describePrivileges } from "../../lib/privileges";
import { useSystemStore } from "../../stores/systemStore";
import { useUiStore } from "../../stores/uiStore";
import { Badge } from "../shared/Badge";

export function TopBar() {
  const view = getView(useUiStore((s) => s.activeView));
  const latest = useSystemStore((s) => s.metrics.at(-1));
  const appStatus = useSystemStore((s) => s.appStatus);
  const privileges = appStatus.status === "ready" ? appStatus.data.privileges : null;
  const priv = describePrivileges(privileges);

  return (
    <header className="topbar">
      <div>
        <h1 className="topbar__title">{view.label}</h1>
        <div className="topbar__subtitle">{view.subtitle}</div>
      </div>
      <div className="topbar__spacer" />
      <div className="topbar__metrics tabular" aria-label="Live resource usage">
        <span title="System CPU utilisation">
          <Cpu size={13} aria-hidden /> CPU {formatPercent(latest?.cpuPercent)}
        </span>
        <span title="Physical memory in use">
          <MemoryStick size={13} aria-hidden /> RAM {formatPercent(latest?.memory.usedPercent)}
        </span>
      </div>
      {appStatus.status === "ready" && (
        <span title={priv.explanation}>
          <Badge tone={priv.tone}>{priv.label}</Badge>
        </span>
      )}
    </header>
  );
}
