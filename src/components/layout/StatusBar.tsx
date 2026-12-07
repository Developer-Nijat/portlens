import { Database } from "lucide-react";

import { formatClock } from "../../lib/format";
import { useSystemStore } from "../../stores/systemStore";
import { StatusDot } from "../shared/Badge";

export function StatusBar() {
  const appStatus = useSystemStore((s) => s.appStatus);
  const lastSample = useSystemStore((s) => s.metrics.at(-1)?.collectedAtMs);

  const db = appStatus.status === "ready" ? appStatus.data.database : null;
  const dbText =
    appStatus.status !== "ready"
      ? "Database: checking"
      : db
        ? `SQLite v${db.schemaVersion} | ${db.journalMode.toUpperCase()}${db.integrityOk ? "" : " | integrity check failed"}`
        : "Database unavailable (PL-DB-001)";
  const dbTone = appStatus.status !== "ready" ? "neutral" : db?.integrityOk ? "success" : "danger";

  return (
    <footer className="statusbar">
      <span className="statusbar__item">
        <StatusDot tone={dbTone} />
        <Database size={12} aria-hidden />
        {dbText}
      </span>
      <span className="statusbar__spacer" />
      {lastSample != null && (
        <span className="statusbar__item tabular">Last sample {formatClock(lastSample)}</span>
      )}
      {appStatus.status === "ready" && (
        <span className="statusbar__item">PortLens {appStatus.data.appVersion}</span>
      )}
    </footer>
  );
}
