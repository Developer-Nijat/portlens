import { CircleCheck, Eraser, RotateCcw, Save } from "lucide-react";
import { useEffect, useMemo, useState } from "react";

import { Card } from "../../components/shared/Card";
import { Dialog } from "../../components/shared/Dialog";
import { ErrorPanel, StatePanel } from "../../components/shared/StatePanel";
import { commands, toAppError } from "../../lib/ipc";
import { formatBytes, formatTimestamp } from "../../lib/format";
import { describePrivileges } from "../../lib/privileges";
import {
  SETTINGS_LIMITS,
  useSettingsStore,
  validateSettings,
  type NumericSettingKey,
} from "../../stores/settingsStore";
import { useStorageStore } from "../../stores/storageStore";
import { useSystemStore } from "../../stores/systemStore";
import type { AppError } from "../../types/generated/AppError";
import type { AppSettings } from "../../types/generated/AppSettings";

interface NumberFieldProps {
  id: NumericSettingKey;
  label: string;
  help: string;
  unit: string;
  draft: AppSettings;
  error: string | undefined;
  onChange: (key: NumericSettingKey, value: number) => void;
}

function NumberField({ id, label, help, unit, draft, error, onChange }: NumberFieldProps) {
  const { min, max } = SETTINGS_LIMITS[id];
  return (
    <div className="field">
      <div>
        <label className="field__label" htmlFor={id}>
          {label}
        </label>
        <div className="field__help">
          {help} ({min}-{max} {unit})
        </div>
        {error && <div className="field__error">{error}</div>}
      </div>
      <input
        id={id}
        className="input tabular"
        type="number"
        min={min}
        max={max}
        step={1}
        value={draft[id]}
        aria-invalid={error ? true : undefined}
        onChange={(e) => onChange(id, e.target.valueAsNumber)}
      />
    </div>
  );
}

const TABLE_LABELS: Record<string, string> = {
  processes: "Process instances",
  process_events: "Process and port events",
  connections: "Connections",
  security_events: "Security alerts",
  startup_events: "Startup item changes",
  startup_items: "Startup items",
  device_usage: "Camera/microphone sessions",
  signature_cache: "Hash and signature cache",
  alert_suppressions: "Trusted items",
  firewall_rules: "PortLens firewall rules",
  firewall_actions: "Firewall change log",
  app_settings: "Settings",
};

/** Shown only when the database file is damaged: keep it aside and start a new one. */
function DatabaseRecovery() {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<AppError | null>(null);
  const cancel = () => {
    setOpen(false);
    setError(null);
  };
  const recover = async () => {
    setBusy(true);
    setError(null);
    try {
      // PortLens restarts right after the file is moved; this view goes away with it.
      await commands.recoverDatabase();
    } catch (e) {
      setError(toAppError(e));
      setBusy(false);
    }
  };
  return (
    <>
      <div style={{ marginTop: 12 }}>
        <button type="button" className="btn" onClick={() => setOpen(true)}>
          Start with a new database
        </button>
      </div>
      {open && (
        <Dialog
          title="Start with a new database?"
          onCancel={cancel}
          busy={busy}
          actions={
            <>
              <button
                type="button"
                className="btn btn--ghost"
                onClick={cancel}
                disabled={busy}
                data-autofocus
              >
                Cancel
              </button>
              <button type="button" className="btn btn--primary" onClick={recover} disabled={busy}>
                {busy ? "Restarting..." : "Keep the damaged file and restart"}
              </button>
            </>
          }
        >
          <p>
            The database file is damaged, so PortLens cannot read its history or settings. PortLens
            will rename the file to <span className="mono">portlens.damaged-&lt;time&gt;.db</span>{" "}
            in the same folder (nothing is deleted) and restart with a new, empty database.
          </p>
          <p>
            History, alerts, trusted items and settings from the damaged file will not be shown.
          </p>
          {error && <ErrorPanel error={error} />}
        </Dialog>
      )}
    </>
  );
}

function RetentionCard() {
  const info = useStorageStore((s) => s.info);
  const error = useStorageStore((s) => s.error);
  const cleaning = useStorageStore((s) => s.cleaning);

  useEffect(() => {
    void useStorageStore.getState().load();
  }, []);

  const r = info?.lastRetention;
  return (
    <Card
      title="History retention"
      subtitle={
        info
          ? `Rows older than ${info.retentionDays} days are deleted at start-up and every hour`
          : "Rows stored per table"
      }
      actions={
        <button
          type="button"
          className="btn btn--sm"
          disabled={cleaning || !info}
          onClick={() => void useStorageStore.getState().cleanupNow()}
        >
          <Eraser size={13} aria-hidden /> {cleaning ? "Cleaning up" : "Apply now"}
        </button>
      }
    >
      {error && <ErrorPanel error={error} />}
      {info && (
        <>
          <table className="table" aria-label="Stored rows per table">
            <thead>
              <tr>
                <th>
                  <span className="th-static">Data</span>
                </th>
                <th className="align-right">
                  <span className="th-static">Rows</span>
                </th>
                <th>
                  <span className="th-static">Retention</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {info.tables.map((t) => (
                <tr key={t.table}>
                  <td title={t.table}>{TABLE_LABELS[t.table] ?? t.table}</td>
                  <td className="align-right tabular">{t.rows.toLocaleString()}</td>
                  <td className="muted">{t.prunedByRetention ? "Pruned" : "Kept"}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="field__help" style={{ marginTop: 12 }}>
            {info.lastRetentionAtMs != null && r
              ? `Last run ${formatTimestamp(info.lastRetentionAtMs)}: ${
                  r.processEvents +
                  r.connections +
                  r.processes +
                  r.securityEvents +
                  r.startupEvents +
                  r.deviceSessions +
                  r.startupItems
                } rows deleted.`
              : "Retention has not run yet in this session."}{" "}
            Process instances still referenced by newer events are kept. Change the number of days
            above and save to keep more or less history.
          </p>
        </>
      )}
    </Card>
  );
}

export function SettingsView() {
  const { saved, loadError, saveError, saving, save } = useSettingsStore();
  const appStatus = useSystemStore((s) => s.appStatus);
  const [draft, setDraft] = useState<AppSettings | null>(saved);
  const [justSaved, setJustSaved] = useState(false);

  // Adopt the stored settings when they first arrive or change elsewhere
  // (render-time adjustment, see react.dev "You might not need an effect").
  const [base, setBase] = useState<AppSettings | null>(saved);
  if (saved !== base) {
    setBase(saved);
    setDraft(saved);
  }

  const errors = useMemo(() => (draft ? validateSettings(draft) : {}), [draft]);
  const dirty = draft != null && saved != null && JSON.stringify(draft) !== JSON.stringify(saved);
  const valid = Object.keys(errors).length === 0;

  if (loadError) return <ErrorPanel error={loadError} title="Settings could not be loaded" />;
  if (!draft) return <div className="muted">Loading settings</div>;

  const setNumber = (key: NumericSettingKey, value: number) => {
    setJustSaved(false);
    setDraft({ ...draft, [key]: Number.isFinite(value) ? value : 0 });
  };
  const setBool = (key: "recordCommandLines" | "notificationsEnabled", value: boolean) => {
    setJustSaved(false);
    setDraft({ ...draft, [key]: value });
  };
  const onSave = async () => {
    if (await save(draft)) setJustSaved(true);
  };

  const status = appStatus.status === "ready" ? appStatus.data : null;
  const priv = describePrivileges(status?.privileges);

  return (
    <div className="page" style={{ maxWidth: 1100 }}>
      <Card
        title="Monitoring"
        subtitle="How often PortLens samples Windows. Shorter intervals cost more CPU."
        actions={
          <>
            {justSaved && !dirty && (
              <span className="notice notice--success">
                <CircleCheck size={14} aria-hidden /> Saved
              </span>
            )}
            <button
              type="button"
              className="btn btn--sm btn--ghost"
              disabled={!dirty || saving}
              onClick={() => setDraft(saved)}
            >
              <RotateCcw size={13} aria-hidden /> Revert
            </button>
            <button
              type="button"
              className="btn btn--sm btn--primary"
              disabled={!dirty || !valid || saving}
              onClick={onSave}
            >
              <Save size={13} aria-hidden /> {saving ? "Saving" : "Save changes"}
            </button>
          </>
        }
      >
        {saveError && <ErrorPanel error={saveError} title="Settings were not saved" />}
        <NumberField
          id="metricsRefreshSecs"
          label="System metrics interval"
          help="CPU and memory sampling"
          unit="s"
          draft={draft}
          error={errors.metricsRefreshSecs}
          onChange={setNumber}
        />
        <NumberField
          id="networkRefreshSecs"
          label="Network refresh interval"
          help="TCP/UDP table refresh and connection history"
          unit="s"
          draft={draft}
          error={errors.networkRefreshSecs}
          onChange={setNumber}
        />
        <NumberField
          id="processRefreshSecs"
          label="Process refresh interval"
          help="Process list refresh and start/exit detection"
          unit="s"
          draft={draft}
          error={errors.processRefreshSecs}
          onChange={setNumber}
        />
        <NumberField
          id="retentionDays"
          label="History retention"
          help="Local history older than this is deleted in batches"
          unit="days"
          draft={draft}
          error={errors.retentionDays}
          onChange={setNumber}
        />
        <div className="field">
          <div>
            <label className="field__label" htmlFor="recordCommandLines">
              Record process command lines
            </label>
            <div className="field__help">
              Off by default: command lines can contain passwords, tokens and file paths. This
              version never reads command lines, so the switch has no effect yet.
            </div>
          </div>
          <input
            id="recordCommandLines"
            className="toggle"
            type="checkbox"
            role="switch"
            checked={draft.recordCommandLines}
            onChange={(e) => setBool("recordCommandLines", e.target.checked)}
          />
        </div>
        <div className="field">
          <div>
            <label className="field__label" htmlFor="notificationsEnabled">
              Notifications
            </label>
            <div className="field__help">
              In-app notifications for new security alerts, and a taskbar flash when PortLens is in
              the background.
            </div>
          </div>
          <input
            id="notificationsEnabled"
            className="toggle"
            type="checkbox"
            role="switch"
            checked={draft.notificationsEnabled}
            onChange={(e) => setBool("notificationsEnabled", e.target.checked)}
          />
        </div>
      </Card>

      <div className="grid grid--2">
        <Card title="Local storage" subtitle="All monitoring data stays on this computer">
          {appStatus.status === "error" && <ErrorPanel error={appStatus.error} />}
          {status && !status.database && (
            <StatePanel variant="error" title="Database unavailable" code="PL-DB-001">
              Monitoring still works, but history and settings cannot be saved.{" "}
              {status.databaseRecoverable
                ? "The database file is damaged."
                : "See the log file for the reason."}
              {status.databaseRecoverable && <DatabaseRecovery />}
            </StatePanel>
          )}
          {status?.database && (
            <dl className="kv">
              <dt>Location</dt>
              <dd className="mono" title={status.database.location}>
                {status.database.location}
              </dd>
              <dt>Schema</dt>
              <dd className="tabular">
                v{status.database.schemaVersion} (latest v{status.database.latestSchemaVersion})
              </dd>
              <dt>Journal mode</dt>
              <dd>{status.database.journalMode.toUpperCase()}</dd>
              <dt>Foreign keys</dt>
              <dd>{status.database.foreignKeys ? "Enforced" : "Off"}</dd>
              <dt>Integrity</dt>
              <dd>{status.database.integrityOk ? "OK (quick_check)" : "Check failed"}</dd>
              <dt>Size</dt>
              <dd className="tabular">{formatBytes(status.database.sizeBytes)}</dd>
            </dl>
          )}
        </Card>
        <RetentionCard />
        <Card title="Privacy and permissions">
          <dl className="kv">
            <dt>Running as</dt>
            <dd>{status ? priv.label : "-"}</dd>
            <dt>Network access</dt>
            <dd>None. PortLens makes no outbound connections.</dd>
            <dt>Telemetry</dt>
            <dd>None</dd>
            <dt>Started</dt>
            <dd className="tabular">{status ? formatTimestamp(status.startedAtMs) : "-"}</dd>
          </dl>
          <p className="field__help" style={{ marginTop: 12 }}>
            {priv.explanation}
          </p>
        </Card>
      </div>
    </div>
  );
}
