import { CircleCheck, RotateCcw, Save } from "lucide-react";
import { useMemo, useState } from "react";

import { Card } from "../../components/shared/Card";
import { ErrorPanel, StatePanel } from "../../components/shared/StatePanel";
import { formatBytes, formatTimestamp } from "../../lib/format";
import { describePrivileges } from "../../lib/privileges";
import {
  SETTINGS_LIMITS,
  useSettingsStore,
  validateSettings,
  type NumericSettingKey,
} from "../../stores/settingsStore";
import { useSystemStore } from "../../stores/systemStore";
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
          help="TCP/UDP table refresh, used from phase 3"
          unit="s"
          draft={draft}
          error={errors.networkRefreshSecs}
          onChange={setNumber}
        />
        <NumberField
          id="processRefreshSecs"
          label="Process refresh interval"
          help="Process list refresh, used from phase 2"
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
              Off by default: command lines can contain passwords, tokens and file paths.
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
              Desktop notifications for new alerts, used from phase 9.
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
              Monitoring still works, but history and settings cannot be saved. See the log file for
              the reason.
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
