import { Camera, Mic, RefreshCw } from "lucide-react";
import { useMemo, useState } from "react";

import { Badge } from "../../components/shared/Badge";
import { Card } from "../../components/shared/Card";
import { DataTable, type Column } from "../../components/shared/DataTable";
import { ErrorPanel, StatePanel } from "../../components/shared/StatePanel";
import { formatClock, formatDate, formatTimestamp } from "../../lib/format";
import { lookupIntel, useIntelStore } from "../../stores/intelStore";
import { usePrivacyStore } from "../../stores/privacyStore";
import type { DeviceStatus } from "../../types/generated/DeviceStatus";
import type { ExecutableInfo } from "../../types/generated/ExecutableInfo";
import type { StartupInventory } from "../../types/generated/StartupInventory";
import type { StartupItem } from "../../types/generated/StartupItem";
import { SIGNATURE_HELP, SIGNATURE_LABEL, SIGNATURE_TONE } from "../processes/signatureModel";
import {
  AVAILABILITY_LABEL,
  AVAILABILITY_TONE,
  CHANGE_LABEL,
  CHANGE_TONE,
  SOURCE_FILTERS,
  SOURCE_LABEL,
  consentLabel,
  enabledLabel,
  filterStartup,
  sortUsage,
  type SourceFilter,
} from "./privacyModel";

const VISIBLE_APPS = 8;

function DeviceCard({ d }: { d: DeviceStatus }) {
  const Icon = d.device === "camera" ? Camera : Mic;
  const title = d.device === "camera" ? "Camera" : "Microphone";
  const apps = sortUsage(d.apps);
  const inUse = apps.filter((a) => a.inUse);
  return (
    <Card
      title={title}
      subtitle="Limited visibility: what Windows recorded in its privacy settings"
      actions={<Icon size={16} aria-hidden />}
    >
      {d.availability !== "available" ? (
        <StatePanel variant="info" title={AVAILABILITY_LABEL[d.availability]} code="PL-PRIV-001">
          {d.detail ?? "No usage metadata is available for this device."}
        </StatePanel>
      ) : (
        <>
          <div className="chip-row">
            {inUse.length > 0 ? (
              <Badge tone="danger">In use by {inUse.map((a) => a.displayName).join(", ")}</Badge>
            ) : (
              <Badge tone="neutral">Not in use according to Windows</Badge>
            )}
            <Badge tone="neutral">Your setting: {consentLabel(d.userConsent)}</Badge>
            <Badge tone="neutral">Device setting: {consentLabel(d.systemConsent)}</Badge>
          </div>
          {apps.length === 0 ? (
            <p className="muted" style={{ fontSize: 12, marginBottom: 0 }}>
              Windows has no recorded use of this device.
            </p>
          ) : (
            <ul className="event-list" aria-label={`${title} usage`} style={{ marginTop: 8 }}>
              {apps.slice(0, VISIBLE_APPS).map((a) => (
                <li key={a.appId}>
                  <Badge tone={a.inUse ? "danger" : a.stale ? "warning" : "neutral"}>
                    {a.inUse ? "Now" : a.stale ? "No stop" : "Last"}
                  </Badge>
                  <span className="event-list__name" title={a.appId}>
                    {a.displayName}{" "}
                    <span className="muted">{a.packaged ? "Store app" : "Desktop app"}</span>
                  </span>
                  <span
                    className="event-list__time"
                    title={`Started ${formatTimestamp(a.lastStartMs)}${
                      a.lastStopMs ? `, stopped ${formatTimestamp(a.lastStopMs)}` : ""
                    }${
                      a.stale
                        ? ". Windows recorded no stop, but the program is not running: the session ended without being reported."
                        : ""
                    }`}
                  >
                    {formatDate(a.lastStartMs)}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </Card>
  );
}

function signatureCell(i: ExecutableInfo | undefined) {
  if (!i) return <span className="muted">-</span>;
  return i.signature.publisher ? (
    <span title={SIGNATURE_LABEL[i.signature.status]}>{i.signature.publisher}</span>
  ) : (
    <Badge tone={SIGNATURE_TONE[i.signature.status]}>{SIGNATURE_LABEL[i.signature.status]}</Badge>
  );
}

function columns(byPath: Record<string, ExecutableInfo>): Column<StartupItem>[] {
  return [
    {
      id: "name",
      header: "Name",
      sortValue: (i) => i.name.toLowerCase(),
      render: (i) => (
        <span className="cell-name">
          {i.addedSinceBaseline && <Badge tone="warning">New</Badge>}
          <span>{i.name}</span>
        </span>
      ),
    },
    {
      id: "source",
      header: "Source",
      sortValue: (i) => SOURCE_LABEL[i.source],
      render: (i) => SOURCE_LABEL[i.source],
      width: 130,
    },
    {
      id: "scope",
      header: "Scope",
      sortValue: (i) => i.scope,
      render: (i) => (i.scope === "user" ? "User" : "Machine"),
      width: 80,
    },
    {
      id: "state",
      header: "State",
      sortValue: (i) => enabledLabel(i.enabled),
      render: (i) => (
        <Badge tone={i.enabled === false ? "neutral" : "success"}>{enabledLabel(i.enabled)}</Badge>
      ),
      width: 110,
    },
    {
      id: "publisher",
      header: "Publisher",
      sortValue: (i) => {
        const x = lookupIntel(byPath, i.executablePath);
        return x ? (x.signature.publisher ?? SIGNATURE_LABEL[x.signature.status]) : null;
      },
      render: (i) => signatureCell(lookupIntel(byPath, i.executablePath)),
    },
    {
      id: "path",
      header: "Executable",
      sortValue: (i) => i.executablePath,
      render: (i) => (
        <span className="cell-path" title={i.command ?? ""}>
          {i.executablePath ?? "-"}
        </span>
      ),
    },
  ];
}

function StartupDetail({
  item,
  intel,
  onClose,
}: {
  item: StartupItem;
  intel: ExecutableInfo | undefined;
  onClose: () => void;
}) {
  return (
    <Card
      title={item.name}
      subtitle={SOURCE_LABEL[item.source]}
      actions={
        <button type="button" className="btn btn--ghost btn--sm" onClick={onClose}>
          Close
        </button>
      }
    >
      <dl className="kv">
        <dt>State</dt>
        <dd>{enabledLabel(item.enabled)}</dd>
        <dt>Scope</dt>
        <dd>{item.scope === "user" ? "This user" : "All users (machine)"}</dd>
        <dt>First seen</dt>
        <dd>
          {formatTimestamp(item.firstSeenMs)}
          {item.addedSinceBaseline ? " (added after PortLens' first scan)" : ""}
        </dd>
        {item.detail && (
          <>
            <dt>Note</dt>
            <dd>{item.detail}</dd>
          </>
        )}
      </dl>
      <div className="detail-section">
        <h3 className="detail-section__title">Location</h3>
        <div className="detail-path">{item.location}</div>
      </div>
      <div className="detail-section">
        <h3 className="detail-section__title">Command</h3>
        <div className="detail-path">{item.command ?? "-"}</div>
      </div>
      <div className="detail-section">
        <h3 className="detail-section__title">Executable</h3>
        <div className="detail-path">{item.executablePath ?? "-"}</div>
        {intel ? (
          <dl className="kv" style={{ marginTop: 8 }}>
            <dt>Signature</dt>
            <dd>
              <Badge tone={SIGNATURE_TONE[intel.signature.status]}>
                {SIGNATURE_LABEL[intel.signature.status]}
              </Badge>
            </dd>
            <dt>Publisher</dt>
            <dd>{intel.signature.publisher ?? "-"}</dd>
            <dt>SHA-256</dt>
            <dd className="mono" style={{ wordBreak: "break-all" }}>
              {intel.sha256 ?? "-"}
            </dd>
          </dl>
        ) : (
          <p className="muted" style={{ fontSize: 12 }}>
            {item.executablePath
              ? "Not checked yet; executables are hashed and verified in the background."
              : "No executable could be resolved from the command."}
          </p>
        )}
        {intel && (
          <p className="muted" style={{ fontSize: 12, marginBottom: 0 }}>
            {SIGNATURE_HELP[intel.signature.status]}
          </p>
        )}
      </div>
      <p className="muted" style={{ fontSize: 11, marginBottom: 0 }}>
        PortLens only reads startup configuration. To disable an item, use Windows Settings, Task
        Manager or Task Scheduler.
      </p>
    </Card>
  );
}

function SourcesCard({ inv }: { inv: StartupInventory }) {
  return (
    <Card title="Sources" subtitle="Each location reports its own availability" flush>
      <ul className="source-list">
        {inv.sources.map((s) => (
          <li key={`${s.source}:${s.location}`}>
            <Badge tone={AVAILABILITY_TONE[s.availability]}>
              {AVAILABILITY_LABEL[s.availability]}
            </Badge>
            <span className="source-list__name" title={s.location}>
              {SOURCE_LABEL[s.source]} <span className="muted">{s.location}</span>
              {s.detail && <span className="source-list__detail">{s.detail}</span>}
            </span>
            <span className="event-list__time">{s.itemCount}</span>
          </li>
        ))}
      </ul>
    </Card>
  );
}

function ChangesCard({ inv }: { inv: StartupInventory }) {
  return (
    <Card title="Startup changes" subtitle="Detected since PortLens started">
      {inv.recentChanges.length === 0 ? (
        <p className="muted" style={{ margin: 0, fontSize: 12 }}>
          No change detected. Items present at the first scan are the baseline; later scans (every
          minute) report additions, removals and changed commands, including changes made while
          PortLens was not running.
        </p>
      ) : (
        <ul className="event-list" aria-label="Startup changes">
          {inv.recentChanges.slice(0, 30).map((c, i) => (
            <li key={`${c.fingerprint}:${c.detectedAtMs}:${i}`}>
              <Badge tone={CHANGE_TONE[c.kind]}>{CHANGE_LABEL[c.kind]}</Badge>
              <span className="event-list__name" title={c.command ?? ""}>
                {c.name} <span className="muted">{SOURCE_LABEL[c.source]}</span>
              </span>
              <span className="event-list__time">~{formatClock(c.detectedAtMs)}</span>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

export function PrivacyView() {
  const startup = usePrivacyStore((s) => s.startup);
  const devices = usePrivacyStore((s) => s.devices);
  const error = usePrivacyStore((s) => s.error);
  const scanning = usePrivacyStore((s) => s.scanning);
  const byPath = useIntelStore((s) => s.byPath);
  const [source, setSource] = useState<SourceFilter>("all");
  const [onlyNew, setOnlyNew] = useState(false);
  const [hideWindowsTasks, setHideWindowsTasks] = useState(true);
  const [selected, setSelected] = useState<StartupItem | null>(null);

  const cols = useMemo(() => columns(byPath), [byPath]);
  const rows = useMemo(
    () => filterStartup(startup?.items ?? [], { source, onlyNew, hideWindowsTasks }),
    [startup, source, onlyNew, hideWindowsTasks],
  );
  const live = selected && startup?.items.find((i) => i.fingerprint === selected.fingerprint);
  const newCount = startup?.items.filter((i) => i.addedSinceBaseline).length ?? 0;

  return (
    <div className="page">
      {error && <ErrorPanel error={error} title="Privacy data could not be read" />}

      <div className="grid grid--2">
        {devices ? (
          devices.devices.map((d) => <DeviceCard key={d.device} d={d} />)
        ) : (
          <StatePanel variant="info" title="Reading camera and microphone metadata" />
        )}
      </div>
      <StatePanel variant="info" title="Camera and microphone: limited visibility">
        Windows has no public API that reports every camera or microphone use in real time. PortLens
        shows what Windows records for its privacy settings page (the last session per app). Apps
        that access the device another way are not listed.
      </StatePanel>

      {!startup ? (
        <StatePanel variant="info" title="Reading startup locations" />
      ) : (
        <div className="split">
          <Card
            className="process-table"
            flush
            title="Startup items"
            subtitle={`${startup.items.length} items, ${newCount} new since the first scan. Scanned ${formatClock(startup.collectedAtMs)}`}
            actions={
              <button
                type="button"
                className="btn btn--sm"
                disabled={scanning}
                onClick={() => void usePrivacyStore.getState().rescan()}
              >
                <RefreshCw size={14} aria-hidden />
                Scan now
              </button>
            }
          >
            <DataTable
              ariaLabel="Startup items"
              exportKind="startup"
              columns={cols}
              rows={rows}
              rowKey={(i) => i.fingerprint}
              initialSort={{ columnId: "source", direction: "asc" }}
              filterable
              filterPlaceholder="Filter by name, path or publisher"
              toolbar={
                <>
                  <select
                    className="select"
                    aria-label="Source filter"
                    value={source}
                    onChange={(e) => setSource(e.target.value as SourceFilter)}
                  >
                    {SOURCE_FILTERS.map((f) => (
                      <option key={f.id} value={f.id}>
                        {f.label}
                      </option>
                    ))}
                  </select>
                  <label className="check">
                    <input
                      type="checkbox"
                      checked={onlyNew}
                      onChange={(e) => setOnlyNew(e.target.checked)}
                    />
                    New only
                  </label>
                  <label className="check">
                    <input
                      type="checkbox"
                      checked={hideWindowsTasks}
                      onChange={(e) => setHideWindowsTasks(e.target.checked)}
                    />
                    Hide Windows tasks
                  </label>
                </>
              }
              caption={(n) => `${n} shown`}
              emptyMessage="No startup item matches the filters"
              selectedKey={selected?.fingerprint ?? null}
              onSelect={setSelected}
            />
          </Card>
          <aside className="split__aside">
            {selected ? (
              <StartupDetail
                item={live ?? selected}
                intel={lookupIntel(byPath, (live ?? selected).executablePath)}
                onClose={() => setSelected(null)}
              />
            ) : (
              <ChangesCard inv={startup} />
            )}
            {selected && !live && (
              <StatePanel variant="info" title="This item was removed">
                Values are from the last scan that contained it.
              </StatePanel>
            )}
            <SourcesCard inv={startup} />
          </aside>
        </div>
      )}
    </div>
  );
}
