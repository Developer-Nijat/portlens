import { X } from "lucide-react";
import { useEffect, useState } from "react";

import { Badge } from "../../components/shared/Badge";
import { Card } from "../../components/shared/Card";
import { ErrorPanel, StatePanel } from "../../components/shared/StatePanel";
import {
  MISSING,
  formatBytes,
  formatDuration,
  formatPercent,
  formatTimestamp,
} from "../../lib/format";
import { useNetworkStore } from "../../stores/networkStore";
import { commands } from "../../lib/ipc";
import { useFirewallStore } from "../../stores/firewallStore";
import { lookupIntel, useIntelStore } from "../../stores/intelStore";
import { useProcessStore } from "../../stores/processStore";
import type { AppError } from "../../types/generated/AppError";
import { KIND_LABEL, SIGNATURE_HELP, SIGNATURE_LABEL, SIGNATURE_TONE } from "./signatureModel";
import { useUiStore } from "../../stores/uiStore";
import {
  PROTOCOL_LABEL,
  connectionsOf,
  endpoint,
  portKey,
  stateLabel,
} from "../network/networkModel";
import type { ProcessDetails } from "../../types/generated/ProcessDetails";
import type { ProcessInfo } from "../../types/generated/ProcessInfo";
import { STATUS_HELP, STATUS_LABEL, STATUS_TONE, childrenOf, describeParent } from "./processModel";

interface Props {
  process: ProcessInfo;
  /** True when the instance is no longer in the latest snapshot. */
  exited: boolean;
  all: readonly ProcessInfo[];
  onSelect: (p: ProcessInfo) => void;
  onClose: () => void;
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="detail-section">
      <h3 className="detail-section__title">{title}</h3>
      {children}
    </div>
  );
}

function yesNo(v: boolean | null): string {
  return v == null ? MISSING : v ? "Yes" : "No";
}

function Identity({ details }: { details: ProcessDetails }) {
  return (
    <>
      <dl className="kv">
        <dt>User</dt>
        <dd title={details.user ?? undefined}>{details.user ?? MISSING}</dd>
        <dt>Elevated</dt>
        <dd>{yesNo(details.isElevated)}</dd>
        <dt>Architecture</dt>
        <dd>{details.architecture ?? MISSING}</dd>
      </dl>
      {details.unavailable.length > 0 && (
        <ul className="muted-list" aria-label="Unavailable fields">
          {details.unavailable.map((u) => (
            <li key={u}>{u}</li>
          ))}
        </ul>
      )}
    </>
  );
}

export function ProcessDetailPanel({ process: p, exited, all, onSelect, onClose }: Props) {
  const details = useProcessStore((s) => s.details[p.uid]);
  const loadDetails = useProcessStore((s) => s.loadDetails);

  useEffect(() => {
    if (!exited) void loadDetails(p);
    // Load once per instance; `p` changes identity on every refresh.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [p.uid, exited, loadDetails]);

  const children = childrenOf(all, p);
  const intel = useIntelStore((s) => lookupIntel(s.byPath, p.executablePath));
  const [intelError, setIntelError] = useState<AppError | null>(null);
  useEffect(() => {
    if (exited || !p.executablePath) return;
    let alive = true;
    commands
      .getProcessExecutable(p.pid, p.createdAtMs)
      .then((info) => {
        if (!alive) return;
        useIntelStore.getState().put(info);
        setIntelError(null);
      })
      .catch((e: unknown) => alive && setIntelError(e as AppError));
    return () => {
      alive = false;
    };
    // Once per instance.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [p.uid, exited]);
  const network = useNetworkStore((s) => s.snapshot);
  const focusOn = useUiStore((s) => s.focusOn);
  useEffect(() => useNetworkStore.getState().watch(), []);
  const conns = network ? connectionsOf(network.connections, p.pid, p.uid) : [];

  return (
    <Card
      title={p.name}
      subtitle={`PID ${p.pid}`}
      actions={
        <button
          type="button"
          className="btn btn--ghost btn--sm"
          onClick={onClose}
          aria-label="Close details"
        >
          <X size={14} aria-hidden />
        </button>
      }
    >
      {exited ? (
        <StatePanel variant="info" title="This process is no longer running">
          Values below are from the last snapshot that contained it.
        </StatePanel>
      ) : (
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <Badge tone={STATUS_TONE[p.status]}>{STATUS_LABEL[p.status]}</Badge>
        </div>
      )}
      {p.status !== "running" && !exited && (
        <p className="muted" style={{ fontSize: 12, marginBottom: 0 }}>
          {STATUS_HELP[p.status]}
        </p>
      )}

      <Section title="Overview">
        <dl className="kv">
          <dt>Parent</dt>
          <dd title={describeParent(p)}>{describeParent(p)}</dd>
          <dt>Started</dt>
          <dd>{formatTimestamp(p.createdAtMs)}</dd>
          <dt>Session</dt>
          <dd>{p.sessionId ?? MISSING}</dd>
          <dt>First seen</dt>
          <dd>{formatTimestamp(p.firstSeenMs)}</dd>
        </dl>
      </Section>

      <Section title="Executable">
        <div className="detail-path">{p.executablePath ?? MISSING}</div>
        {p.executablePath && !exited && (
          <button
            type="button"
            className="btn btn--sm"
            style={{ marginTop: 8 }}
            onClick={() =>
              void useFirewallStore.getState().requestBlock({
                target: { kind: "application", pid: p.pid, createdAtMs: p.createdAtMs },
                direction: "outbound",
                profiles: [],
              })
            }
          >
            Block network access
          </button>
        )}
        {p.executablePath && intel && (
          <>
            <div style={{ margin: "8px 0" }}>
              <Badge tone={SIGNATURE_TONE[intel.signature.status]}>
                {SIGNATURE_LABEL[intel.signature.status]}
              </Badge>
            </div>
            <dl className="kv">
              <dt>Publisher</dt>
              <dd title={intel.signature.publisher ?? undefined}>
                {intel.signature.publisher ?? MISSING}
              </dd>
              <dt>Signed via</dt>
              <dd>{KIND_LABEL[intel.signature.kind]}</dd>
              <dt>SHA-256</dt>
              <dd className="mono" title={intel.sha256 ?? undefined} style={{ userSelect: "text" }}>
                {intel.sha256 ?? MISSING}
              </dd>
              <dt>File size</dt>
              <dd>{formatBytes(intel.sizeBytes)}</dd>
              <dt>Modified</dt>
              <dd>{formatTimestamp(intel.modifiedAtMs)}</dd>
              <dt>Checked</dt>
              <dd>{formatTimestamp(intel.checkedAtMs)}</dd>
            </dl>
            <p className="muted" style={{ fontSize: 12, marginBottom: 0 }}>
              {SIGNATURE_HELP[intel.signature.status]}
              {intel.signature.detail ? ` (${intel.signature.detail})` : ""}
            </p>
          </>
        )}
        {p.executablePath && !intel && !intelError && (
          <p className="muted">Hashing and verifying the signature</p>
        )}
        {intelError && <ErrorPanel error={intelError} />}
      </Section>

      <Section title="Resources">
        <dl className="kv">
          <dt>CPU</dt>
          <dd>{formatPercent(p.cpuPercent)}</dd>
          <dt>CPU time</dt>
          <dd>{formatDuration(p.cpuTimeMs)}</dd>
          <dt>Working set</dt>
          <dd>{formatBytes(p.workingSetBytes)}</dd>
          <dt>Private bytes</dt>
          <dd>{formatBytes(p.privateBytes)}</dd>
          <dt>Threads</dt>
          <dd>{p.threadCount}</dd>
          <dt>Handles</dt>
          <dd>{p.handleCount ?? MISSING}</dd>
        </dl>
      </Section>

      <Section title="Identity">
        {exited && <p className="muted">Not available after the process exited.</p>}
        {!exited && (!details || details.status === "loading") && (
          <p className="muted">Reading the process token</p>
        )}
        {!exited && details?.status === "ready" && <Identity details={details.data} />}
        {!exited && details?.status === "error" && <ErrorPanel error={details.error} />}
      </Section>

      <Section title={`Child processes (${children.length})`}>
        {children.length === 0 ? (
          <p className="muted" style={{ margin: 0, fontSize: 12 }}>
            No running child processes.
          </p>
        ) : (
          <ul className="link-list">
            {children.map((c) => (
              <li key={c.uid}>
                <button type="button" className="link-btn" onClick={() => onSelect(c)}>
                  {c.name} <span className="muted">PID {c.pid}</span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section title={`Network (${conns.length})`}>
        {!network && <p className="muted">Reading the TCP and UDP tables</p>}
        {network && conns.length === 0 && (
          <p className="muted" style={{ margin: 0, fontSize: 12 }}>
            No open TCP connections or UDP endpoints.
          </p>
        )}
        {conns.length > 0 && (
          <ul className="link-list">
            {conns.slice(0, 30).map((c) => (
              <li key={c.uid} className="mono" style={{ fontSize: 12 }}>
                {c.state === "listen" || c.state === "endpoint" ? (
                  <button
                    type="button"
                    className="link-btn"
                    onClick={() => focusOn("ports", portKey(c))}
                  >
                    {PROTOCOL_LABEL[c.protocol]} {endpoint(c.localAddress, c.localPort)}{" "}
                    {stateLabel(c.state)}
                  </button>
                ) : (
                  <span>
                    {PROTOCOL_LABEL[c.protocol]} {endpoint(c.remoteAddress, c.remotePort)}{" "}
                    <span className="muted">{stateLabel(c.state)}</span>
                  </span>
                )}
              </li>
            ))}
          </ul>
        )}
        {conns.length > 30 && <p className="muted">and {conns.length - 30} more</p>}
      </Section>

      <Section title="Security">
        <p className="muted" style={{ margin: 0, fontSize: 12 }}>
          Rule-based findings arrive in phase 7.
        </p>
      </Section>
    </Card>
  );
}
