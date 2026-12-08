import { RefreshCw } from "lucide-react";
import { useMemo, useState } from "react";

import { Badge } from "../../components/shared/Badge";
import { Card } from "../../components/shared/Card";
import { DataTable, type Column } from "../../components/shared/DataTable";
import { ErrorPanel, StatePanel } from "../../components/shared/StatePanel";
import { formatClock, formatTimestamp } from "../../lib/format";
import { useFirewallStore } from "../../stores/firewallStore";
import { useUiStore } from "../../stores/uiStore";
import type { FirewallRule } from "../../types/generated/FirewallRule";
import type { FwDirection } from "../../types/generated/FwDirection";
import type { PortProtocol } from "../../types/generated/PortProtocol";
import type { ProfileStatus } from "../../types/generated/ProfileStatus";
import {
  ACTION_LABEL,
  OPERATION_LABEL,
  OUTCOME_LABEL,
  OUTCOME_TONE,
  PROFILE_LABEL,
  RULE_SCOPES,
  anyValue,
  filterRules,
  profilesLabel,
  ruleTarget,
  type RuleFilter,
  type RuleScope,
} from "./firewallModel";

const COLUMNS: readonly Column<FirewallRule>[] = [
  {
    id: "name",
    header: "Name",
    sortValue: (r) => r.name.toLowerCase(),
    render: (r) => (
      <span className="cell-name" title={r.description ?? r.name}>
        {r.owned && <Badge tone="primary">PortLens</Badge>}
        <span>{r.name}</span>
      </span>
    ),
  },
  {
    id: "action",
    header: "Action",
    sortValue: (r) => r.action,
    render: (r) => (
      <Badge tone={r.action === "block" ? "danger" : "success"}>{ACTION_LABEL[r.action]}</Badge>
    ),
    width: 80,
  },
  {
    id: "direction",
    header: "Direction",
    sortValue: (r) => r.direction,
    render: (r) => (r.direction === "inbound" ? "In" : "Out"),
    width: 80,
  },
  {
    id: "enabled",
    header: "State",
    sortValue: (r) => (r.enabled ? 1 : 0),
    render: (r) => (
      <Badge tone={r.enabled ? "success" : "neutral"}>{r.enabled ? "Enabled" : "Disabled"}</Badge>
    ),
    width: 95,
  },
  {
    id: "target",
    header: "Applies to",
    sortValue: (r) => ruleTarget(r).toLowerCase(),
    render: (r) => (
      <span className="cell-path" title={r.application ?? ""}>
        {ruleTarget(r)}
      </span>
    ),
  },
  {
    id: "profiles",
    header: "Profiles",
    sortValue: (r) => profilesLabel(r.profiles),
    render: (r) => profilesLabel(r.profiles),
    width: 130,
  },
];

function ProfileCard({ p }: { p: ProfileStatus }) {
  const flag = (v: boolean | null, on: string, off: string) =>
    v == null ? "Unknown" : v ? on : off;
  return (
    <Card
      title={`${PROFILE_LABEL[p.profile]} network`}
      actions={p.active ? <Badge tone="primary">In use</Badge> : null}
    >
      <dl className="kv">
        <dt>Firewall</dt>
        <dd>
          <Badge tone={p.enabled === false ? "danger" : p.enabled ? "success" : "neutral"}>
            {flag(p.enabled, "On", "Off")}
          </Badge>
        </dd>
        <dt>Inbound default</dt>
        <dd>{p.defaultInbound ? ACTION_LABEL[p.defaultInbound] : "Unknown"}</dd>
        <dt>Outbound default</dt>
        <dd>{p.defaultOutbound ? ACTION_LABEL[p.defaultOutbound] : "Unknown"}</dd>
        <dt>Block all inbound</dt>
        <dd>{flag(p.blockAllInbound, "Yes", "No")}</dd>
      </dl>
    </Card>
  );
}

function NewRuleCard() {
  const requestBlock = useFirewallStore((s) => s.requestBlock);
  const navigate = useUiStore((s) => s.navigate);
  const [address, setAddress] = useState("");
  const [addrDir, setAddrDir] = useState<FwDirection>("outbound");
  const [protocol, setProtocol] = useState<PortProtocol>("tcp");
  const [port, setPort] = useState("");
  const portNumber = Number.parseInt(port, 10);
  const portValid = /^\d{1,5}$/.test(port) && portNumber >= 1 && portNumber <= 65535;

  return (
    <Card title="New block rule" subtitle="Each rule is shown in full for confirmation first">
      <div className="form-row">
        <label className="form-label" htmlFor="fw-address">
          Block a remote address
        </label>
        <div className="chip-row">
          <input
            id="fw-address"
            className="input"
            placeholder="e.g. 203.0.113.7 or 2001:db8::7"
            value={address}
            maxLength={45}
            onChange={(e) => setAddress(e.target.value)}
            style={{ flex: 1, minWidth: 180 }}
          />
          <select
            className="select"
            aria-label="Direction for the address rule"
            value={addrDir}
            onChange={(e) => setAddrDir(e.target.value as FwDirection)}
          >
            <option value="outbound">Outbound</option>
            <option value="inbound">Inbound</option>
          </select>
          <button
            type="button"
            className="btn btn--sm"
            disabled={address.trim() === ""}
            onClick={() =>
              void requestBlock({
                target: { kind: "remoteAddress", address: address.trim() },
                direction: addrDir,
                profiles: [],
              })
            }
          >
            Review rule
          </button>
        </div>
      </div>
      <div className="form-row">
        <label className="form-label" htmlFor="fw-port">
          Block inbound connections to a local port
        </label>
        <div className="chip-row">
          <select
            className="select"
            aria-label="Port protocol"
            value={protocol}
            onChange={(e) => setProtocol(e.target.value as PortProtocol)}
          >
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
          </select>
          <input
            id="fw-port"
            className="input"
            inputMode="numeric"
            placeholder="1-65535"
            value={port}
            maxLength={5}
            aria-invalid={port !== "" && !portValid}
            onChange={(e) => setPort(e.target.value)}
            style={{ width: 110 }}
          />
          <button
            type="button"
            className="btn btn--sm"
            disabled={!portValid}
            onClick={() =>
              void requestBlock({
                target: { kind: "localPort", protocol, port: portNumber },
                direction: "inbound",
                profiles: [],
              })
            }
          >
            Review rule
          </button>
        </div>
      </div>
      <p className="muted" style={{ fontSize: 12, marginBottom: 0 }}>
        To block a program, select it in{" "}
        <button type="button" className="link-btn" onClick={() => navigate("processes")}>
          Processes
        </button>{" "}
        and choose &quot;Block network access&quot;. Rules apply to all profiles and are never
        created automatically.
      </p>
    </Card>
  );
}

function OwnedRulesCard({ rules }: { rules: FirewallRule[] }) {
  const requestChange = useFirewallStore((s) => s.requestChange);
  const busy = useFirewallStore((s) => s.busy);
  return (
    <Card title="Rules created by PortLens" subtitle="Only these can be changed from PortLens">
      {rules.length === 0 ? (
        <p className="muted" style={{ margin: 0, fontSize: 12 }}>
          None. Rules you create here, or from Processes, Port Manager or Network Monitor, appear in
          this list.
        </p>
      ) : (
        <ul className="event-list" aria-label="PortLens rules">
          {rules.map((r) => (
            <li key={r.name}>
              <Badge tone={r.enabled ? "danger" : "neutral"}>{r.enabled ? "On" : "Off"}</Badge>
              <span className="event-list__name" title={r.name}>
                {ruleTarget(r)}{" "}
                <span className="muted">{r.direction === "inbound" ? "inbound" : "outbound"}</span>
              </span>
              <span className="chip-row" style={{ flexWrap: "nowrap" }}>
                <button
                  type="button"
                  className="btn btn--ghost btn--sm"
                  disabled={busy}
                  onClick={() => requestChange({ kind: r.enabled ? "disable" : "enable", rule: r })}
                >
                  {r.enabled ? "Disable" : "Enable"}
                </button>
                <button
                  type="button"
                  className="btn btn--ghost btn--sm"
                  disabled={busy}
                  onClick={() => requestChange({ kind: "remove", rule: r })}
                >
                  Remove
                </button>
              </span>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function RuleDetail({ r, onClose }: { r: FirewallRule; onClose: () => void }) {
  return (
    <Card
      title={r.name}
      subtitle={r.owned ? "Created by PortLens" : "Read-only: not created by PortLens"}
      actions={
        <button type="button" className="btn btn--ghost btn--sm" onClick={onClose}>
          Close
        </button>
      }
    >
      <dl className="kv">
        <dt>Action</dt>
        <dd>{ACTION_LABEL[r.action]}</dd>
        <dt>Direction</dt>
        <dd>{r.direction === "inbound" ? "Inbound" : "Outbound"}</dd>
        <dt>State</dt>
        <dd>{r.enabled ? "Enabled" : "Disabled"}</dd>
        <dt>Program</dt>
        <dd style={{ wordBreak: "break-all" }}>{r.application ?? "Any"}</dd>
        <dt>Service</dt>
        <dd>{r.service ?? "Any"}</dd>
        <dt>Protocol</dt>
        <dd>{r.protocol}</dd>
        <dt>Local ports</dt>
        <dd>{anyValue(r.localPorts)}</dd>
        <dt>Remote ports</dt>
        <dd>{anyValue(r.remotePorts)}</dd>
        <dt>Local addresses</dt>
        <dd style={{ wordBreak: "break-all" }}>{anyValue(r.localAddresses)}</dd>
        <dt>Remote addresses</dt>
        <dd style={{ wordBreak: "break-all" }}>{anyValue(r.remoteAddresses)}</dd>
        <dt>Profiles</dt>
        <dd>{profilesLabel(r.profiles)}</dd>
        <dt>Group</dt>
        <dd style={{ wordBreak: "break-all" }}>{r.grouping ?? "-"}</dd>
      </dl>
      {r.description && (
        <p className="muted" style={{ fontSize: 12, marginBottom: 0 }}>
          {r.description}
        </p>
      )}
    </Card>
  );
}

export function FirewallView() {
  const snapshot = useFirewallStore((s) => s.snapshot);
  const actions = useFirewallStore((s) => s.actions);
  const error = useFirewallStore((s) => s.error);
  const [filter, setFilter] = useState<RuleFilter>({
    scope: "all",
    direction: "any",
    enabledOnly: false,
  });
  const [selected, setSelected] = useState<string | null>(null);

  const rules = useMemo(() => snapshot?.rules ?? [], [snapshot]);
  const rows = useMemo(() => filterRules(rules, filter), [rules, filter]);
  const owned = useMemo(() => rules.filter((r) => r.owned), [rules]);
  const current = selected ? rules.find((r) => r.name === selected) : undefined;

  return (
    <div className="page">
      {error && <ErrorPanel error={error} title="Firewall data could not be read" />}
      {snapshot && snapshot.availability !== "available" && (
        <StatePanel variant="error" title="Windows Firewall state is not readable" code="PL-FW-001">
          {snapshot.detail ?? "No detail was reported."}
        </StatePanel>
      )}
      {!snapshot && <StatePanel variant="info" title="Reading Windows Firewall" />}

      {snapshot && snapshot.profiles.length > 0 && (
        <div className="grid grid--3">
          {snapshot.profiles.map((p) => (
            <ProfileCard key={p.profile} p={p} />
          ))}
        </div>
      )}

      <div className="grid grid--2">
        <NewRuleCard />
        <OwnedRulesCard rules={owned} />
      </div>

      {snapshot && snapshot.availability === "available" && (
        <div className="split">
          <Card
            className="process-table"
            flush
            title="All firewall rules"
            subtitle={`${rules.length} rules read ${formatClock(snapshot.collectedAtMs)}${
              snapshot.unreadableRules > 0 ? `, ${snapshot.unreadableRules} unreadable` : ""
            }. Read-only except PortLens rules`}
            actions={
              <button
                type="button"
                className="btn btn--sm"
                onClick={() => void useFirewallStore.getState().refresh()}
              >
                <RefreshCw size={14} aria-hidden />
                Read again
              </button>
            }
          >
            <DataTable
              ariaLabel="Firewall rules"
              exportKind="firewallRules"
              columns={COLUMNS}
              rows={rows}
              rowKey={(r) =>
                `${r.name}|${r.direction}|${r.application ?? ""}|${r.localPorts ?? ""}`
              }
              initialSort={{ columnId: "name", direction: "asc" }}
              filterable
              filterPlaceholder="Filter by name, program or port"
              toolbar={
                <>
                  <select
                    className="select"
                    aria-label="Rule scope"
                    value={filter.scope}
                    onChange={(e) => setFilter({ ...filter, scope: e.target.value as RuleScope })}
                  >
                    {RULE_SCOPES.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.label}
                      </option>
                    ))}
                  </select>
                  <select
                    className="select"
                    aria-label="Direction"
                    value={filter.direction}
                    onChange={(e) =>
                      setFilter({
                        ...filter,
                        direction: e.target.value as RuleFilter["direction"],
                      })
                    }
                  >
                    <option value="any">Both directions</option>
                    <option value="inbound">Inbound</option>
                    <option value="outbound">Outbound</option>
                  </select>
                  <label className="check">
                    <input
                      type="checkbox"
                      checked={filter.enabledOnly}
                      onChange={(e) => setFilter({ ...filter, enabledOnly: e.target.checked })}
                    />
                    Enabled only
                  </label>
                </>
              }
              caption={(n) => `${n} shown`}
              emptyMessage="No rule matches the filters"
              selectedKey={
                current
                  ? `${current.name}|${current.direction}|${current.application ?? ""}|${current.localPorts ?? ""}`
                  : null
              }
              onSelect={(r) => setSelected(r.name)}
            />
          </Card>
          <aside className="split__aside">
            {current ? (
              <RuleDetail r={current} onClose={() => setSelected(null)} />
            ) : (
              <Card title="Change log" subtitle="Every requested change, including declined ones">
                {actions.length === 0 ? (
                  <p className="muted" style={{ margin: 0, fontSize: 12 }}>
                    No change requested yet.
                  </p>
                ) : (
                  <ul className="event-list" aria-label="Firewall change log">
                    {actions.slice(0, 30).map((a) => (
                      <li key={a.id}>
                        <Badge tone={OUTCOME_TONE[a.outcome]}>{OUTCOME_LABEL[a.outcome]}</Badge>
                        <span className="event-list__name" title={`${a.ruleName}\n${a.message}`}>
                          {OPERATION_LABEL[a.operation]}{" "}
                          <span className="muted">{a.ruleName.replace(/^PortLens - /, "")}</span>
                        </span>
                        <span className="event-list__time" title={formatTimestamp(a.atMs)}>
                          {formatClock(a.atMs)}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </Card>
            )}
          </aside>
        </div>
      )}
    </div>
  );
}
