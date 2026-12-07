import type { Tone } from "../../components/shared/Badge";
import type { ActionOutcome } from "../../types/generated/ActionOutcome";
import type { FirewallOperation } from "../../types/generated/FirewallOperation";
import type { FirewallRule } from "../../types/generated/FirewallRule";
import type { FwAction } from "../../types/generated/FwAction";
import type { FwProfile } from "../../types/generated/FwProfile";
import type { RuleSpec } from "../../types/generated/RuleSpec";

export const PROFILE_LABEL: Record<FwProfile, string> = {
  domain: "Domain",
  private: "Private",
  public: "Public",
};

export const ACTION_LABEL: Record<FwAction, string> = { allow: "Allow", block: "Block" };

export const OPERATION_LABEL: Record<FirewallOperation, string> = {
  create: "Create",
  enable: "Enable",
  disable: "Disable",
  remove: "Remove",
};

export const OUTCOME_LABEL: Record<ActionOutcome, string> = {
  verified: "Verified",
  unverified: "Not verified",
  failed: "Failed",
  declined: "Declined",
};

export const OUTCOME_TONE: Record<ActionOutcome, Tone> = {
  verified: "success",
  unverified: "warning",
  failed: "danger",
  declined: "neutral",
};

export type RuleScope = "portlens" | "all" | "block" | "allow";

export const RULE_SCOPES: { id: RuleScope; label: string }[] = [
  { id: "all", label: "All rules" },
  { id: "portlens", label: "Created by PortLens" },
  { id: "block", label: "Block rules" },
  { id: "allow", label: "Allow rules" },
];

export interface RuleFilter {
  scope: RuleScope;
  direction: "any" | "inbound" | "outbound";
  enabledOnly: boolean;
}

export function filterRules(rules: readonly FirewallRule[], f: RuleFilter): FirewallRule[] {
  return rules.filter(
    (r) =>
      (f.scope === "all" ||
        (f.scope === "portlens" && r.owned) ||
        (f.scope === "block" && r.action === "block") ||
        (f.scope === "allow" && r.action === "allow")) &&
      (f.direction === "any" || r.direction === f.direction) &&
      (!f.enabledOnly || r.enabled),
  );
}

/** "Any" for the wildcard Windows uses, otherwise the value. */
export function anyValue(v: string | null): string {
  return v == null || v === "*" ? "Any" : v;
}

/** What a rule applies to, in one short phrase. */
export function ruleTarget(r: FirewallRule): string {
  const parts: string[] = [];
  if (r.application) parts.push(r.application.split(/[\\/]/).pop() ?? r.application);
  if (r.service) parts.push(`service ${r.service}`);
  if (r.localPorts && r.localPorts !== "*") parts.push(`${r.protocol} ${r.localPorts}`);
  if (r.remoteAddresses && r.remoteAddresses !== "*") parts.push(`to ${r.remoteAddresses}`);
  return parts.length > 0 ? parts.join(", ") : `${r.protocol}, any program`;
}

export function profilesLabel(p: readonly FwProfile[]): string {
  return p.length === 3 ? "All profiles" : p.map((x) => PROFILE_LABEL[x]).join(", ");
}

/** Rows of the confirmation dialog: exactly what the rule will contain. */
export function specRows(s: RuleSpec): [string, string][] {
  const rows: [string, string][] = [
    ["Rule name", s.name],
    ["Action", "Block"],
    ["Direction", s.direction === "inbound" ? "Inbound" : "Outbound"],
  ];
  if (s.application) rows.push(["Program", s.application]);
  if (s.localPort != null)
    rows.push(["Local port", `${s.protocol === "udp" ? "UDP" : "TCP"} ${s.localPort}`]);
  if (s.remoteAddress) rows.push(["Remote address", s.remoteAddress]);
  if (s.localPort == null) rows.push(["Protocol", "Any"]);
  rows.push(["Profiles", profilesLabel(s.profiles)]);
  rows.push(["Group", "PortLens"]);
  return rows;
}
