import { describe, expect, it } from "vitest";

import type { FirewallRule } from "../../types/generated/FirewallRule";
import type { RuleSpec } from "../../types/generated/RuleSpec";
import { anyValue, filterRules, profilesLabel, ruleTarget, specRows } from "./firewallModel";

function rule(over: Partial<FirewallRule>): FirewallRule {
  return {
    name: "r",
    description: null,
    application: null,
    service: null,
    protocol: "TCP",
    localPorts: null,
    remotePorts: null,
    localAddresses: "*",
    remoteAddresses: "*",
    direction: "inbound",
    action: "allow",
    enabled: true,
    profiles: ["domain", "private", "public"],
    grouping: null,
    owned: false,
    ...over,
  };
}

describe("firewallModel", () => {
  const rules = [
    rule({ name: "a", owned: true, action: "block", direction: "outbound" }),
    rule({ name: "b", enabled: false }),
    rule({ name: "c", action: "block" }),
  ];

  it("filters by scope, direction and state", () => {
    const f = { scope: "all", direction: "any", enabledOnly: false } as const;
    expect(filterRules(rules, f)).toHaveLength(3);
    expect(filterRules(rules, { ...f, scope: "portlens" }).map((r) => r.name)).toEqual(["a"]);
    expect(filterRules(rules, { ...f, scope: "block" }).map((r) => r.name)).toEqual(["a", "c"]);
    expect(filterRules(rules, { ...f, direction: "inbound" }).map((r) => r.name)).toEqual([
      "b",
      "c",
    ]);
    expect(filterRules(rules, { ...f, enabledOnly: true }).map((r) => r.name)).toEqual(["a", "c"]);
  });

  it("describes what a rule applies to", () => {
    expect(ruleTarget(rule({ application: "C:\\Tools\\x.exe" }))).toBe("x.exe");
    expect(ruleTarget(rule({ localPorts: "8080" }))).toBe("TCP 8080");
    expect(ruleTarget(rule({ remoteAddresses: "1.2.3.4" }))).toBe("to 1.2.3.4");
    expect(ruleTarget(rule({}))).toBe("TCP, any program");
    expect(anyValue("*")).toBe("Any");
    expect(anyValue(null)).toBe("Any");
    expect(profilesLabel(["public"])).toBe("Public");
    expect(profilesLabel(["domain", "private", "public"])).toBe("All profiles");
  });

  it("lists exactly what a new rule contains", () => {
    const spec: RuleSpec = {
      name: "PortLens - Block TCP port 8080 inbound [x]",
      description: "d",
      application: null,
      protocol: "tcp",
      localPort: 8080,
      remoteAddress: null,
      direction: "inbound",
      profiles: ["domain", "private", "public"],
    };
    const rows = Object.fromEntries(specRows(spec));
    expect(rows["Action"]).toBe("Block");
    expect(rows["Local port"]).toBe("TCP 8080");
    expect(rows["Group"]).toBe("PortLens");
    expect(rows["Protocol"]).toBeUndefined();
    expect(rows["Program"]).toBeUndefined();
  });
});
