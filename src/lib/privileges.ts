import type { Tone } from "../components/shared/Badge";
import type { PrivilegeInfo } from "../types/generated/PrivilegeInfo";

export interface PrivilegeDescription {
  label: string;
  tone: Tone;
  explanation: string;
}

/** Plain-language description of the current permission level, shown in the shell. */
export function describePrivileges(p: PrivilegeInfo | null | undefined): PrivilegeDescription {
  if (!p) {
    return {
      label: "Permission level unknown",
      tone: "neutral",
      explanation: "PortLens could not read its own token elevation state.",
    };
  }
  if (p.isElevated) {
    return {
      label: "Administrator",
      tone: "warning",
      explanation:
        "PortLens is running elevated. This is not required for monitoring; prefer running it as a standard user.",
    };
  }
  return {
    label: "Standard user",
    tone: "success",
    explanation:
      "Least privilege. Some process details of other users and system services may be unavailable, and firewall changes will ask for approval.",
  };
}
