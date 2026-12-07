import type { Tone } from "../../components/shared/Badge";
import type { ExecutableInfo } from "../../types/generated/ExecutableInfo";
import type { SignatureKind } from "../../types/generated/SignatureKind";
import type { SignatureStatus } from "../../types/generated/SignatureStatus";

export const SIGNATURE_LABEL: Record<SignatureStatus, string> = {
  valid: "Signed",
  unsigned: "Unsigned",
  invalid: "Invalid signature",
  untrusted: "Untrusted",
  expired: "Expired",
  revoked: "Revoked",
  error: "Check failed",
  unavailable: "Not readable",
};

export const SIGNATURE_TONE: Record<SignatureStatus, Tone> = {
  valid: "success",
  unsigned: "warning",
  invalid: "danger",
  untrusted: "danger",
  expired: "warning",
  revoked: "danger",
  error: "neutral",
  unavailable: "neutral",
};

export const SIGNATURE_HELP: Record<SignatureStatus, string> = {
  valid:
    "The signature verifies and chains to a trusted root. This identifies the publisher; it does not prove the program is safe.",
  unsigned:
    "No embedded signature and no Windows catalog entry. Many legitimate tools are unsigned; this is not proof of malware.",
  invalid:
    "The file is signed but its content no longer matches the signature: it was modified after signing.",
  untrusted: "The signature is intact but its certificate is not trusted on this machine.",
  expired: "The signing certificate expired and the signature has no valid timestamp.",
  revoked: "The signing certificate was revoked (from locally cached revocation data).",
  error: "Windows could not complete the signature check.",
  unavailable: "PortLens could not read the file (access denied or missing).",
};

export const KIND_LABEL: Record<SignatureKind, string> = {
  embedded: "Embedded signature",
  catalog: "Windows catalog",
  none: "-",
};

/** Sort/filter key for tables; `null` while not checked yet. */
export function signatureSortValue(info: ExecutableInfo | undefined): string | null {
  if (!info) return null;
  const publisher = info.signature.publisher ? ` ${info.signature.publisher}` : "";
  return `${SIGNATURE_LABEL[info.signature.status]}${publisher}`;
}
