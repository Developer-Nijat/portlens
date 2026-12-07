import { ShieldCheck, ShieldX } from "lucide-react";

import { Dialog } from "../../components/shared/Dialog";
import { ErrorPanel, StatePanel } from "../../components/shared/StatePanel";
import { useFirewallStore } from "../../stores/firewallStore";
import { useUiStore } from "../../stores/uiStore";
import { ruleTarget, specRows } from "./firewallModel";

const ELEVATION_NOTE =
  "Windows will ask for administrator approval. PortLens then reads the rule back from Windows to confirm the change.";

/**
 * Every firewall confirmation and result. Mounted once in the app shell so the Processes,
 * Port Manager, Network Monitor and Firewall views share one flow.
 */
export function FirewallDialogs() {
  const preview = useFirewallStore((s) => s.preview);
  const previewError = useFirewallStore((s) => s.previewError);
  const pendingChange = useFirewallStore((s) => s.pendingChange);
  const busy = useFirewallStore((s) => s.busy);
  const lastResult = useFirewallStore((s) => s.lastResult);
  const lastError = useFirewallStore((s) => s.lastError);
  const { cancel, confirmBlock, confirmChange, dismissResult } = useFirewallStore.getState();
  const navigate = useUiStore((s) => s.navigate);

  if (previewError) {
    return (
      <Dialog
        title="This rule cannot be created"
        onCancel={cancel}
        actions={
          <button type="button" className="btn" data-autofocus onClick={cancel}>
            Close
          </button>
        }
      >
        <ErrorPanel error={previewError} />
      </Dialog>
    );
  }

  if (preview) {
    return (
      <Dialog
        title="Create a firewall block rule?"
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
            <button
              type="button"
              className="btn btn--danger"
              onClick={() => void confirmBlock()}
              disabled={busy}
            >
              {busy ? "Waiting for Windows" : "Create rule"}
            </button>
          </>
        }
      >
        <p className="dialog__lead">{preview.summary}</p>
        <dl className="kv">
          {specRows(preview.spec).map(([k, v]) => (
            <div key={k} style={{ display: "contents" }}>
              <dt>{k}</dt>
              <dd style={{ wordBreak: "break-all" }}>{v}</dd>
            </div>
          ))}
        </dl>
        {preview.warnings.length > 0 && (
          <div style={{ marginTop: 12 }}>
            <StatePanel variant="warning" title="Think twice">
              <ul className="explain-list">
                {preview.warnings.map((w) => (
                  <li key={w}>{w}</li>
                ))}
              </ul>
            </StatePanel>
          </div>
        )}
        <ul className="explain-list" style={{ marginTop: 12 }}>
          {preview.effects.map((e) => (
            <li key={e}>{e}</li>
          ))}
        </ul>
      </Dialog>
    );
  }

  if (pendingChange) {
    const { kind, rule } = pendingChange;
    const verb = kind === "remove" ? "Remove" : kind === "enable" ? "Enable" : "Disable";
    return (
      <Dialog
        title={`${verb} this PortLens rule?`}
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
            <button
              type="button"
              className={kind === "remove" ? "btn btn--danger" : "btn"}
              onClick={() => void confirmChange()}
              disabled={busy}
            >
              {busy ? "Waiting for Windows" : verb}
            </button>
          </>
        }
      >
        <dl className="kv">
          <dt>Rule</dt>
          <dd style={{ wordBreak: "break-all" }}>{rule.name}</dd>
          <dt>Applies to</dt>
          <dd>{ruleTarget(rule)}</dd>
        </dl>
        <p className="muted" style={{ fontSize: 12 }}>
          {kind === "remove"
            ? "The traffic this rule blocks will be allowed again (unless another rule blocks it)."
            : kind === "disable"
              ? "The rule stays in Windows Firewall but stops blocking until you enable it again."
              : "The rule starts blocking again."}{" "}
          {ELEVATION_NOTE}
        </p>
      </Dialog>
    );
  }

  if (lastResult || lastError) {
    const ok = lastResult?.verified === true;
    return (
      <Dialog
        title={lastError ? "Nothing was changed" : ok ? "Done" : "Change not confirmed"}
        onCancel={dismissResult}
        actions={
          <>
            <button
              type="button"
              className="btn btn--ghost"
              onClick={() => {
                dismissResult();
                navigate("firewall");
              }}
            >
              Open Firewall Manager
            </button>
            <button type="button" className="btn" data-autofocus onClick={dismissResult}>
              Close
            </button>
          </>
        }
      >
        {lastError ? (
          <ErrorPanel error={lastError} />
        ) : (
          lastResult && (
            <div className="chip-row" style={{ alignItems: "center" }}>
              {ok ? (
                <ShieldCheck size={18} aria-hidden color="var(--pl-success)" />
              ) : (
                <ShieldX size={18} aria-hidden color="var(--pl-warning)" />
              )}
              <span>{lastResult.message}</span>
            </div>
          )
        )}
        {lastResult && (
          <p className="muted" style={{ fontSize: 12, wordBreak: "break-all" }}>
            {lastResult.ruleName}
          </p>
        )}
      </Dialog>
    );
  }

  return null;
}
