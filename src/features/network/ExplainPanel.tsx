import { MessageSquareText } from "lucide-react";
import { useState } from "react";

import { Badge } from "../../components/shared/Badge";
import { ErrorPanel } from "../../components/shared/StatePanel";
import { commands } from "../../lib/ipc";
import { useUiStore } from "../../stores/uiStore";
import type { AppError } from "../../types/generated/AppError";
import type { ConnectionExplanation } from "../../types/generated/ConnectionExplanation";
import { SEVERITY_LABEL, SEVERITY_TONE, formatWeight } from "../security/securityModel";

type ExplainState =
  | { status: "idle" }
  | { status: "loading" }
  | { status: "ready"; data: ConnectionExplanation }
  | { status: "error"; error: AppError };

/**
 * "Explain this connection": facts PortLens observed locally about one socket. Mount with
 * `key={uid}` so a different connection starts from a clean state.
 */
export function ExplainPanel({ uid }: { uid: string }) {
  const [state, setState] = useState<ExplainState>({ status: "idle" });
  const navigate = useUiStore((s) => s.navigate);

  const load = () => {
    setState({ status: "loading" });
    commands.explainConnection(uid).then(
      (data) => setState({ status: "ready", data }),
      (error: unknown) => setState({ status: "error", error: error as AppError }),
    );
  };

  if (state.status === "idle" || state.status === "loading") {
    return (
      <button
        type="button"
        className="btn btn--sm"
        disabled={state.status === "loading"}
        onClick={load}
        style={{ marginTop: 12 }}
      >
        <MessageSquareText size={14} aria-hidden />
        Explain this connection
      </button>
    );
  }
  if (state.status === "error") {
    return (
      <div style={{ marginTop: 12 }}>
        <ErrorPanel error={state.error} />
      </div>
    );
  }

  const e = state.data;
  return (
    <div className="detail-section" aria-label="Connection explanation">
      <h3 className="detail-section__title">Explanation</h3>
      <p style={{ fontSize: 13, fontWeight: 600 }}>{e.headline}</p>
      <ul className="explain-list">
        {e.facts.map((f) => (
          <li key={f}>{f}</li>
        ))}
      </ul>
      {e.signals.length > 0 && (
        <>
          <h3 className="detail-section__title" style={{ marginTop: 12 }}>
            Facts the security rules weigh
          </h3>
          <table className="score-table">
            <tbody>
              {e.signals.map((s, i) => (
                <tr key={`${s.label}:${i}`}>
                  <td>{s.label}</td>
                  <td className={`mono ${s.weight < 0 ? "score-table__minus" : ""}`}>
                    {formatWeight(s.weight)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      {e.relatedAlerts.length > 0 && (
        <>
          <h3 className="detail-section__title" style={{ marginTop: 12 }}>
            Active alerts about this program
          </h3>
          <ul className="event-list">
            {e.relatedAlerts.map((a) => (
              <li key={a.id}>
                <Badge tone={SEVERITY_TONE[a.severity]}>{SEVERITY_LABEL[a.severity]}</Badge>
                <span className="event-list__name">{a.title}</span>
                <button type="button" className="link-btn" onClick={() => navigate("security")}>
                  Open
                </button>
              </li>
            ))}
          </ul>
        </>
      )}
      <h3 className="detail-section__title" style={{ marginTop: 12 }}>
        What PortLens cannot know
      </h3>
      <ul className="explain-list muted">
        {e.limits.map((l) => (
          <li key={l}>{l}</li>
        ))}
      </ul>
    </div>
  );
}
