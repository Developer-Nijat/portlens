import type { ViewDefinition } from "../../app/navigation";
import { Card } from "../../components/shared/Card";
import { StatePanel } from "../../components/shared/StatePanel";
import { PLANNED_CONTENT } from "./plannedContent";

/** Shown for modules that are not implemented yet. Shows no data, sample or otherwise. */
export function PlannedView({ view }: { view: ViewDefinition }) {
  const content = PLANNED_CONTENT[view.id];
  return (
    <div className="page" style={{ maxWidth: 1100 }}>
      <StatePanel variant="planned" title={`${view.label} is planned for phase ${view.phase}`}>
        This build does not collect this data yet, so nothing is shown here rather than sample data.
      </StatePanel>
      {content && (
        <div className="grid grid--2">
          <Card title="What this view will show">
            <ul className="muted" style={{ margin: 0, paddingLeft: 18 }}>
              {content.willShow.map((x) => (
                <li key={x}>{x}</li>
              ))}
            </ul>
          </Card>
          <Card title="Data sources and limits">
            <div className="field__help" style={{ marginBottom: 6 }}>
              Windows APIs
            </div>
            <ul style={{ margin: "0 0 12px", paddingLeft: 18 }}>
              {content.sources.map((x) => (
                <li key={x} className="mono">
                  {x}
                </li>
              ))}
            </ul>
            <div className="field__help" style={{ marginBottom: 6 }}>
              Known limits
            </div>
            <ul className="muted" style={{ margin: 0, paddingLeft: 18 }}>
              {content.limits.map((x) => (
                <li key={x}>{x}</li>
              ))}
            </ul>
          </Card>
        </div>
      )}
    </div>
  );
}
