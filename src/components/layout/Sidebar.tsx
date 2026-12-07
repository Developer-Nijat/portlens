import { NAV_GROUPS, VIEWS, isPlanned } from "../../app/navigation";
import { useSystemStore } from "../../stores/systemStore";
import { useUiStore } from "../../stores/uiStore";
import { StatusDot } from "../shared/Badge";
import { Logo } from "./Logo";

export function Sidebar() {
  const activeView = useUiStore((s) => s.activeView);
  const navigate = useUiStore((s) => s.navigate);
  const metricsError = useSystemStore((s) => s.metricsError);
  const hasMetrics = useSystemStore((s) => s.metrics.length > 0);

  const engine = metricsError
    ? { tone: "danger" as const, text: "Monitoring engine error" }
    : hasMetrics
      ? { tone: "success" as const, text: "Local monitoring engine active" }
      : { tone: "neutral" as const, text: "Monitoring engine starting" };

  return (
    <aside className="sidebar">
      <div className="sidebar__brand">
        <Logo size={30} />
        <div>
          <div className="sidebar__brand-name">PortLens</div>
          <div className="sidebar__brand-sub">System Intelligence</div>
        </div>
      </div>
      <nav className="sidebar__nav" aria-label="Main">
        {NAV_GROUPS.map((group) => (
          <div key={group}>
            <div className="sidebar__group-label">{group}</div>
            {VIEWS.filter((v) => v.group === group).map((v) => {
              const Icon = v.icon;
              const index = VIEWS.indexOf(v) + 1;
              return (
                <button
                  key={v.id}
                  type="button"
                  className="nav-item"
                  aria-current={activeView === v.id ? "page" : undefined}
                  onClick={() => navigate(v.id)}
                  title={`${v.label} (Ctrl+${index})`}
                >
                  <Icon size={16} aria-hidden />
                  <span className="nav-item__label">{v.label}</span>
                  {isPlanned(v) && (
                    <span className="nav-item__phase" title={`Planned for phase ${v.phase}`}>
                      P{v.phase}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        ))}
      </nav>
      <div className="sidebar__footer">
        <span className="statusbar__item">
          <StatusDot tone={engine.tone} />
          {engine.text}
        </span>
        <span className="faint">Local only. No cloud, no telemetry.</span>
      </div>
    </aside>
  );
}
