import { Badge, type Tone } from "../../components/shared/Badge";
import { DataTable, type Column } from "../../components/shared/DataTable";
import type { ModuleState } from "../../types/generated/ModuleState";
import type { ModuleStatus } from "../../types/generated/ModuleStatus";

export const MODULE_STATE_PRESENTATION: Record<ModuleState, { label: string; tone: Tone }> = {
  active: { label: "Active", tone: "success" },
  degraded: { label: "Degraded", tone: "warning" },
  unavailable: { label: "Unavailable", tone: "danger" },
  planned: { label: "Planned", tone: "neutral" },
};

const STATE_ORDER: Record<ModuleState, number> = {
  unavailable: 0,
  degraded: 1,
  active: 2,
  planned: 3,
};

const COLUMNS: readonly Column<ModuleStatus>[] = [
  { id: "name", header: "Module", sortValue: (m) => m.name, width: 180 },
  {
    id: "state",
    header: "State",
    sortValue: (m) => STATE_ORDER[m.state],
    render: (m) => {
      const p = MODULE_STATE_PRESENTATION[m.state];
      return <Badge tone={p.tone}>{p.label}</Badge>;
    },
    width: 120,
  },
  { id: "phase", header: "Phase", sortValue: (m) => m.phase, align: "right", width: 70 },
  {
    id: "detail",
    header: "Detail",
    sortValue: (m) => m.detail,
    render: (m) => <span className="muted">{m.detail}</span>,
  },
];

export function ModuleStatusTable({ modules }: { modules: readonly ModuleStatus[] }) {
  return (
    <DataTable
      ariaLabel="Engine status"
      columns={COLUMNS}
      rows={modules}
      rowKey={(m) => m.id}
      initialSort={{ columnId: "phase", direction: "asc" }}
    />
  );
}
