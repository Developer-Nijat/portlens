import type { LucideIcon } from "lucide-react";

interface KpiCardProps {
  label: string;
  icon: LucideIcon;
  /** `null` renders an explicit unavailable state instead of a misleading zero. */
  value: string | null;
  hint?: string | undefined;
  /** 0-100; renders a usage meter when present. */
  meter?: number | null | undefined;
  meterColor?: string | undefined;
}

export function KpiCard({ label, icon: Icon, value, hint, meter, meterColor }: KpiCardProps) {
  return (
    <section className="card kpi" aria-label={label}>
      <div className="kpi__label">
        <Icon size={15} aria-hidden />
        {label}
      </div>
      <div className={`kpi__value${value == null ? " kpi__value--unavailable" : ""}`}>
        {value ?? "-"}
      </div>
      {meter != null && (
        <div
          className="meter"
          role="meter"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={Math.round(meter)}
        >
          <div
            className="meter__fill"
            style={{
              width: `${Math.min(100, Math.max(0, meter))}%`,
              ...(meterColor ? { background: meterColor } : {}),
            }}
          />
        </div>
      )}
      <div className="kpi__hint">{hint}</div>
    </section>
  );
}
