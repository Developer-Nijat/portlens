import { Hourglass, Info, TriangleAlert, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";

import type { AppError } from "../../types/generated/AppError";

type Variant = "planned" | "error" | "warning" | "info";

const ICONS: Record<Variant, LucideIcon> = {
  planned: Hourglass,
  error: TriangleAlert,
  warning: TriangleAlert,
  info: Info,
};

interface StatePanelProps {
  variant: Variant;
  title: string;
  children?: ReactNode;
  code?: string;
}

/** Explains why data is not shown and what the user can do. Never an empty screen (PRD 8.6). */
export function StatePanel({ variant, title, children, code }: StatePanelProps) {
  const Icon = ICONS[variant];
  return (
    <div className={`state state--${variant}`} role={variant === "error" ? "alert" : "status"}>
      <div className="state__icon">
        <Icon size={18} aria-hidden />
      </div>
      <div>
        <div className="state__title">{title}</div>
        {children && <div className="state__body">{children}</div>}
        {code && <div className="state__code">{code}</div>}
      </div>
    </div>
  );
}

export function ErrorPanel({ error, title }: { error: AppError; title?: string }) {
  return (
    <StatePanel
      variant="error"
      title={title ?? error.message}
      code={error.detail ? `${error.code} | ${error.detail}` : error.code}
    >
      {title ? error.message : null}
    </StatePanel>
  );
}
