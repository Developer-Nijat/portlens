import { useEffect, useRef, type ReactNode } from "react";

interface DialogProps {
  title: string;
  children: ReactNode;
  /** Buttons; the first one with `data-autofocus` receives focus. */
  actions: ReactNode;
  onCancel: () => void;
  /** While busy, Escape and the backdrop do not close the dialog. */
  busy?: boolean;
}

/** Modal confirmation dialog. Escape or the backdrop cancels; focus moves into it. */
export function Dialog({ title, children, actions, onCancel, busy = false }: DialogProps) {
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const root = ref.current;
    const target = root?.querySelector<HTMLElement>("[data-autofocus]") ?? root;
    target?.focus();
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busy) {
        e.preventDefault();
        onCancel();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [busy, onCancel]);

  return (
    <div
      className="dialog-backdrop"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !busy) onCancel();
      }}
    >
      <div
        className="dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="dialog-title"
        ref={ref}
        tabIndex={-1}
      >
        <h2 className="dialog__title" id="dialog-title">
          {title}
        </h2>
        <div className="dialog__body">{children}</div>
        <div className="dialog__actions">{actions}</div>
      </div>
    </div>
  );
}
