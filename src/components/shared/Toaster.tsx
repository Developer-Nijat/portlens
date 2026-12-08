import { X } from "lucide-react";

import { useToastStore } from "../../stores/toastStore";
import { useUiStore } from "../../stores/uiStore";

/** Renders in-app notifications. Mounted once in the app shell. */
export function Toaster() {
  const toasts = useToastStore((s) => s.toasts);
  const dismiss = useToastStore((s) => s.dismiss);
  const navigate = useUiStore((s) => s.navigate);
  if (toasts.length === 0) return null;
  return (
    <div className="toaster" role="status" aria-live="polite">
      {toasts.map((t) => (
        <div key={t.id} className={`toast toast--${t.tone}`}>
          <div className="toast__text">
            <div className="toast__title">{t.title}</div>
            {t.body && <div className="toast__body">{t.body}</div>}
            {t.action && (
              <button
                type="button"
                className="btn btn--sm btn--ghost toast__action"
                onClick={() => {
                  dismiss(t.id);
                  if (t.action) navigate(t.action.view);
                }}
              >
                {t.action.label}
              </button>
            )}
          </div>
          <button
            type="button"
            className="icon-btn"
            aria-label="Dismiss notification"
            onClick={() => dismiss(t.id)}
          >
            <X size={14} aria-hidden />
          </button>
        </div>
      ))}
    </div>
  );
}
