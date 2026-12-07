//! Event channel names pushed from Rust to the UI. Mirrored in `src/lib/events.ts`.

/// Payload: `SystemMetrics`.
pub const SYSTEM_METRICS: &str = "portlens://system-metrics";
/// Payload: `AppError`. Emitted when a metrics sample fails (once per failure streak).
pub const SYSTEM_METRICS_ERROR: &str = "portlens://system-metrics-error";
/// Payload: `AppSettings`. Emitted after settings were saved.
pub const SETTINGS_CHANGED: &str = "portlens://settings-changed";
