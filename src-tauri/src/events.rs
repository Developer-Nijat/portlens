//! Event channel names pushed from Rust to the UI. Mirrored in `src/lib/events.ts`.

/// Payload: `SystemMetrics`.
pub const SYSTEM_METRICS: &str = "portlens://system-metrics";
/// Payload: `AppError`. Emitted when a metrics sample fails (once per failure streak).
pub const SYSTEM_METRICS_ERROR: &str = "portlens://system-metrics-error";
/// Payload: `ProcessSummary`. Emitted after every process refresh; the UI then fetches
/// the full list with `get_process_snapshot` only while the Processes view is open.
pub const PROCESSES_UPDATED: &str = "portlens://processes-updated";
/// Payload: `AppError`. Emitted when a process snapshot fails (once per failure streak).
pub const PROCESSES_ERROR: &str = "portlens://processes-error";
/// Payload: `NetworkSummary`. Emitted after every network refresh.
pub const NETWORK_UPDATED: &str = "portlens://network-updated";
/// Payload: `AppError`. Emitted when the TCP/UDP tables cannot be read (once per streak).
pub const NETWORK_ERROR: &str = "portlens://network-error";
/// Payload: number of executables newly hashed/verified. The UI then reloads the map.
pub const INTEL_UPDATED: &str = "portlens://intel-updated";
/// Payload: number of startup changes detected by the scan (may be 0).
pub const STARTUP_UPDATED: &str = "portlens://startup-updated";
/// Payload: `DeviceSnapshot`. Emitted when camera/microphone metadata changed.
pub const DEVICES_UPDATED: &str = "portlens://devices-updated";
/// Payload: number of alerts created by the evaluation (repeats of an active alert are
/// counted on that alert). The UI then reloads alerts and the summary.
pub const SECURITY_UPDATED: &str = "portlens://security-updated";
/// Payload: number (unused). Emitted after a firewall read or change; the UI reloads.
pub const FIREWALL_UPDATED: &str = "portlens://firewall-updated";
/// Payload: `AppSettings`. Emitted after settings were saved.
pub const SETTINGS_CHANGED: &str = "portlens://settings-changed";
