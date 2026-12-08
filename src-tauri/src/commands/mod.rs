//! Typed IPC commands. Every command:
//! - is `async` and moves blocking work (Win32, SQLite) to the blocking pool,
//! - validates its input on the Rust side,
//! - returns `Result<Dto, AppError>` with a stable error code,
//! - is listed in `build.rs` and granted in `capabilities/default.json`.

pub mod activity;
pub mod app;
pub mod export;
pub mod firewall;
pub mod intel;
pub mod network;
pub mod privacy;
pub mod processes;
pub mod security;
pub mod settings;
pub mod system;

use portlens_core::error::AppError;
use tauri::{AppHandle, Emitter};

/// Emits an event; a failure is only logged (the UI also refreshes on its own).
pub(crate) fn emit_quiet<S: serde::Serialize + Clone>(app: &AppHandle, event: &str, payload: S) {
    if let Err(e) = app.emit(event, payload) {
        tracing::warn!(target: "ipc", event, error = %e, "emit failed");
    }
}

/// Runs blocking work off the async runtime threads (and off the UI thread).
pub(crate) async fn blocking<T, F>(f: F) -> Result<T, AppError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, AppError> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|_| AppError::internal("A background task failed unexpectedly"))?
}
