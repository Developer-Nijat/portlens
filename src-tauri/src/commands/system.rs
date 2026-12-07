use std::sync::Arc;

use portlens_core::error::AppError;
use portlens_core::system::{SystemInfo, SystemMetrics};
use portlens_core::time::now_unix_ms;
use tauri::State;

use super::blocking;
use crate::state::AppState;

#[tauri::command]
pub async fn get_system_info(state: State<'_, Arc<AppState>>) -> Result<SystemInfo, AppError> {
    let system = state.system.clone();
    blocking(move || system.system_info(now_unix_ms())).await
}

/// Returns the scheduler's latest sample, or takes one if none exists yet.
/// Live updates arrive on the `portlens://system-metrics` event.
#[tauri::command]
pub async fn get_system_metrics(
    state: State<'_, Arc<AppState>>,
) -> Result<SystemMetrics, AppError> {
    let system = state.system.clone();
    if let Some(m) = system.latest() {
        return Ok(m);
    }
    blocking(move || system.sample(now_unix_ms())).await
}
