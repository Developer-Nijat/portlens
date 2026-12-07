use std::sync::Arc;

use portlens_core::error::AppError;
use portlens_core::process::{ProcessDetails, ProcessSnapshot};
use tauri::State;

use super::blocking;
use crate::state::AppState;

/// Latest process snapshot taken by the scheduler; `null` until the first one completes.
#[tauri::command]
pub async fn get_process_snapshot(
    state: State<'_, Arc<AppState>>,
) -> Result<Option<ProcessSnapshot>, AppError> {
    if let Some(e) = state.process_error.read().clone()
        && state.processes.latest().is_none()
    {
        return Err(e);
    }
    Ok(state.processes.latest().map(|s| (*s).clone()))
}

/// Token user, elevation and architecture of one process instance. `created_at_ms` binds
/// the request to the instance the user selected, so a reused PID returns PL-PROC-002.
#[tauri::command]
pub async fn get_process_details(
    state: State<'_, Arc<AppState>>,
    pid: u32,
    created_at_ms: Option<i64>,
) -> Result<ProcessDetails, AppError> {
    if created_at_ms.is_some_and(|t| t <= 0) {
        return Err(AppError::invalid_input(
            "createdAtMs must be a positive timestamp",
        ));
    }
    let engine = state.processes.clone();
    blocking(move || engine.details(pid, created_at_ms)).await
}
