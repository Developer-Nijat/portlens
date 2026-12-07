use std::sync::Arc;

use portlens_core::error::AppError;
use portlens_core::privacy::{DeviceSnapshot, StartupInventory};
use portlens_core::time::now_unix_ms;
use tauri::State;

use super::blocking;
use crate::scheduler::persist_startup;
use crate::state::AppState;

/// Latest startup inventory; `null` until the first scan completes.
#[tauri::command]
pub async fn get_startup_inventory(
    state: State<'_, Arc<AppState>>,
) -> Result<Option<StartupInventory>, AppError> {
    Ok(state.privacy.latest_startup().map(|s| (*s).clone()))
}

/// Scans the startup locations now (read-only) and returns the result.
#[tauri::command]
pub async fn refresh_startup_inventory(
    state: State<'_, Arc<AppState>>,
) -> Result<StartupInventory, AppError> {
    let state = Arc::clone(&state);
    blocking(move || {
        let now = now_unix_ms();
        let r = state.privacy.refresh_startup(now);
        persist_startup(&state, &r, now);
        Ok((*r.inventory).clone())
    })
    .await
}

/// Latest camera/microphone metadata; `null` until the first read completes.
#[tauri::command]
pub async fn get_device_usage(
    state: State<'_, Arc<AppState>>,
) -> Result<Option<DeviceSnapshot>, AppError> {
    Ok(state.privacy.latest_devices().map(|s| (*s).clone()))
}
