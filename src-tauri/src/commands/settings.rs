use std::sync::Arc;

use portlens_core::error::AppError;
use portlens_core::settings::AppSettings;
use portlens_core::time::now_unix_ms;
use portlens_storage::repositories;
use tauri::{AppHandle, Emitter, State};

use super::blocking;
use crate::events;
use crate::state::AppState;

#[tauri::command]
pub async fn get_settings(state: State<'_, Arc<AppState>>) -> Result<AppSettings, AppError> {
    Ok(state.settings.read().clone())
}

/// Validates, persists and applies new settings. The payload is deserialized with
/// `deny_unknown_fields`, so unexpected keys are rejected before reaching this point.
#[tauri::command]
pub async fn update_settings(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    settings: AppSettings,
) -> Result<AppSettings, AppError> {
    settings.validate()?;
    let db = state.database()?;
    let to_save = settings.clone();
    blocking(move || {
        db.with_conn(|c| repositories::settings::save(c, &to_save, now_unix_ms()))
            .map_err(AppError::from)
    })
    .await?;

    *state.settings.write() = settings.clone();
    state.reconfigure_scheduler();
    tracing::info!(target: "settings", "settings updated");
    if let Err(e) = app.emit(events::SETTINGS_CHANGED, &settings) {
        tracing::warn!(target: "settings", error = %e, "emit failed");
    }
    Ok(settings)
}
