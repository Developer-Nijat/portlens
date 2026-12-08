use std::sync::Arc;

use portlens_core::error::AppError;
use portlens_core::events::{
    ACTIVITY_MAX_HOURS, ActivityBucket, EventSources, StorageInfo, TimelineEntry, TimelineQuery,
};
use portlens_core::time::now_unix_ms;
use portlens_storage::repositories;
use tauri::State;

use super::blocking;
use crate::state::AppState;

/// One page of the activity timeline, newest first.
#[tauri::command]
pub async fn get_timeline(
    state: State<'_, Arc<AppState>>,
    query: TimelineQuery,
) -> Result<Vec<TimelineEntry>, AppError> {
    query.validate().map_err(AppError::invalid_input)?;
    let db = state.database()?;
    blocking(move || {
        db.with_conn(|c| repositories::activity::timeline(c, &query))
            .map_err(AppError::from)
    })
    .await
}

/// Hourly event counts for the last `hours` hours (oldest first).
#[tauri::command]
pub async fn get_activity_stats(
    state: State<'_, Arc<AppState>>,
    hours: u32,
) -> Result<Vec<ActivityBucket>, AppError> {
    if hours == 0 || hours > ACTIVITY_MAX_HOURS {
        return Err(AppError::invalid_input(format!(
            "hours must be 1..={ACTIVITY_MAX_HOURS}"
        )));
    }
    let db = state.database()?;
    blocking(move || {
        db.with_conn(|c| repositories::activity::hourly_activity(c, now_unix_ms(), hours))
            .map_err(AppError::from)
    })
    .await
}

fn storage_info(state: &AppState) -> Result<StorageInfo, AppError> {
    let db = state.database()?;
    let tables = db
        .with_conn(|c| repositories::maintenance::table_counts(c))
        .map_err(AppError::from)?;
    let last = state.last_retention.read().clone();
    Ok(StorageInfo {
        tables,
        retention_days: state.settings.read().retention_days,
        last_retention_at_ms: last.as_ref().map(|(t, _)| *t),
        last_retention: last.map(|(_, r)| r),
    })
}

/// Row counts per table and the last retention run.
#[tauri::command]
pub async fn get_storage_info(state: State<'_, Arc<AppState>>) -> Result<StorageInfo, AppError> {
    let state = state.inner().clone();
    blocking(move || storage_info(&state)).await
}

/// Applies the retention setting now instead of waiting for the hourly run. Deletes only
/// history older than the configured number of days.
#[tauri::command]
pub async fn run_retention_now(state: State<'_, Arc<AppState>>) -> Result<StorageInfo, AppError> {
    let state = state.inner().clone();
    blocking(move || {
        state.database()?;
        crate::scheduler::run_retention(&state, now_unix_ms());
        storage_info(&state)
    })
    .await
}

/// Which event source is in use and why (ETW probe result), plus retention state.
#[tauri::command]
pub async fn get_event_sources(state: State<'_, Arc<AppState>>) -> Result<EventSources, AppError> {
    let settings = state.settings.read().clone();
    let (etw, etw_error) = match state.etw.read().clone() {
        Some(Ok(s)) => (Some(s), None),
        Some(Err(e)) => (None, Some(format!("{}: {}", e.code, e.message))),
        None => (None, None),
    };
    let last = state.last_retention.read().clone();
    Ok(EventSources {
        // Consuming ETW events is not implemented; even when a session is allowed the
        // snapshot comparison stays the source, and the UI says so.
        active_source: "snapshot".into(),
        process_interval_secs: settings.process_refresh_secs,
        network_interval_secs: settings.network_refresh_secs,
        etw,
        etw_error,
        retention_days: settings.retention_days,
        last_retention_at_ms: last.as_ref().map(|(t, _)| *t),
        last_retention: last.map(|(_, r)| r),
    })
}
