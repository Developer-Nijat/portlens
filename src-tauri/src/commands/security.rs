use std::sync::Arc;

use portlens_core::error::{AppError, ErrorCode};
use portlens_core::security::{
    AlertDecision, AlertQuery, ConnectionExplanation, SecurityAlert, SecuritySummary, Suppression,
};
use portlens_core::time::now_unix_ms;
use portlens_engines::explain::{ExplainContext, explain_connection as explain};
use portlens_storage::repositories;
use tauri::{AppHandle, State};

use super::blocking;
use crate::events;
use crate::state::AppState;

/// Counts of active (open or acknowledged) alerts by severity.
#[tauri::command]
pub async fn get_security_summary(
    state: State<'_, Arc<AppState>>,
) -> Result<SecuritySummary, AppError> {
    let db = state.database()?;
    blocking(move || {
        db.with_conn(|c| repositories::security::summary(c))
            .map_err(AppError::from)
    })
    .await
}

/// Alerts, newest first, filtered by status and minimum severity.
#[tauri::command]
pub async fn list_alerts(
    state: State<'_, Arc<AppState>>,
    query: AlertQuery,
) -> Result<Vec<SecurityAlert>, AppError> {
    query.validate().map_err(AppError::invalid_input)?;
    let db = state.database()?;
    blocking(move || {
        db.with_conn(|c| repositories::security::list_alerts(c, &query))
            .map_err(AppError::from)
    })
    .await
}

/// Records the user's decision on an alert. Trusting a subject stops the same rule from
/// raising alerts about it until the trust is removed. Nothing on the system is changed.
#[tauri::command]
pub async fn update_alert(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    decision: AlertDecision,
) -> Result<SecurityAlert, AppError> {
    decision.validate().map_err(AppError::invalid_input)?;
    let state = Arc::clone(&state);
    let updated = blocking(move || {
        let db = state.database()?;
        let alert = db
            .with_conn(|c| repositories::security::decide(c, &decision, now_unix_ms()))
            .map_err(AppError::from)?
            .ok_or_else(|| AppError::invalid_input("No alert with this id"))?;
        if decision.trust_subject {
            state.security.trust(alert.rule, alert.subject.clone());
        }
        Ok(alert)
    })
    .await?;
    super::emit_quiet(&app, events::SECURITY_UPDATED, 0usize);
    Ok(updated)
}

/// Rule + subject pairs the user trusted.
#[tauri::command]
pub async fn list_suppressions(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<Suppression>, AppError> {
    let db = state.database()?;
    blocking(move || {
        db.with_conn(|c| repositories::security::list_suppressions(c))
            .map_err(AppError::from)
    })
    .await
}

/// Removes a trust entry: the rule can raise alerts about the subject again.
#[tauri::command]
pub async fn remove_suppression(state: State<'_, Arc<AppState>>, id: i64) -> Result<(), AppError> {
    let state = Arc::clone(&state);
    blocking(move || {
        let db = state.database()?;
        let removed = db
            .with_conn(|c| repositories::security::remove_suppression(c, id))
            .map_err(AppError::from)?
            .ok_or_else(|| AppError::invalid_input("No trust entry with this id"))?;
        state.security.untrust(removed.rule, &removed.subject);
        Ok(())
    })
    .await
}

/// Plain-language facts about one open connection from the latest snapshot. The UI names
/// the connection by its id; everything else comes from PortLens' own observations.
#[tauri::command]
pub async fn explain_connection(
    state: State<'_, Arc<AppState>>,
    uid: String,
) -> Result<ConnectionExplanation, AppError> {
    if uid.is_empty() || uid.len() > 512 {
        return Err(AppError::invalid_input("Invalid connection id"));
    }
    let state = Arc::clone(&state);
    blocking(move || {
        let snap = state.network.latest().ok_or_else(|| {
            AppError::new(
                ErrorCode::NetworkTableUnavailable,
                "No network snapshot yet",
            )
        })?;
        let conn = snap
            .connections
            .iter()
            .find(|c| c.uid == uid)
            .ok_or_else(|| {
                AppError::new(
                    ErrorCode::ConnectionMetadataIncomplete,
                    "This connection is no longer open",
                )
            })?;
        let same: Vec<_> = if conn.pid == 0 {
            Vec::new()
        } else {
            snap.connections
                .iter()
                .filter(|c| c.pid == conn.pid)
                .cloned()
                .collect()
        };
        let signature = conn
            .executable_path
            .as_deref()
            .and_then(|p| state.intel.cached(p))
            .map(|i| i.signature);
        let alerts = match (&conn.executable_path, &state.db) {
            (Some(p), Ok(db)) => db
                .with_conn(|c| repositories::security::active_for_executable(c, p))
                .unwrap_or_else(|e| {
                    tracing::warn!(target: "security", error = %e, "related alerts unreadable");
                    Vec::new()
                }),
            _ => Vec::new(),
        };
        let poll_secs = state.settings.read().network_refresh_secs;
        Ok(explain(
            conn,
            ExplainContext {
                signature: signature.as_ref(),
                same_process: &same,
                alerts,
                poll_secs,
            },
        ))
    })
    .await
}
