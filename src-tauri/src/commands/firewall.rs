use std::sync::Arc;

use portlens_core::error::{AppError, ErrorCode};
use portlens_core::firewall::{
    ActionOutcome, BlockRequest, BlockTarget, DECLINED_MESSAGE, FirewallActionRecord,
    FirewallChangeResult, FirewallOperation, FirewallSnapshot, MAX_RULE_NAME, ResolvedTarget,
    RulePreview, parse_block_address,
};
use portlens_core::time::now_unix_ms;
use portlens_storage::repositories;
use tauri::{AppHandle, State};

use super::{blocking, emit_quiet};
use crate::events;
use crate::state::AppState;

const MAX_ACTIONS: u32 = 200;

/// Latest firewall read; `null` until the first read completes.
#[tauri::command]
pub async fn get_firewall_snapshot(
    state: State<'_, Arc<AppState>>,
) -> Result<Option<FirewallSnapshot>, AppError> {
    Ok(state.firewall.latest().map(|s| (*s).clone()))
}

/// Reads the firewall profiles and rules now (no privileges needed).
#[tauri::command]
pub async fn refresh_firewall(
    state: State<'_, Arc<AppState>>,
) -> Result<FirewallSnapshot, AppError> {
    let state = Arc::clone(&state);
    blocking(move || Ok((*state.firewall.refresh(now_unix_ms())).clone())).await
}

/// Resolves what the user asked to block. A program is named by its running process
/// instance; the path comes from the process snapshot, never from the UI.
fn resolve(state: &AppState, target: &BlockTarget) -> Result<ResolvedTarget, AppError> {
    match target {
        BlockTarget::Application { pid, created_at_ms } => {
            let snap = state.processes.latest().ok_or_else(|| {
                AppError::new(ErrorCode::ProcessExited, "No process snapshot yet")
            })?;
            let p = snap
                .processes
                .iter()
                .find(|p| p.pid == *pid && p.created_at_ms == *created_at_ms)
                .ok_or_else(|| AppError::new(ErrorCode::ProcessExited, "The process has exited"))?;
            let path = p.executable_path.clone().ok_or_else(|| {
                AppError::new(
                    ErrorCode::ProcessAccessDenied,
                    "The executable path of this process is not available, so no rule can be made for it",
                )
            })?;
            Ok(ResolvedTarget::Application { path })
        }
        BlockTarget::RemoteAddress { address } => Ok(ResolvedTarget::RemoteAddress {
            address: parse_block_address(address).map_err(AppError::invalid_input)?,
        }),
        BlockTarget::LocalPort { protocol, port } => {
            if *port == 0 {
                return Err(AppError::invalid_input("Port must be 1 to 65535"));
            }
            Ok(ResolvedTarget::LocalPort {
                protocol: *protocol,
                port: *port,
            })
        }
    }
}

/// Builds the exact rule for the confirmation dialog. Nothing is changed.
#[tauri::command]
pub async fn preview_block_rule(
    state: State<'_, Arc<AppState>>,
    request: BlockRequest,
) -> Result<RulePreview, AppError> {
    let target = resolve(&state, &request.target)?;
    state
        .firewall
        .preview(&target, request.direction, &request.profiles, now_unix_ms())
}

fn check_name(name: &str) -> Result<(), AppError> {
    if name.is_empty() || name.chars().count() > MAX_RULE_NAME {
        return Err(AppError::invalid_input("Invalid rule name"));
    }
    Ok(())
}

fn log_action(
    state: &AppState,
    operation: FirewallOperation,
    name: &str,
    result: &Result<FirewallChangeResult, AppError>,
) {
    let (outcome, message) = match result {
        Ok(r) if r.verified => (ActionOutcome::Verified, r.message.clone()),
        Ok(r) => (ActionOutcome::Unverified, r.message.clone()),
        Err(e) if e.message == DECLINED_MESSAGE => (ActionOutcome::Declined, e.message.clone()),
        Err(e) => (
            ActionOutcome::Failed,
            match &e.detail {
                Some(d) => format!("{} ({d})", e.message),
                None => e.message.clone(),
            },
        ),
    };
    let Ok(db) = &state.db else { return };
    if let Err(e) = db.with_conn(|c| {
        repositories::firewall::record_action(c, operation, name, outcome, &message, now_unix_ms())
    }) {
        tracing::warn!(target: "firewall", error = %e, "firewall action not logged");
    }
    tracing::info!(target: "firewall", op = operation.as_str(), outcome = outcome.as_str(), "firewall change");
}

/// Runs a confirmed change after the UI's confirmation dialog: Windows asks for
/// administrator approval, then the rule is read back. Always refreshes the snapshot.
async fn change(
    app: AppHandle,
    state: Arc<AppState>,
    operation: FirewallOperation,
    name: String,
) -> Result<FirewallChangeResult, AppError> {
    check_name(&name)?;
    let result = blocking(move || {
        let now = now_unix_ms();
        let before = state.firewall.provider_rule(&name).ok().flatten();
        let spec = state.firewall.pending_spec(&name, now);
        let result = match operation {
            FirewallOperation::Create => state.firewall.create(&name, now),
            FirewallOperation::Enable => state.firewall.set_enabled(&name, true),
            FirewallOperation::Disable => state.firewall.set_enabled(&name, false),
            FirewallOperation::Remove => state.firewall.remove(&name),
        };
        log_action(&state, operation, &name, &result);
        if let (Ok(r), Ok(db)) = (&result, &state.db) {
            let saved = db.with_conn(|c| match operation {
                FirewallOperation::Create => match &spec {
                    Some(s) => repositories::firewall::record_created(c, s, now),
                    None => Ok(()),
                },
                FirewallOperation::Enable | FirewallOperation::Disable => {
                    repositories::firewall::record_state(
                        c,
                        &name,
                        before.as_ref(),
                        r.rule.as_ref().is_some_and(|x| x.enabled),
                        now,
                    )
                }
                FirewallOperation::Remove => {
                    repositories::firewall::record_removed(c, &name, before.as_ref(), now)
                }
            });
            if let Err(e) = saved {
                tracing::warn!(target: "firewall", error = %e, "firewall rule history not saved");
            }
        }
        state.firewall.refresh(now_unix_ms());
        result
    })
    .await;
    emit_quiet(&app, events::FIREWALL_UPDATED, 1usize);
    result
}

/// Creates the rule returned by `preview_block_rule` (by its name, within 5 minutes).
#[tauri::command]
pub async fn apply_block_rule(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    name: String,
) -> Result<FirewallChangeResult, AppError> {
    change(app, Arc::clone(&state), FirewallOperation::Create, name).await
}

/// Enables or disables a rule PortLens created.
#[tauri::command]
pub async fn set_firewall_rule_enabled(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    name: String,
    enabled: bool,
) -> Result<FirewallChangeResult, AppError> {
    let op = if enabled {
        FirewallOperation::Enable
    } else {
        FirewallOperation::Disable
    };
    change(app, Arc::clone(&state), op, name).await
}

/// Removes a rule PortLens created.
#[tauri::command]
pub async fn remove_firewall_rule(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    name: String,
) -> Result<FirewallChangeResult, AppError> {
    change(app, Arc::clone(&state), FirewallOperation::Remove, name).await
}

/// Firewall change log, newest first.
#[tauri::command]
pub async fn list_firewall_actions(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<FirewallActionRecord>, AppError> {
    let db = state.database()?;
    blocking(move || {
        db.with_conn(|c| repositories::firewall::list_actions(c, MAX_ACTIONS))
            .map_err(AppError::from)
    })
    .await
}
