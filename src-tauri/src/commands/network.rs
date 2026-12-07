use std::sync::Arc;

use portlens_core::error::AppError;
use portlens_core::network::{NetworkSnapshot, PortHistoryEntry, Protocol};
use portlens_storage::repositories;
use tauri::State;

use super::blocking;
use crate::state::AppState;

/// Latest TCP/UDP snapshot taken by the scheduler; `null` until the first one completes.
#[tauri::command]
pub async fn get_network_snapshot(
    state: State<'_, Arc<AppState>>,
) -> Result<Option<NetworkSnapshot>, AppError> {
    let latest = state.network.latest();
    if latest.is_none()
        && let Some(e) = state.network_error.read().clone()
    {
        return Err(e);
    }
    Ok(latest.map(|s| (*s).clone()))
}

/// Stored listeners / UDP endpoints of one local port, newest first.
#[tauri::command]
pub async fn get_port_history(
    state: State<'_, Arc<AppState>>,
    protocol: String,
    port: u16,
) -> Result<Vec<PortHistoryEntry>, AppError> {
    let protocol = Protocol::parse(&protocol)
        .ok_or_else(|| AppError::invalid_input("protocol must be tcp, tcp6, udp or udp6"))?;
    let db = state.database()?;
    blocking(move || {
        db.with_conn(|c| repositories::connections::port_history(c, protocol, port))
            .map_err(AppError::from)
    })
    .await
}
