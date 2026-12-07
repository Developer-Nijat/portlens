use std::sync::Arc;

use portlens_core::error::{AppError, ErrorCode};
use portlens_core::signature::ExecutableInfo;
use portlens_core::time::now_unix_ms;
use tauri::State;

use super::blocking;
use crate::scheduler::persist_intel;
use crate::state::AppState;

/// Every executable checked so far (cached results only; no file access).
#[tauri::command]
pub async fn get_executable_infos(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<ExecutableInfo>, AppError> {
    Ok(state.intel.all())
}

/// Hash and signature of a running process' executable, checked now if needed.
///
/// The UI names a process instance, never a file path: the path comes from the process
/// snapshot, so IPC cannot be used to read arbitrary files.
#[tauri::command]
pub async fn get_process_executable(
    state: State<'_, Arc<AppState>>,
    pid: u32,
    created_at_ms: Option<i64>,
) -> Result<ExecutableInfo, AppError> {
    let snap = state
        .processes
        .latest()
        .ok_or_else(|| AppError::new(ErrorCode::ProcessExited, "No process snapshot yet"))?;
    let process = snap
        .processes
        .iter()
        .find(|p| p.pid == pid && p.created_at_ms == created_at_ms)
        .ok_or_else(|| AppError::new(ErrorCode::ProcessExited, "The process has exited"))?;
    let path = process.executable_path.clone().ok_or_else(|| {
        AppError::new(
            ErrorCode::ProcessAccessDenied,
            "The executable path of this process is not available",
        )
    })?;
    let state = Arc::clone(&state);
    blocking(move || {
        let r = state.intel.inspect(&path, now_unix_ms());
        if r.computed {
            persist_intel(&state, std::slice::from_ref(&r.info));
        }
        Ok(r.info)
    })
    .await
}
