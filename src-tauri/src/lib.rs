//! PortLens application layer: Tauri setup, typed IPC commands and background scheduling.
//!
//! Layering (see docs/ARCHITECTURE.md):
//!   React UI -> (typed Tauri commands/events) -> this crate -> engines -> platform / storage

mod commands;
mod events;
mod logging;
mod scheduler;
mod state;
#[cfg(feature = "tray")]
mod tray;

use std::sync::Arc;

use tauri::{Manager, RunEvent};

use crate::state::AppState;

/// The per-user data folder. Debug builds accept `PORTLENS_DATA_DIR` so that tests (for
/// example database recovery) never touch the real database; release builds ignore it.
fn data_dir(app: &tauri::App) -> tauri::Result<std::path::PathBuf> {
    #[cfg(debug_assertions)]
    if let Some(dir) = std::env::var_os("PORTLENS_DATA_DIR").filter(|d| !d.is_empty()) {
        return Ok(std::path::PathBuf::from(dir));
    }
    app.path().app_local_data_dir()
}

pub fn run() {
    let app = tauri::Builder::default()
        .setup(|app| {
            let log_guard = match app.path().app_log_dir() {
                Ok(dir) => logging::init(&dir),
                Err(e) => {
                    eprintln!("PortLens: log directory unavailable: {e}");
                    None
                }
            };
            let data_dir = data_dir(app)?;
            let state = Arc::new(AppState::initialize(&data_dir, log_guard));
            let scheduler = scheduler::start(app.handle().clone(), state.clone());
            state.attach_scheduler(scheduler);
            app.manage(state);
            #[cfg(feature = "tray")]
            if let Err(e) = tray::create(app.handle()) {
                tracing::warn!(target: "app", error = %e, "notification area icon unavailable");
            }
            tracing::info!(target: "app", version = env!("CARGO_PKG_VERSION"), "PortLens started");
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::app::get_app_status,
            commands::app::recover_database,
            commands::system::get_system_info,
            commands::system::get_system_metrics,
            commands::settings::get_settings,
            commands::settings::update_settings,
            commands::activity::get_storage_info,
            commands::activity::run_retention_now,
            commands::export::export_csv,
            commands::processes::get_process_snapshot,
            commands::processes::get_process_details,
            commands::network::get_network_snapshot,
            commands::network::get_port_history,
            commands::intel::get_executable_infos,
            commands::intel::get_process_executable,
            commands::activity::get_timeline,
            commands::activity::get_activity_stats,
            commands::activity::get_event_sources,
            commands::privacy::get_startup_inventory,
            commands::privacy::refresh_startup_inventory,
            commands::privacy::get_device_usage,
            commands::security::get_security_summary,
            commands::security::list_alerts,
            commands::security::update_alert,
            commands::security::list_suppressions,
            commands::security::remove_suppression,
            commands::security::explain_connection,
            commands::firewall::get_firewall_snapshot,
            commands::firewall::refresh_firewall,
            commands::firewall::preview_block_rule,
            commands::firewall::apply_block_rule,
            commands::firewall::set_firewall_rule_enabled,
            commands::firewall::remove_firewall_rule,
            commands::firewall::list_firewall_actions,
        ])
        .build(tauri::generate_context!());

    let app = match app {
        Ok(app) => app,
        Err(e) => {
            eprintln!("PortLens failed to start: {e}");
            std::process::exit(1);
        }
    };

    app.run(|handle, event| {
        if let RunEvent::Exit = event
            && let Some(state) = handle.try_state::<Arc<AppState>>()
        {
            state.shutdown();
        }
    });
}
