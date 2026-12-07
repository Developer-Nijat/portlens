use std::sync::Arc;

use portlens_core::error::AppError;
use portlens_core::status::{AppStatus, DatabaseStatus, ModuleId, ModuleState, ModuleStatus};
use portlens_core::system::{OsInfo, PrivilegeInfo};
use tauri::State;

use super::blocking;
use crate::state::AppState;

#[tauri::command]
pub async fn get_app_status(state: State<'_, Arc<AppState>>) -> Result<AppStatus, AppError> {
    let state = Arc::clone(&state);
    blocking(move || {
        let os = state.system.system_info(portlens_core::time::now_unix_ms());
        let database = match &state.db {
            Ok(db) => db.status().map_err(AppError::from),
            Err(e) => Err(e.clone()),
        };
        let privileges = os.as_ref().ok().map(|i| i.privileges);
        Ok(AppStatus {
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            started_at_ms: state.started_at_ms,
            modules: module_statuses(
                os.as_ref().map(|i| &i.os),
                database.as_ref(),
                privileges.as_ref(),
            ),
            database: database.ok(),
            privileges,
        })
    })
    .await
}

/// Module health shown in the UI. Modules that are not built yet are reported as
/// `Planned` with no data, never as active.
pub(crate) fn module_statuses(
    os: Result<&OsInfo, &AppError>,
    db: Result<&DatabaseStatus, &AppError>,
    privileges: Option<&PrivilegeInfo>,
) -> Vec<ModuleStatus> {
    let system = match os {
        Ok(os) if os.is_supported => (
            ModuleState::Active,
            format!("{} build {}", os.product_name, os.build_number),
        ),
        Ok(os) => (
            ModuleState::Unavailable,
            format!(
                "Unsupported Windows build {} (Windows 10 or 11 required)",
                os.build_number
            ),
        ),
        Err(e) => (
            ModuleState::Unavailable,
            format!("{}: {}", e.code, e.message),
        ),
    };
    let storage = match db {
        Ok(d) if d.integrity_ok && d.schema_version == d.latest_schema_version => (
            ModuleState::Active,
            format!(
                "SQLite schema v{} ({} mode)",
                d.schema_version,
                d.journal_mode.to_uppercase()
            ),
        ),
        Ok(d) => (
            ModuleState::Degraded,
            format!(
                "Schema v{}/{}; integrity {}",
                d.schema_version,
                d.latest_schema_version,
                if d.integrity_ok { "ok" } else { "check failed" }
            ),
        ),
        Err(e) => (
            ModuleState::Unavailable,
            format!("{}: {}", e.code, e.message),
        ),
    };
    let firewall_note = match privileges {
        Some(p) if p.is_elevated => "Planned for phase 8.",
        _ => {
            "Planned for phase 8. Changing firewall rules will require a separate, user-approved elevation."
        }
    };

    let m = |id, name: &str, (state, detail): (ModuleState, String), phase| ModuleStatus {
        id,
        name: name.to_string(),
        state,
        phase,
        detail,
    };
    let planned = |phase: u8| (ModuleState::Planned, format!("Planned for phase {phase}."));
    vec![
        m(ModuleId::System, "System information", system, 1),
        m(ModuleId::Storage, "Local database", storage, 1),
        m(ModuleId::Processes, "Process engine", planned(2), 2),
        m(ModuleId::Network, "Network engine", planned(3), 3),
        m(ModuleId::Ports, "Port mapping", planned(3), 3),
        m(ModuleId::Events, "Event engine", planned(5), 5),
        m(ModuleId::Privacy, "Privacy engine", planned(6), 6),
        m(ModuleId::Security, "Security engine", planned(7), 7),
        m(
            ModuleId::Firewall,
            "Firewall engine",
            (ModuleState::Planned, firewall_note.to_string()),
            8,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use portlens_core::error::ErrorCode;
    use portlens_core::system::ElevationType;

    fn os(build: u32, supported: bool) -> OsInfo {
        OsInfo {
            product_name: "Windows 11 Pro".into(),
            edition_id: None,
            display_version: None,
            major_version: 10,
            minor_version: 0,
            build_number: build,
            ubr: None,
            installation_type: None,
            is_windows11: build >= 22_000,
            is_supported: supported,
        }
    }

    fn db(ok: bool) -> DatabaseStatus {
        DatabaseStatus {
            schema_version: 1,
            latest_schema_version: 1,
            journal_mode: "wal".into(),
            foreign_keys: true,
            integrity_ok: ok,
            size_bytes: 1,
            location: "x".into(),
        }
    }

    fn state_of(list: &[ModuleStatus], id: ModuleId) -> ModuleState {
        list.iter().find(|m| m.id == id).unwrap().state
    }

    #[test]
    fn healthy_system_reports_active_core_and_planned_rest() {
        let o = os(26_100, true);
        let d = db(true);
        let list = module_statuses(Ok(&o), Ok(&d), None);
        assert_eq!(state_of(&list, ModuleId::System), ModuleState::Active);
        assert_eq!(state_of(&list, ModuleId::Storage), ModuleState::Active);
        for id in [
            ModuleId::Network,
            ModuleId::Processes,
            ModuleId::Firewall,
            ModuleId::Security,
        ] {
            assert_eq!(
                state_of(&list, id),
                ModuleState::Planned,
                "{id:?} must not claim to be active"
            );
        }
    }

    #[test]
    fn failures_are_reported_with_codes() {
        let err = AppError::new(
            ErrorCode::DatabaseUnavailable,
            "The local database is unavailable",
        );
        let o = os(9_600, false);
        let list = module_statuses(Ok(&o), Err(&err), None);
        assert_eq!(state_of(&list, ModuleId::System), ModuleState::Unavailable);
        let storage = list.iter().find(|m| m.id == ModuleId::Storage).unwrap();
        assert_eq!(storage.state, ModuleState::Unavailable);
        assert!(storage.detail.contains("PL-DB-001"));
    }

    #[test]
    fn integrity_failure_is_degraded() {
        let o = os(26_100, true);
        let d = db(false);
        let list = module_statuses(Ok(&o), Ok(&d), None);
        assert_eq!(state_of(&list, ModuleId::Storage), ModuleState::Degraded);
    }

    #[test]
    fn firewall_note_mentions_elevation_for_standard_users() {
        let o = os(26_100, true);
        let d = db(true);
        let p = PrivilegeInfo {
            is_elevated: false,
            elevation_type: ElevationType::Limited,
        };
        let list = module_statuses(Ok(&o), Ok(&d), Some(&p));
        let fw = list.iter().find(|m| m.id == ModuleId::Firewall).unwrap();
        assert!(fw.detail.contains("elevation"));
    }
}
