use std::sync::Arc;

use portlens_core::error::AppError;
use portlens_core::events::{EtwStatus, SessionAccess};
use portlens_core::firewall::FirewallSnapshot;
use portlens_core::network::NetworkSummary;
use portlens_core::privacy::{Availability, DeviceSnapshot, StartupInventory};
use portlens_core::process::ProcessSummary;
use portlens_core::security::SecuritySummary;
use portlens_core::status::{AppStatus, DatabaseStatus, ModuleId, ModuleState, ModuleStatus};
use portlens_core::system::OsInfo;
use portlens_storage::repositories;
use tauri::{AppHandle, State};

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
        let latest = state.processes.latest();
        let process_error = state.process_error.read().clone();
        let processes = match (&process_error, &latest) {
            (Some(e), _) => ProcessHealth::Failed(e),
            (None, Some(s)) => ProcessHealth::Running(&s.summary),
            (None, None) => ProcessHealth::Pending,
        };
        let latest_net = state.network.latest();
        let network_error = state.network_error.read().clone();
        let network = match (&network_error, &latest_net) {
            (Some(e), _) => NetworkHealth::Failed(e),
            (None, Some(s)) => NetworkHealth::Running(&s.summary),
            (None, None) => NetworkHealth::Pending,
        };
        let etw = state.etw.read().clone();
        Ok(AppStatus {
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            started_at_ms: state.started_at_ms,
            modules: module_statuses(
                os.as_ref().map(|i| &i.os),
                database.as_ref(),
                processes,
                network,
                etw.as_ref().map(|r| r.as_ref()),
                privacy_status(
                    state.privacy.latest_startup().as_deref(),
                    state.privacy.latest_devices().as_deref(),
                ),
                security_status(
                    state.db.is_ok(),
                    state
                        .db
                        .as_ref()
                        .ok()
                        .and_then(|db| db.with_conn(|c| repositories::security::summary(c)).ok())
                        .as_ref(),
                ),
                firewall_status(
                    state.firewall.latest().as_deref(),
                    state.firewall.helper_available(),
                    privileges.is_some_and(|p| p.is_elevated),
                ),
            ),
            database: database.ok(),
            database_recoverable: state.db.is_err() && state.db_recoverable,
            privileges,
        })
    })
    .await
}

/// Keeps a damaged database file aside (renamed, never deleted) and restarts PortLens so
/// it starts with a new, empty database. Only allowed when the open failed because the file
/// is damaged; the UI asks for confirmation first. Takes no path: the file is the app's own.
#[tauri::command]
pub async fn recover_database(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<String, AppError> {
    if state.db.is_ok() || !state.db_recoverable {
        return Err(AppError::invalid_input(
            "The database is not damaged; nothing to recover",
        ));
    }
    let path = state.db_path.clone();
    let moved = blocking(move || {
        portlens_storage::database::quarantine(&path, portlens_core::time::now_unix_ms())
            .map_err(AppError::from)
    })
    .await?;
    tracing::warn!(target: "storage", kept = %moved.display(), "damaged database kept aside; restarting with a new database");
    app.request_restart();
    Ok(moved.display().to_string())
}

/// Privacy engine health: unreadable startup sources are a permission limit (degraded).
/// Camera/microphone data is always "limited visibility" by nature (PRD 6.5).
pub(crate) fn privacy_status(
    startup: Option<&StartupInventory>,
    devices: Option<&DeviceSnapshot>,
) -> (ModuleState, String) {
    let Some(inv) = startup else {
        return (
            ModuleState::Active,
            "Waiting for the first startup scan".to_string(),
        );
    };
    let unreadable = inv
        .sources
        .iter()
        .filter(|s| {
            matches!(
                s.availability,
                Availability::AccessDenied | Availability::Failed
            )
        })
        .count();
    let readable = inv.sources.len() - unreadable;
    let device_note = match devices {
        Some(d)
            if d.devices
                .iter()
                .any(|x| x.availability == Availability::Available) =>
        {
            "camera/microphone: limited visibility (Windows ConsentStore metadata)"
        }
        Some(_) => "camera/microphone: no usage metadata available",
        None => "camera/microphone: waiting for the first read",
    };
    (
        if unreadable == 0 {
            ModuleState::Active
        } else {
            ModuleState::Degraded
        },
        format!(
            "{} startup items, {readable} of {} sources readable; {device_note}",
            inv.items.len(),
            inv.sources.len()
        ),
    )
}

/// Security engine health: rules run on snapshots; without the database alerts cannot be
/// stored or shown, so the engine is degraded.
pub(crate) fn security_status(
    db_ok: bool,
    summary: Option<&SecuritySummary>,
) -> (ModuleState, String) {
    if !db_ok {
        return (
            ModuleState::Degraded,
            "Rules run, but alerts cannot be stored without the database (PL-DB-001)".to_string(),
        );
    }
    let active = summary.map_or(0, |s| s.active);
    (
        ModuleState::Active,
        format!(
            "6 rules (SEC-001 to SEC-006) on snapshot observations; {active} active alert{}",
            if active == 1 { "" } else { "s" }
        ),
    )
}

/// Firewall engine health: reading needs no privileges; changes need the helper and the
/// user's administrator approval.
pub(crate) fn firewall_status(
    snap: Option<&FirewallSnapshot>,
    helper_available: bool,
    elevated: bool,
) -> (ModuleState, String) {
    let changes = match (helper_available, elevated) {
        (false, _) => "changes unavailable: the firewall helper is missing",
        (true, true) => "changes run through the firewall helper after confirmation",
        (true, false) => {
            "changes need a confirmation and the user's administrator approval (separate helper)"
        }
    };
    let Some(s) = snap else {
        return (
            ModuleState::Active,
            format!("Waiting for the first firewall read; {changes}"),
        );
    };
    if s.availability != Availability::Available {
        return (
            ModuleState::Degraded,
            format!(
                "Firewall state unreadable (PL-FW-001): {}",
                s.detail.as_deref().unwrap_or("no detail")
            ),
        );
    }
    let owned = s.rules.iter().filter(|r| r.owned).count();
    let off: Vec<&str> = s
        .profiles
        .iter()
        .filter(|p| p.enabled == Some(false))
        .map(|p| p.profile.label())
        .collect();
    let profiles = if off.is_empty() {
        "firewall on for every profile".to_string()
    } else {
        format!("firewall off for {}", off.join(", "))
    };
    (
        if helper_available {
            ModuleState::Active
        } else {
            ModuleState::Degraded
        },
        format!(
            "{} rules read ({owned} by PortLens), {profiles}; {changes}",
            s.rules.len()
        ),
    )
}

/// State of the process engine as seen by the status command.
pub(crate) enum ProcessHealth<'a> {
    Pending,
    Running(&'a ProcessSummary),
    Failed(&'a AppError),
}

pub(crate) enum NetworkHealth<'a> {
    Pending,
    Running(&'a NetworkSummary),
    Failed(&'a AppError),
}

/// Module health shown in the UI. Modules that are not built yet are reported as
/// `Planned` with no data, never as active.
#[allow(clippy::too_many_arguments)] // one input per module, assembled in one place
pub(crate) fn module_statuses(
    os: Result<&OsInfo, &AppError>,
    db: Result<&DatabaseStatus, &AppError>,
    processes: ProcessHealth<'_>,
    network: NetworkHealth<'_>,
    etw: Option<Result<&EtwStatus, &AppError>>,
    privacy: (ModuleState, String),
    security: (ModuleState, String),
    firewall: (ModuleState, String),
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
    let processes = match processes {
        ProcessHealth::Pending => (
            ModuleState::Active,
            "Waiting for the first process snapshot".to_string(),
        ),
        ProcessHealth::Running(s) if s.access_denied == 0 => (
            ModuleState::Active,
            format!("{} processes with full metadata", s.total),
        ),
        // Protected and other users' processes cannot be opened by a standard user and
        // some not even when elevated: that is a permission limit, reported as such.
        ProcessHealth::Running(s) => (
            ModuleState::Degraded,
            format!(
                "{} processes; {} with limited metadata (access denied by Windows)",
                s.total, s.access_denied
            ),
        ),
        ProcessHealth::Failed(e) => (
            ModuleState::Unavailable,
            format!("{}: {}", e.code, e.message),
        ),
    };
    let (network, ports) = match network {
        NetworkHealth::Pending => {
            let p = || {
                (
                    ModuleState::Active,
                    "Waiting for the first TCP/UDP snapshot".to_string(),
                )
            };
            (p(), p())
        }
        NetworkHealth::Running(s) => {
            // A table that failed (e.g. IPv6 disabled) is a partial view, reported as such.
            let state = if s.unavailable.is_empty() {
                ModuleState::Active
            } else {
                ModuleState::Degraded
            };
            let missing = if s.unavailable.is_empty() {
                String::new()
            } else {
                format!("; unavailable: {}", s.unavailable.join(", "))
            };
            (
                (
                    state,
                    format!(
                        "{} TCP connections, {} UDP endpoints{missing}",
                        s.tcp_connections, s.udp_endpoints
                    ),
                ),
                (
                    state,
                    format!(
                        "{} listening TCP sockets, {} processes with network activity",
                        s.listening_ports, s.network_processes
                    ),
                ),
            )
        }
        NetworkHealth::Failed(e) => {
            let f = || {
                (
                    ModuleState::Unavailable,
                    format!("{}: {}", e.code, e.message),
                )
            };
            (f(), f())
        }
    };
    // Snapshot comparison is the event source in every case; ETW only adds a note.
    let events = (
        ModuleState::Active,
        match etw {
            None => "Snapshot comparison; ETW probe pending".to_string(),
            Some(Ok(s)) => match s.session_access {
                SessionAccess::Allowed => {
                    "Snapshot comparison; ETW sessions are allowed but not used yet".to_string()
                }
                SessionAccess::Denied => {
                    "Snapshot comparison; ETW real-time sessions need administrator rights (PL-ETW-001)"
                        .to_string()
                }
                SessionAccess::Failed => {
                    "Snapshot comparison; ETW session probe failed (PL-ETW-001)".to_string()
                }
            },
            Some(Err(e)) => format!("Snapshot comparison; ETW unavailable ({})", e.code),
        },
    );

    let m = |id, name: &str, (state, detail): (ModuleState, String), phase| ModuleStatus {
        id,
        name: name.to_string(),
        state,
        phase,
        detail,
    };
    vec![
        m(ModuleId::System, "System information", system, 1),
        m(ModuleId::Storage, "Local database", storage, 1),
        m(ModuleId::Processes, "Process engine", processes, 2),
        m(ModuleId::Network, "Network engine", network, 3),
        m(ModuleId::Ports, "Port mapping", ports, 3),
        m(ModuleId::Events, "Event engine", events, 5),
        m(ModuleId::Privacy, "Privacy engine", privacy, 6),
        m(ModuleId::Security, "Security engine", security, 7),
        m(ModuleId::Firewall, "Firewall engine", firewall, 8),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use portlens_core::error::ErrorCode;
    use portlens_core::system::{ElevationType, PrivilegeInfo};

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
        let list = module_statuses(
            Ok(&o),
            Ok(&d),
            ProcessHealth::Pending,
            NetworkHealth::Pending,
            None,
            privacy_status(None, None),
            security_status(true, None),
            firewall_status(None, true, false),
        );
        assert_eq!(state_of(&list, ModuleId::System), ModuleState::Active);
        assert_eq!(state_of(&list, ModuleId::Storage), ModuleState::Active);
        assert_eq!(state_of(&list, ModuleId::Events), ModuleState::Active);
        assert_eq!(state_of(&list, ModuleId::Privacy), ModuleState::Active);
        assert_eq!(state_of(&list, ModuleId::Security), ModuleState::Active);
        assert_eq!(state_of(&list, ModuleId::Firewall), ModuleState::Active);
        assert!(
            list.iter().all(|m| m.state != ModuleState::Planned),
            "every module is built by phase 8"
        );
    }

    #[test]
    fn security_without_database_is_degraded() {
        let (state, detail) = security_status(false, None);
        assert_eq!(state, ModuleState::Degraded);
        assert!(detail.contains("PL-DB-001"));
        let s = SecuritySummary {
            active: 2,
            ..SecuritySummary::default()
        };
        let (state, detail) = security_status(true, Some(&s));
        assert_eq!(state, ModuleState::Active);
        assert!(detail.contains("2 active alerts"));
    }

    #[test]
    fn failures_are_reported_with_codes() {
        let err = AppError::new(
            ErrorCode::DatabaseUnavailable,
            "The local database is unavailable",
        );
        let o = os(9_600, false);
        let list = module_statuses(
            Ok(&o),
            Err(&err),
            ProcessHealth::Pending,
            NetworkHealth::Pending,
            None,
            privacy_status(None, None),
            security_status(true, None),
            firewall_status(None, true, false),
        );
        assert_eq!(state_of(&list, ModuleId::System), ModuleState::Unavailable);
        let storage = list.iter().find(|m| m.id == ModuleId::Storage).unwrap();
        assert_eq!(storage.state, ModuleState::Unavailable);
        assert!(storage.detail.contains("PL-DB-001"));
    }

    #[test]
    fn integrity_failure_is_degraded() {
        let o = os(26_100, true);
        let d = db(false);
        let list = module_statuses(
            Ok(&o),
            Ok(&d),
            ProcessHealth::Pending,
            NetworkHealth::Pending,
            None,
            privacy_status(None, None),
            security_status(true, None),
            firewall_status(None, true, false),
        );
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
        let list = module_statuses(
            Ok(&o),
            Ok(&d),
            ProcessHealth::Pending,
            NetworkHealth::Pending,
            None,
            privacy_status(None, None),
            security_status(true, None),
            firewall_status(None, true, false),
        );
        let fw = list.iter().find(|m| m.id == ModuleId::Firewall).unwrap();
        assert!(fw.detail.contains("administrator approval"));
        assert!(!p.is_elevated);
    }

    #[test]
    fn firewall_status_reports_unreadable_state_and_missing_helper() {
        let failed = FirewallSnapshot {
            availability: Availability::AccessDenied,
            detail: Some("denied".into()),
            profiles: Vec::new(),
            rules: Vec::new(),
            unreadable_rules: 0,
            collected_at_ms: 0,
        };
        let (state, detail) = firewall_status(Some(&failed), true, false);
        assert_eq!(state, ModuleState::Degraded);
        assert!(detail.contains("PL-FW-001"));
        let ok = FirewallSnapshot {
            availability: Availability::Available,
            detail: None,
            ..failed
        };
        assert_eq!(
            firewall_status(Some(&ok), true, false).0,
            ModuleState::Active
        );
        let (state, detail) = firewall_status(Some(&ok), false, false);
        assert_eq!(state, ModuleState::Degraded);
        assert!(detail.contains("helper is missing"));
    }

    fn summary(total: u32, denied: u32) -> ProcessSummary {
        ProcessSummary {
            collected_at_ms: 1,
            total,
            access_denied: denied,
            metadata_unavailable: 0,
            started_since_launch: 0,
            exited_since_launch: 0,
        }
    }

    #[test]
    fn process_module_reports_permission_limits() {
        let o = os(26_100, true);
        let d = db(true);
        let full = summary(120, 0);
        let list = module_statuses(
            Ok(&o),
            Ok(&d),
            ProcessHealth::Running(&full),
            NetworkHealth::Pending,
            None,
            privacy_status(None, None),
            security_status(true, None),
            firewall_status(None, true, false),
        );
        assert_eq!(state_of(&list, ModuleId::Processes), ModuleState::Active);

        let limited = summary(120, 14);
        let list = module_statuses(
            Ok(&o),
            Ok(&d),
            ProcessHealth::Running(&limited),
            NetworkHealth::Pending,
            None,
            privacy_status(None, None),
            security_status(true, None),
            firewall_status(None, true, false),
        );
        let p = list.iter().find(|m| m.id == ModuleId::Processes).unwrap();
        assert_eq!(p.state, ModuleState::Degraded);
        assert!(p.detail.contains("14") && p.detail.contains("access denied"));

        let err = AppError::new(ErrorCode::SystemQueryFailed, "Process list unavailable");
        let list = module_statuses(
            Ok(&o),
            Ok(&d),
            ProcessHealth::Failed(&err),
            NetworkHealth::Pending,
            None,
            privacy_status(None, None),
            security_status(true, None),
            firewall_status(None, true, false),
        );
        assert_eq!(
            state_of(&list, ModuleId::Processes),
            ModuleState::Unavailable
        );
    }

    #[test]
    fn privacy_reports_unreadable_sources_as_degraded() {
        use portlens_core::privacy::{ItemScope, SourceStatus, StartupSource};
        let src = |availability| SourceStatus {
            source: StartupSource::ScheduledTask,
            scope: ItemScope::Machine,
            location: "Task Scheduler".into(),
            availability,
            item_count: 0,
            detail: None,
        };
        let inv = |sources| StartupInventory {
            collected_at_ms: 1,
            items: vec![],
            sources,
            recent_changes: vec![],
        };
        let ok = inv(vec![
            src(Availability::Available),
            src(Availability::NotPresent),
        ]);
        assert_eq!(privacy_status(Some(&ok), None).0, ModuleState::Active);
        let denied = inv(vec![
            src(Availability::Available),
            src(Availability::AccessDenied),
        ]);
        let (state, detail) = privacy_status(Some(&denied), None);
        assert_eq!(state, ModuleState::Degraded);
        assert!(detail.contains("1 of 2 sources readable"));
    }
}
