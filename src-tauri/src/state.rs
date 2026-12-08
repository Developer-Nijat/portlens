//! Process-wide application state shared by commands and background workers.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use portlens_core::error::AppError;
use portlens_core::events::{EtwStatus, RetentionReport};
use portlens_core::settings::AppSettings;
use portlens_core::time::now_unix_ms;
use portlens_engines::firewall::FirewallEngine;
use portlens_engines::intel::IntelEngine;
use portlens_engines::network::NetworkEngine;
use portlens_engines::privacy::PrivacyEngine;
use portlens_engines::process::ProcessEngine;
use portlens_engines::security::{ConnObservation, ListenProfile, SecurityEngine};
use portlens_engines::system::SystemEngine;
use portlens_storage::{Database, repositories};
use tracing_appender::non_blocking::WorkerGuard;

use crate::scheduler::SchedulerHandle;

pub const DATABASE_FILE: &str = "portlens.db";

pub struct AppState {
    pub started_at_ms: i64,
    /// A database failure must not take the whole app down (PRD 4.2): monitoring keeps
    /// working and the UI shows PL-DB-001 with the reason.
    pub db: Result<Arc<Database>, AppError>,
    pub db_path: PathBuf,
    /// The database file is damaged (not locked, not a newer schema): the UI may offer to
    /// keep it aside and start a new one (`recover_database`), never automatically.
    pub db_recoverable: bool,
    pub system: Arc<SystemEngine>,
    pub processes: Arc<ProcessEngine>,
    /// Last process snapshot error, cleared on the next success.
    pub process_error: RwLock<Option<AppError>>,
    pub network: Arc<NetworkEngine>,
    pub network_error: RwLock<Option<AppError>>,
    pub intel: Arc<IntelEngine>,
    pub privacy: Arc<PrivacyEngine>,
    pub security: Arc<SecurityEngine>,
    /// New connections whose process the process worker has not listed yet; resolved on
    /// the next security ticks (see `scheduler::resolve_deferred`).
    pub deferred_observations: Mutex<Vec<ConnObservation>>,
    pub firewall: Arc<FirewallEngine>,
    pub settings: RwLock<AppSettings>,
    /// ETW probe result (filled by the maintenance worker; `Err` keeps the reason).
    pub etw: RwLock<Option<Result<EtwStatus, AppError>>>,
    /// Last retention run: (time, report).
    pub last_retention: RwLock<Option<(i64, RetentionReport)>>,
    scheduler: Mutex<Option<SchedulerHandle>>,
    _log_guard: Option<WorkerGuard>,
}

/// Loads listening history (SEC-006) and trusted subjects into the security engine.
fn seed_security(db: &Database, security: &SecurityEngine) {
    match db.with_conn(|c| repositories::security::listen_profiles(c)) {
        Ok(rows) => security.seed_profiles(rows.into_iter().map(|(path, first, ports)| {
            (
                path,
                ListenProfile {
                    first_seen_ms: first,
                    ports: ports.into_iter().collect(),
                },
            )
        })),
        Err(e) => tracing::warn!(target: "storage", error = %e, "listening history unreadable"),
    }
    match db.with_conn(|c| repositories::security::list_suppressions(c)) {
        Ok(list) => security.set_trusted(list.into_iter().map(|s| (s.rule, s.subject))),
        Err(e) => tracing::warn!(target: "storage", error = %e, "trusted subjects unreadable"),
    }
}

impl AppState {
    pub fn initialize(data_dir: &Path, log_guard: Option<WorkerGuard>) -> Self {
        let started_at_ms = now_unix_ms();
        let db_path = data_dir.join(DATABASE_FILE);
        let mut db_recoverable = false;
        let db = match Database::open(&db_path, started_at_ms) {
            Ok((db, report)) => {
                tracing::info!(
                    target: "storage",
                    from = report.from_version,
                    to = report.to_version,
                    applied = report.applied.len(),
                    backup = report.backup_created,
                    "database ready"
                );
                Ok(Arc::new(db))
            }
            Err(e) => {
                db_recoverable = e.is_corruption();
                tracing::error!(target: "storage", error = %e, damaged = db_recoverable, "database unavailable");
                Err(AppError::from(e))
            }
        };

        let settings = match &db {
            Ok(db) => db.with_conn(|c| repositories::settings::load(c)).unwrap_or_else(|e| {
                tracing::warn!(target: "storage", error = %e, "settings unreadable; using defaults");
                AppSettings::default()
            }),
            Err(_) => AppSettings::default(),
        };

        let intel = Arc::new(IntelEngine::new(portlens_platform::file_intel_provider()));
        if let Ok(db) = &db {
            match db.with_conn(|c| repositories::signatures::load_latest(c)) {
                Ok(entries) => intel.seed(entries),
                Err(e) => {
                    tracing::warn!(target: "storage", error = %e, "signature cache unreadable")
                }
            }
        }
        let privacy = Arc::new(PrivacyEngine::new(portlens_platform::privacy_provider()));
        if let Ok(db) = &db {
            match db.with_conn(|c| repositories::privacy::load_present(c)) {
                Ok(items) => privacy.seed(items),
                Err(e) => {
                    tracing::warn!(target: "storage", error = %e, "startup history unreadable")
                }
            }
        }
        let security = Arc::new(SecurityEngine::new(started_at_ms));
        if let Ok(db) = &db {
            seed_security(db, &security);
        }
        let system_provider = portlens_platform::system_info_provider();
        let processes = Arc::new(ProcessEngine::new(
            portlens_platform::process_provider(),
            system_provider.clone(),
        ));
        Self {
            started_at_ms,
            db,
            db_path,
            db_recoverable,
            system: Arc::new(SystemEngine::new(system_provider)),
            network: Arc::new(NetworkEngine::new(
                portlens_platform::network_provider(),
                processes.clone(),
            )),
            network_error: RwLock::new(None),
            intel,
            privacy,
            security,
            firewall: Arc::new(FirewallEngine::new(portlens_platform::firewall_provider())),
            processes,
            process_error: RwLock::new(None),
            settings: RwLock::new(settings),
            etw: RwLock::new(None),
            last_retention: RwLock::new(None),
            deferred_observations: Mutex::new(Vec::new()),
            scheduler: Mutex::new(None),
            _log_guard: log_guard,
        }
    }

    pub fn attach_scheduler(&self, handle: SchedulerHandle) {
        *self.scheduler.lock() = Some(handle);
    }

    pub fn reconfigure_scheduler(&self) {
        if let Some(s) = self.scheduler.lock().as_ref() {
            s.reconfigure();
        }
    }

    pub fn database(&self) -> Result<Arc<Database>, AppError> {
        self.db.clone()
    }

    /// Stops background work and checkpoints the WAL. Idempotent.
    pub fn shutdown(&self) {
        if let Some(s) = self.scheduler.lock().take() {
            s.stop();
        }
        if let Ok(db) = &self.db
            && let Err(e) = db.checkpoint()
        {
            tracing::warn!(target: "storage", error = %e, "WAL checkpoint on shutdown failed");
        }
        tracing::info!(target: "app", "PortLens stopped");
    }
}
