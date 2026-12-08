//! Background work. Each monitoring task runs on its own thread with its own interval, so
//! no Win32 or SQLite call ever blocks the UI thread and a slow task cannot delay another.
//! Results are pushed to the UI as Tauri events.

use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

use std::collections::HashMap;

use portlens_core::error::AppError;
use portlens_core::network::{Direction, Protocol};
use portlens_core::time::now_unix_ms;
use portlens_engines::security::{ConnKind, ConnObservation, Observation};
use portlens_storage::repositories;
use tauri::{AppHandle, Emitter};

use crate::events;
use crate::state::AppState;

enum Control {
    Reconfigure,
    Stop,
}

struct Worker {
    name: &'static str,
    tx: Sender<Control>,
    thread: Option<JoinHandle<()>>,
}

pub struct SchedulerHandle {
    workers: Vec<Worker>,
}

impl SchedulerHandle {
    /// Wakes every worker so changed intervals apply immediately.
    pub fn reconfigure(&self) {
        for w in &self.workers {
            let _ = w.tx.send(Control::Reconfigure);
        }
    }

    pub fn stop(mut self) {
        for w in &self.workers {
            let _ = w.tx.send(Control::Stop);
        }
        for w in &mut self.workers {
            if let Some(t) = w.thread.take()
                && t.join().is_err()
            {
                tracing::error!(target: "scheduler", worker = w.name, "worker panicked");
            }
        }
    }
}

/// Runs `tick` immediately and then every `interval()`; a control message wakes it early.
fn spawn_periodic(
    name: &'static str,
    interval: impl Fn() -> Duration + Send + 'static,
    mut tick: impl FnMut() + Send + 'static,
) -> Worker {
    let (tx, rx) = mpsc::channel::<Control>();
    let thread = std::thread::Builder::new()
        .name(format!("portlens-{name}"))
        .spawn(move || {
            loop {
                tick();
                match rx.recv_timeout(interval()) {
                    Err(RecvTimeoutError::Timeout) | Ok(Control::Reconfigure) => {}
                    Ok(Control::Stop) | Err(RecvTimeoutError::Disconnected) => break,
                }
            }
        });
    let thread = match thread {
        Ok(t) => Some(t),
        Err(e) => {
            tracing::error!(target: "scheduler", worker = name, error = %e, "could not start worker");
            None
        }
    };
    Worker { name, tx, thread }
}

/// Reports an error once per failure streak instead of flooding the log and the UI.
struct FailureStreak {
    failing: bool,
}

impl FailureStreak {
    fn ok(&mut self) {
        self.failing = false;
    }
    fn fail(&mut self, app: &AppHandle, event: &str, what: &str, err: &AppError) {
        if !self.failing {
            tracing::warn!(target: "scheduler", code = %err.code, detail = ?err.detail, "{what} failed");
            let _ = app.emit(event, err);
        }
        self.failing = true;
    }
}

pub fn start(app: AppHandle, state: Arc<AppState>) -> SchedulerHandle {
    let metrics = {
        let (app, state, interval_state) = (app.clone(), state.clone(), state.clone());
        let mut streak = FailureStreak { failing: false };
        spawn_periodic(
            "metrics",
            move || secs(interval_state.settings.read().metrics_refresh_secs),
            move || match state.system.sample(now_unix_ms()) {
                Ok(m) => {
                    streak.ok();
                    emit(&app, events::SYSTEM_METRICS, m);
                }
                Err(e) => streak.fail(&app, events::SYSTEM_METRICS_ERROR, "metrics sample", &e),
            },
        )
    };

    let processes = {
        let (app, state, interval_state) = (app.clone(), state.clone(), state.clone());
        let mut streak = FailureStreak { failing: false };
        spawn_periodic(
            "processes",
            move || secs(interval_state.settings.read().process_refresh_secs),
            move || {
                let now = now_unix_ms();
                match state.processes.refresh(now) {
                    Ok(r) => {
                        streak.ok();
                        *state.process_error.write() = None;
                        persist_processes(&state, &r, now);
                        emit(&app, events::PROCESSES_UPDATED, &r.snapshot.summary);
                    }
                    Err(e) => {
                        *state.process_error.write() = Some(e.clone());
                        streak.fail(&app, events::PROCESSES_ERROR, "process snapshot", &e);
                    }
                }
            },
        )
    };

    let network = {
        let (app, state, interval_state) = (app.clone(), state.clone(), state.clone());
        let mut streak = FailureStreak { failing: false };
        let mut last_touch = 0i64;
        spawn_periodic(
            "network",
            move || secs(interval_state.settings.read().network_refresh_secs),
            move || {
                let now = now_unix_ms();
                match state.network.refresh(now) {
                    Ok(r) => {
                        streak.ok();
                        *state.network_error.write() = None;
                        persist_network(&state, &r, now, &mut last_touch);
                        observe_network(&state, &r, now);
                        emit(&app, events::NETWORK_UPDATED, &r.snapshot.summary);
                    }
                    Err(e) => {
                        *state.network_error.write() = Some(e.clone());
                        streak.fail(&app, events::NETWORK_ERROR, "network snapshot", &e);
                    }
                }
            },
        )
    };

    // Hashes/verifies executables of running processes in small batches.
    let intel = {
        let (app, state) = (app.clone(), state.clone());
        spawn_periodic(
            "intel",
            || Duration::from_secs(INTEL_INTERVAL_SECS),
            move || {
                let Some(snap) = state.processes.latest() else {
                    return;
                };
                let now = now_unix_ms();
                // Running executables first, then startup programs (absolute paths only).
                let startup = state.privacy.latest_startup();
                let startup_paths = startup
                    .iter()
                    .flat_map(|inv| inv.items.iter())
                    .filter_map(|i| i.entry.executable_path.as_deref())
                    .filter(|p| p.len() > 2 && p.as_bytes()[1] == b':');
                let paths = snap
                    .processes
                    .iter()
                    .filter_map(|p| p.executable_path.as_deref())
                    .chain(startup_paths);
                let fresh = state.intel.scan(paths, now, INTEL_BUDGET);
                if fresh.is_empty() {
                    return;
                }
                persist_intel(&state, &fresh);
                emit(&app, events::INTEL_UPDATED, fresh.len());
            },
        )
    };

    // Startup locations change rarely; a scan every minute (and on demand) is enough.
    let startup = {
        let (app, state) = (app.clone(), state.clone());
        spawn_periodic(
            "startup",
            || Duration::from_secs(STARTUP_INTERVAL_SECS),
            move || {
                let now = now_unix_ms();
                let r = state.privacy.refresh_startup(now);
                persist_startup(&state, &r, now);
                emit(&app, events::STARTUP_UPDATED, r.changes.len());
            },
        )
    };

    // Camera/microphone metadata: a few registry reads, so a short interval is cheap.
    let devices = {
        let (app, state) = (app.clone(), state.clone());
        let mut previous: Option<Vec<portlens_core::privacy::DeviceStatus>> = None;
        spawn_periodic(
            "devices",
            || Duration::from_secs(DEVICES_INTERVAL_SECS),
            move || {
                let running: Option<Vec<String>> = state.processes.latest().map(|s| {
                    s.processes
                        .iter()
                        .filter_map(|p| p.executable_path.clone())
                        .collect()
                });
                let snap = state
                    .privacy
                    .refresh_devices(now_unix_ms(), running.as_deref());
                if previous.as_ref() == Some(&snap.devices) {
                    return;
                }
                let cutoff =
                    now_unix_ms() - i64::from(state.settings.read().retention_days) * DAY_MS;
                if let Ok(db) = &state.db
                    && let Err(e) = db.with_conn(|c| {
                        repositories::privacy::record_device_usage(c, &snap.devices, cutoff)
                    })
                {
                    tracing::warn!(target: "privacy", error = %e, "device usage not saved");
                }
                previous = Some(snap.devices.clone());
                emit(&app, events::DEVICES_UPDATED, &*snap);
            },
        )
    };

    // Firewall state: read-only, every minute (changes made elsewhere show up here).
    let firewall = {
        let (app, state) = (app.clone(), state.clone());
        spawn_periodic(
            "firewall",
            || Duration::from_secs(FIREWALL_INTERVAL_SECS),
            move || {
                let snap = state.firewall.refresh(now_unix_ms());
                if let Some(d) = &snap.detail {
                    tracing::warn!(target: "firewall", detail = %d, "firewall read failed");
                }
                emit(&app, events::FIREWALL_UPDATED, snap.rules.len());
            },
        )
    };

    // Rule evaluation: short interval so alerts follow the observation quickly.
    let security = {
        let (app, state) = (app.clone(), state.clone());
        spawn_periodic(
            "security",
            || Duration::from_secs(SECURITY_INTERVAL_SECS),
            move || run_security(&app, &state, now_unix_ms()),
        )
    };

    // ETW probe once, then history retention at start-up and every hour.
    let maintenance = {
        let state = state.clone();
        let mut probed = false;
        spawn_periodic(
            "maintenance",
            || Duration::from_secs(MAINTENANCE_INTERVAL_SECS),
            move || {
                if !probed {
                    probed = true;
                    let r = portlens_platform::etw_probe().probe();
                    match &r {
                        Ok(s) => tracing::info!(
                            target: "events",
                            session = ?s.session_access,
                            "ETW probe finished; snapshot comparison remains the event source"
                        ),
                        Err(e) => {
                            tracing::warn!(target: "events", code = %e.code, "ETW probe failed")
                        }
                    }
                    *state.etw.write() = Some(r);
                }
                run_retention(&state, now_unix_ms());
            },
        )
    };

    SchedulerHandle {
        workers: vec![
            metrics,
            processes,
            network,
            intel,
            startup,
            devices,
            security,
            firewall,
            maintenance,
        ],
    }
}

/// Persistence failures are logged; monitoring continues without history (PRD 4.2).
fn persist_processes(state: &AppState, r: &portlens_engines::process::ProcessRefresh, now: i64) {
    let Ok(db) = &state.db else { return };
    let result = db.with_conn(|c| {
        if r.is_baseline {
            let report = repositories::processes::record_baseline(c, &r.current, now)?;
            tracing::info!(
                target: "processes",
                stored = report.upserted,
                closed = report.marked_exited,
                "process baseline recorded"
            );
            Ok(())
        } else {
            repositories::processes::record_changes(c, &r.started, &r.events, now).map(|_| ())
        }
    });
    if let Err(e) = result {
        tracing::warn!(target: "processes", error = %e, "process history not saved");
    }
}

const MAINTENANCE_INTERVAL_SECS: u64 = 3600;
const STARTUP_INTERVAL_SECS: u64 = 60;
const DEVICES_INTERVAL_SECS: u64 = 5;

pub(crate) fn persist_startup(
    state: &AppState,
    r: &portlens_engines::privacy::StartupRefresh,
    now: i64,
) {
    let Ok(db) = &state.db else { return };
    if let Err(e) = db.with_conn(|c| {
        repositories::privacy::record_startup(c, &r.inventory.items, &r.changes, now)
    }) {
        tracing::warn!(target: "privacy", error = %e, "startup inventory not saved");
    }
    if !r.is_baseline && !r.changes.is_empty() {
        state
            .security
            .observe(r.changes.iter().cloned().map(Observation::Startup));
    }
    if !r.changes.is_empty() {
        tracing::info!(target: "privacy", changes = r.changes.len(), "startup changes detected");
    }
}
const DAY_MS: i64 = 86_400_000;
/// How long a connection whose process is not listed yet is held (see `resolve_deferred`).
const DEFERRED_WAIT_MS: i64 = 30_000;
const DEFERRED_MAX: usize = 2_000;
const SECURITY_INTERVAL_SECS: u64 = 5;
const FIREWALL_INTERVAL_SECS: u64 = 60;
/// Executables hashed per security tick for observations waiting on a signature.
const SECURITY_SCAN_BUDGET: usize = 5;

/// Queues new outbound TCP connections and new TCP listeners for the security rules.
/// The baseline is skipped: what was open before PortLens started is not "new".
fn observe_network(state: &AppState, r: &portlens_engines::network::NetworkRefresh, now: i64) {
    if r.is_baseline || r.opened.is_empty() {
        return;
    }
    let procs = state.processes.latest();
    let paths: HashMap<u32, (Option<i64>, &str)> = procs
        .iter()
        .flat_map(|s| s.processes.iter())
        .filter_map(|p| Some((p.pid, (p.created_at_ms, p.executable_path.as_deref()?))))
        .collect();
    let obs: Vec<ConnObservation> = r
        .opened
        .iter()
        .filter(|c| matches!(c.protocol, Protocol::Tcp | Protocol::Tcp6) && c.pid != 0)
        .filter_map(|c| {
            let kind = if c.is_tcp_listener() {
                ConnKind::Listen
            } else if c.direction == Direction::Outbound {
                ConnKind::Connect
            } else {
                return None;
            };
            // Only trust the path when the PID still belongs to the same process.
            let executable_path = paths.get(&c.pid).and_then(|(created, path)| {
                (c.process_created_at_ms.is_none() || *created == c.process_created_at_ms)
                    .then(|| (*path).to_string())
            });
            Some(ConnObservation {
                kind,
                fingerprint: c.fingerprint.clone(),
                protocol: c.protocol,
                local_address: c.local_address.clone(),
                local_port: c.local_port,
                remote_address: c.remote_address.clone(),
                remote_port: c.remote_port,
                direction: c.direction,
                pid: c.pid,
                process_name: c.process_name.clone(),
                executable_path,
                process_created_at_ms: c.process_created_at_ms,
                observed_at_ms: now,
            })
        })
        .collect();
    // The network table is read more often than the process list, so a brand-new process
    // can own a connection before the process worker has seen it. Without its creation
    // time and path the rules cannot judge it; hold it until the process is listed.
    let (ready, waiting): (Vec<_>, Vec<_>) = obs
        .into_iter()
        .partition(|o| o.process_created_at_ms.is_some() || o.executable_path.is_some());
    if !waiting.is_empty() {
        let mut d = state.deferred_observations.lock();
        d.extend(waiting);
        // Bounded: a flood of unresolvable connections must not grow memory.
        let excess = d.len().saturating_sub(DEFERRED_MAX);
        d.drain(..excess);
    }
    state
        .security
        .observe(ready.into_iter().map(Observation::Connection));
}

/// Fills in the owner of held observations from the latest process list. An observation
/// is released unresolved after [`DEFERRED_WAIT_MS`] so it is still evaluated.
fn resolve_deferred(state: &AppState, now: i64) {
    let held = std::mem::take(&mut *state.deferred_observations.lock());
    if held.is_empty() {
        return;
    }
    let procs = state.processes.latest();
    let mut keep = Vec::new();
    let mut ready = Vec::new();
    for mut o in held {
        // The process must have been created before its connection was seen; otherwise
        // the PID was reused and the listed process is not the owner.
        let owner = procs
            .iter()
            .flat_map(|s| s.processes.iter())
            .find(|p| p.pid == o.pid && p.created_at_ms.is_some_and(|t| t <= o.observed_at_ms));
        match owner {
            Some(p) => {
                o.process_created_at_ms = p.created_at_ms;
                o.executable_path = p.executable_path.clone();
                if o.process_name.is_none() {
                    o.process_name = Some(p.name.clone());
                }
                ready.push(o);
            }
            None if now - o.observed_at_ms >= DEFERRED_WAIT_MS => ready.push(o),
            None => keep.push(o),
        }
    }
    state.deferred_observations.lock().extend(keep);
    state
        .security
        .observe(ready.into_iter().map(Observation::Connection));
}

/// Evaluates queued observations, hashing executables the rules wait for, and stores the
/// findings as alerts.
fn run_security(app: &AppHandle, state: &AppState, now: i64) {
    resolve_deferred(state, now);
    if state.security.pending() == 0 {
        return;
    }
    let lookup = |path: &str| state.intel.cached(path).map(|i| i.signature);
    let mut eval = state.security.evaluate(now, &lookup);
    if !eval.awaiting_signature.is_empty() {
        let fresh = state.intel.scan(
            eval.awaiting_signature.iter().map(String::as_str),
            now,
            SECURITY_SCAN_BUDGET,
        );
        if !fresh.is_empty() {
            persist_intel(state, &fresh);
            emit(app, events::INTEL_UPDATED, fresh.len());
            eval.findings
                .extend(state.security.evaluate(now, &lookup).findings);
        }
    }
    if eval.findings.is_empty() {
        return;
    }
    let Ok(db) = &state.db else { return };
    match db.with_conn(|c| repositories::security::record_findings(c, &eval.findings)) {
        Ok(report) => {
            if !report.created.is_empty() {
                tracing::info!(
                    target: "security",
                    created = report.created.len(),
                    repeated = report.repeated,
                    "security alerts raised"
                );
            }
            emit(app, events::SECURITY_UPDATED, report.created.len());
        }
        Err(e) => tracing::warn!(target: "security", error = %e, "security alerts not saved"),
    }
}

/// Deletes history older than the configured retention, in small batches so the
/// monitoring workers are never blocked for long.
pub(crate) fn run_retention(state: &AppState, now: i64) {
    let Ok(db) = &state.db else { return };
    let days = state.settings.read().retention_days;
    let cutoff = now - i64::from(days) * DAY_MS;
    let mut report = portlens_core::events::RetentionReport::default();
    loop {
        match db.with_conn(|c| repositories::activity::retention_step(c, cutoff, &mut report)) {
            Ok(true) => std::thread::sleep(Duration::from_millis(50)),
            Ok(false) => break,
            Err(e) => {
                tracing::warn!(target: "storage", error = %e, "retention run failed");
                return;
            }
        }
    }
    tracing::info!(
        target: "storage",
        days,
        process_events = report.process_events,
        connections = report.connections,
        processes = report.processes,
        security_events = report.security_events,
        "retention applied"
    );
    *state.last_retention.write() = Some((now, report));
}

const INTEL_INTERVAL_SECS: u64 = 4;
/// Executables hashed per tick; a cold start covers ~150 files in about a minute.
const INTEL_BUDGET: usize = 10;

pub(crate) fn persist_intel(
    state: &AppState,
    entries: &[portlens_core::signature::ExecutableInfo],
) {
    let Ok(db) = &state.db else { return };
    if let Err(e) = db.with_conn(|c| repositories::signatures::upsert(c, entries)) {
        tracing::warn!(target: "intel", error = %e, "signature cache not saved");
    }
}

/// How often `last_seen` of open connections is refreshed (one UPDATE for all rows).
const TOUCH_INTERVAL_MS: i64 = 30_000;

fn persist_network(
    state: &AppState,
    r: &portlens_engines::network::NetworkRefresh,
    now: i64,
    last_touch: &mut i64,
) {
    let Ok(db) = &state.db else { return };
    let result = db.with_conn(|c| {
        if r.is_baseline {
            let report = repositories::connections::record_baseline(c, &r.current, now)?;
            tracing::info!(
                target: "network",
                continued = report.continued,
                inserted = report.inserted,
                closed = report.closed,
                "network baseline recorded"
            );
            *last_touch = now;
        } else {
            repositories::connections::record_changes(
                c,
                &r.opened,
                &r.closed,
                &r.state_changed,
                now,
            )?;
            if now - *last_touch >= TOUCH_INTERVAL_MS {
                repositories::connections::touch_open(c, now)?;
                *last_touch = now;
            }
        }
        Ok(())
    });
    if let Err(e) = result {
        tracing::warn!(target: "network", error = %e, "network history not saved");
    }
}

fn secs(v: u32) -> Duration {
    Duration::from_secs(u64::from(v.max(1)))
}

fn emit<S: serde::Serialize + Clone>(app: &AppHandle, event: &str, payload: S) {
    if let Err(e) = app.emit(event, payload) {
        tracing::warn!(target: "scheduler", event, error = %e, "emit failed");
    }
}
