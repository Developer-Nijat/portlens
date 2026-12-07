//! Process engine: turns raw snapshots into the process list, CPU percentages and
//! lifecycle (start/exit) events by comparing consecutive snapshots.
//!
//! - The first snapshot is the baseline: processes already running are not reported as
//!   "started".
//! - A PID that reappears with a different creation time (or image name, when the creation
//!   time is unknown) is a new process: the old one is reported as exited and the new one
//!   as started.
//! - Per-process CPU % = delta(process CPU time) / delta(system kernel + user time).

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use parking_lot::Mutex;
use portlens_core::error::AppResult;
use portlens_core::ports::{ProcessProvider, SystemInfoProvider};
use portlens_core::process::{
    LifecycleKind, ParentState, ProcessDetails, ProcessInfo, ProcessKey, ProcessLifecycleEvent,
    ProcessSnapshot, ProcessStatus, ProcessSummary, RawProcess, index_by_pid, process_cpu_percent,
    resolve_parent,
};

/// How many lifecycle events are kept in memory for the UI.
pub const RECENT_EVENTS_LIMIT: usize = 200;

/// Result of one refresh, for persistence by the application layer.
#[derive(Debug, Clone)]
pub struct ProcessRefresh {
    pub snapshot: Arc<ProcessSnapshot>,
    /// True for the first snapshot (no lifecycle events are derived from it).
    pub is_baseline: bool,
    /// Processes that started since the previous snapshot (used to persist new rows).
    pub started: Vec<RawProcess>,
    pub events: Vec<ProcessLifecycleEvent>,
    /// All processes in this snapshot (the baseline is persisted from this).
    pub current: Vec<RawProcess>,
}

struct Tracked {
    raw: RawProcess,
    first_seen_ms: i64,
}

#[derive(Default)]
struct State {
    baseline_done: bool,
    prev_system_total: Option<u64>,
    tracked: HashMap<ProcessKey, Tracked>,
    recent: VecDeque<ProcessLifecycleEvent>,
    started_total: u32,
    exited_total: u32,
    latest: Option<Arc<ProcessSnapshot>>,
}

pub struct ProcessEngine {
    processes: Arc<dyn ProcessProvider>,
    system: Arc<dyn SystemInfoProvider>,
    state: Mutex<State>,
}

impl ProcessEngine {
    pub fn new(processes: Arc<dyn ProcessProvider>, system: Arc<dyn SystemInfoProvider>) -> Self {
        Self {
            processes,
            system,
            state: Mutex::new(State::default()),
        }
    }

    pub fn latest(&self) -> Option<Arc<ProcessSnapshot>> {
        self.state.lock().latest.clone()
    }

    pub fn details(&self, pid: u32, created_at_ms: Option<i64>) -> AppResult<ProcessDetails> {
        self.processes.details(pid, created_at_ms)
    }

    pub fn refresh(&self, now_ms: i64) -> AppResult<ProcessRefresh> {
        // System time first, then the snapshot, so both cover (almost) the same interval.
        let sys = self.system.cpu_times()?;
        let raw = self.processes.snapshot()?;
        let system_total = sys.kernel.saturating_add(sys.user);

        let mut st = self.state.lock();
        let system_delta = st
            .prev_system_total
            .and_then(|prev| system_total.checked_sub(prev));
        st.prev_system_total = Some(system_total);

        let is_baseline = !st.baseline_done;
        st.baseline_done = true;

        let mut next: HashMap<ProcessKey, Tracked> = HashMap::with_capacity(raw.len());
        let mut started = Vec::new();
        let mut events = Vec::new();
        let mut infos = Vec::with_capacity(raw.len());
        let by_pid = index_by_pid(&raw);

        for p in &raw {
            let key = ProcessKey::of(p);
            let prev = st.tracked.get(&key);
            let first_seen_ms = prev.map_or(now_ms, |t| t.first_seen_ms);
            let cpu_percent = match (
                prev.and_then(|t| t.raw.cpu_time_100ns),
                p.cpu_time_100ns,
                system_delta,
            ) {
                (Some(a), Some(b), Some(d)) => process_cpu_percent(a, b, d),
                _ => None,
            };
            if prev.is_none() && !is_baseline {
                started.push(p.clone());
                events.push(lifecycle(LifecycleKind::Started, p, &key, now_ms));
            }
            infos.push(to_info(p, &key, &by_pid, cpu_percent, first_seen_ms));
            next.insert(
                key,
                Tracked {
                    raw: p.clone(),
                    first_seen_ms,
                },
            );
        }

        for (key, old) in &st.tracked {
            if !next.contains_key(key) {
                events.push(lifecycle(LifecycleKind::Exited, &old.raw, key, now_ms));
            }
        }
        // Exits first, then starts, each ordered by PID: a stable, readable order.
        events.sort_by_key(|e| (e.kind == LifecycleKind::Started, e.pid));

        for e in &events {
            match e.kind {
                LifecycleKind::Started => st.started_total += 1,
                LifecycleKind::Exited => st.exited_total += 1,
            }
            st.recent.push_front(e.clone());
        }
        st.recent.truncate(RECENT_EVENTS_LIMIT);
        st.tracked = next;

        let summary = ProcessSummary {
            collected_at_ms: now_ms,
            total: count(&infos, |_| true),
            access_denied: count(&infos, |i| i.status == ProcessStatus::AccessDenied),
            metadata_unavailable: count(&infos, |i| i.status == ProcessStatus::MetadataUnavailable),
            started_since_launch: st.started_total,
            exited_since_launch: st.exited_total,
        };
        let snapshot = Arc::new(ProcessSnapshot {
            summary,
            processes: infos,
            recent_events: st.recent.iter().cloned().collect(),
        });
        st.latest = Some(snapshot.clone());
        Ok(ProcessRefresh {
            snapshot,
            is_baseline,
            started,
            events,
            current: raw,
        })
    }
}

fn count(list: &[ProcessInfo], f: impl Fn(&ProcessInfo) -> bool) -> u32 {
    u32::try_from(list.iter().filter(|i| f(i)).count()).unwrap_or(u32::MAX)
}

fn lifecycle(
    kind: LifecycleKind,
    p: &RawProcess,
    key: &ProcessKey,
    now_ms: i64,
) -> ProcessLifecycleEvent {
    // A start with a known creation time is exact; everything else is the detection time.
    let (occurred_at_ms, approximate_time) = match (kind, p.created_at_ms) {
        (LifecycleKind::Started, Some(t)) => (t, false),
        _ => (now_ms, true),
    };
    ProcessLifecycleEvent {
        kind,
        uid: key.uid(),
        pid: p.pid,
        parent_pid: p.parent_pid,
        name: p.name.clone(),
        executable_path: p.executable_path.clone(),
        process_created_at_ms: p.created_at_ms,
        occurred_at_ms,
        approximate_time,
    }
}

fn to_info(
    p: &RawProcess,
    key: &ProcessKey,
    by_pid: &HashMap<u32, &RawProcess>,
    cpu_percent: Option<f64>,
    first_seen_ms: i64,
) -> ProcessInfo {
    let candidate = by_pid.get(&p.parent_pid).copied();
    let parent_state = resolve_parent(p.pid, p.parent_pid, p.created_at_ms, candidate);
    let confirmed = matches!(
        parent_state,
        ParentState::Running | ParentState::Unconfirmed
    );
    let parent = candidate.filter(|_| confirmed);
    ProcessInfo {
        uid: key.uid(),
        pid: p.pid,
        parent_pid: p.parent_pid,
        parent_name: parent.map(|q| q.name.clone()),
        parent_uid: parent.map(|q| ProcessKey::of(q).uid()),
        parent_state,
        name: p.name.clone(),
        status: p.status,
        created_at_ms: p.created_at_ms,
        executable_path: p.executable_path.clone(),
        cpu_percent,
        cpu_time_ms: p.cpu_time_100ns.map(|t| t / 10_000),
        working_set_bytes: p.working_set_bytes,
        private_bytes: p.private_bytes,
        thread_count: p.thread_count,
        handle_count: p.handle_count,
        session_id: p.session_id,
        first_seen_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{FakeProcesses, FakeSystem, raw_process};
    use portlens_core::error::ErrorCode;

    fn engine() -> (Arc<FakeProcesses>, Arc<FakeSystem>, ProcessEngine) {
        let procs = Arc::new(FakeProcesses::default());
        let sys = Arc::new(FakeSystem::default());
        let e = ProcessEngine::new(procs.clone(), sys.clone());
        (procs, sys, e)
    }

    #[test]
    fn baseline_reports_no_lifecycle_events() {
        let (procs, _, e) = engine();
        procs.set(vec![
            raw_process(4, 0, Some(1)),
            raw_process(100, 4, Some(10)),
        ]);
        let r = e.refresh(1_000).unwrap();
        assert!(r.is_baseline);
        assert!(r.events.is_empty());
        assert_eq!(r.snapshot.summary.total, 2);
        assert_eq!(r.current.len(), 2);
    }

    #[test]
    fn detects_starts_and_exits() {
        let (procs, _, e) = engine();
        procs.set(vec![
            raw_process(100, 4, Some(10)),
            raw_process(200, 4, Some(20)),
        ]);
        e.refresh(1_000).unwrap();
        procs.set(vec![
            raw_process(100, 4, Some(10)),
            raw_process(300, 100, Some(1_500)),
        ]);
        let r = e.refresh(2_000).unwrap();

        let kinds: Vec<_> = r.events.iter().map(|x| (x.kind, x.pid)).collect();
        assert_eq!(
            kinds,
            vec![(LifecycleKind::Exited, 200), (LifecycleKind::Started, 300)]
        );
        let start = &r.events[1];
        assert_eq!(start.occurred_at_ms, 1_500, "exact creation time is used");
        assert!(!start.approximate_time);
        assert!(
            r.events[0].approximate_time,
            "exit time is the detection time"
        );
        assert_eq!(r.started.len(), 1);
        assert_eq!(r.snapshot.summary.started_since_launch, 1);
        assert_eq!(r.snapshot.summary.exited_since_launch, 1);
        assert_eq!(r.snapshot.recent_events.len(), 2);
    }

    #[test]
    fn pid_reuse_is_an_exit_plus_a_start() {
        let (procs, _, e) = engine();
        procs.set(vec![raw_process(100, 4, Some(10))]);
        e.refresh(1_000).unwrap();
        procs.set(vec![raw_process(100, 4, Some(900))]);
        let r = e.refresh(2_000).unwrap();
        let kinds: Vec<_> = r.events.iter().map(|x| x.kind).collect();
        assert_eq!(kinds, vec![LifecycleKind::Exited, LifecycleKind::Started]);
        assert_ne!(r.events[0].uid, r.events[1].uid);
    }

    #[test]
    fn unchanged_process_keeps_first_seen() {
        let (procs, _, e) = engine();
        procs.set(vec![raw_process(100, 4, Some(10))]);
        e.refresh(1_000).unwrap();
        let r = e.refresh(5_000).unwrap();
        assert_eq!(r.snapshot.processes[0].first_seen_ms, 1_000);
        assert!(r.events.is_empty());
    }

    #[test]
    fn cpu_percent_uses_system_delta() {
        let (procs, sys, e) = engine();
        let mut p = raw_process(100, 4, Some(10));
        p.cpu_time_100ns = Some(1_000);
        procs.set(vec![p.clone()]);
        let first = e.refresh(1_000).unwrap();
        assert_eq!(first.snapshot.processes[0].cpu_percent, None);

        // System: +400 total (kernel 200 incl idle, user 200). Process: +100 => 25%.
        sys.advance_cpu(100, 200, 200);
        p.cpu_time_100ns = Some(1_100);
        procs.set(vec![p]);
        let second = e.refresh(2_000).unwrap();
        assert_eq!(second.snapshot.processes[0].cpu_percent, Some(25.0));
    }

    #[test]
    fn parent_links_respect_creation_order() {
        let (procs, _, e) = engine();
        procs.set(vec![
            raw_process(10, 4, Some(100)),
            raw_process(20, 10, Some(200)),
            // Parent PID 10 exists but was created after this child: PID reuse.
            raw_process(30, 10, Some(50)),
            raw_process(40, 999, Some(300)),
        ]);
        let r = e.refresh(1_000).unwrap();
        let get = |pid| r.snapshot.processes.iter().find(|p| p.pid == pid).unwrap();
        assert_eq!(get(20).parent_state, ParentState::Running);
        assert_eq!(get(20).parent_name.as_deref(), Some("p10.exe"));
        assert_eq!(get(20).parent_uid.as_deref(), Some("10-100"));
        assert_eq!(get(30).parent_state, ParentState::Reused);
        assert_eq!(
            get(30).parent_name,
            None,
            "a reused PID is not shown as the parent"
        );
        assert_eq!(get(40).parent_state, ParentState::Exited);
    }

    #[test]
    fn summary_counts_access_states() {
        let (procs, _, e) = engine();
        let mut denied = raw_process(50, 4, None);
        denied.status = ProcessStatus::AccessDenied;
        let mut idle = raw_process(0, 0, None);
        idle.status = ProcessStatus::MetadataUnavailable;
        procs.set(vec![denied, idle, raw_process(60, 4, Some(1))]);
        let s = e.refresh(1).unwrap().snapshot.summary.clone();
        assert_eq!(
            (s.total, s.access_denied, s.metadata_unavailable),
            (3, 1, 1)
        );
    }

    #[test]
    fn recent_events_are_bounded_and_newest_first() {
        let (procs, _, e) = engine();
        procs.set(vec![]);
        e.refresh(0).unwrap();
        for i in 0..(RECENT_EVENTS_LIMIT as u32 + 20) {
            procs.set(vec![raw_process(1_000 + i, 4, Some(i64::from(i) + 1))]);
            e.refresh(i64::from(i) + 1).unwrap();
        }
        let snap = e.latest().unwrap();
        assert_eq!(snap.recent_events.len(), RECENT_EVENTS_LIMIT);
        assert!(snap.recent_events[0].occurred_at_ms >= snap.recent_events[1].occurred_at_ms);
    }

    #[test]
    fn snapshot_failure_is_propagated_and_keeps_last_good_state() {
        let (procs, _, e) = engine();
        procs.set(vec![raw_process(100, 4, Some(10))]);
        e.refresh(1).unwrap();
        procs.fail();
        assert_eq!(e.refresh(2).unwrap_err().code, ErrorCode::SystemQueryFailed);
        assert_eq!(e.latest().unwrap().summary.collected_at_ms, 1);
    }
}
