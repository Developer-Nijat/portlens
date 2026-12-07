//! Process models and the pure logic around them (identity, CPU deltas, parent resolution).
//!
//! Identity: Windows reuses PIDs, so a process is identified by `(pid, creation time)`.
//! When the creation time cannot be read (access denied, pseudo processes) the identity
//! falls back to `(pid, image name)` and the process is shown live but not persisted.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::system::CpuArchitecture;

/// What `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` allowed us to see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum ProcessStatus {
    /// Handle opened; individual fields may still be missing (each is `null`).
    Running,
    /// Windows denied access (protected or other-session process).
    AccessDenied,
    /// The process exists but cannot be queried for another reason (e.g. the Idle pseudo process).
    MetadataUnavailable,
    /// Seen before, no longer present.
    Exited,
}

/// Raw data for one process from the platform adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawProcess {
    pub pid: u32,
    pub parent_pid: u32,
    /// Image name from the Toolhelp snapshot (always available).
    pub name: String,
    pub status: ProcessStatus,
    pub created_at_ms: Option<i64>,
    pub executable_path: Option<String>,
    /// Cumulative kernel + user CPU time in 100 ns units.
    pub cpu_time_100ns: Option<u64>,
    pub working_set_bytes: Option<u64>,
    pub private_bytes: Option<u64>,
    pub thread_count: u32,
    pub handle_count: Option<u32>,
    pub session_id: Option<u32>,
}

/// Stable identity of one process instance.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProcessKey {
    pub pid: u32,
    pub created_at_ms: Option<i64>,
    /// Lower-cased image name; distinguishes PID reuse when the creation time is unknown.
    pub name: String,
}

impl ProcessKey {
    pub fn of(p: &RawProcess) -> Self {
        Self {
            pid: p.pid,
            created_at_ms: p.created_at_ms,
            name: p.name.to_lowercase(),
        }
    }

    /// Identity complete enough to persist (creation time known).
    pub fn is_persistable(&self) -> bool {
        self.created_at_ms.is_some()
    }

    /// String form used as React key and in event de-duplication.
    pub fn uid(&self) -> String {
        match self.created_at_ms {
            Some(t) => format!("{}-{t}", self.pid),
            None => format!("{}-x-{}", self.pid, self.name),
        }
    }
}

/// How the recorded parent PID relates to a live process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum ParentState {
    /// The parent PID belongs to a live process that was started before the child.
    Running,
    /// No live process has the parent PID: the parent exited.
    Exited,
    /// A live process has the parent PID but started after the child: PID was reused.
    Reused,
    /// A process with that PID exists but creation times are unknown, so it cannot be confirmed.
    Unconfirmed,
    /// The process has no parent (PID 0 / System) or reports itself as its own parent.
    None,
}

/// Decides whether `candidate` (the live process with the child's parent PID) really is the parent.
pub fn resolve_parent(
    child_pid: u32,
    child_parent_pid: u32,
    child_created: Option<i64>,
    candidate: Option<&RawProcess>,
) -> ParentState {
    if child_pid == 0 || child_parent_pid == child_pid || (child_parent_pid == 0 && child_pid == 4)
    {
        return ParentState::None;
    }
    let Some(parent) = candidate else {
        return ParentState::Exited;
    };
    match (parent.created_at_ms, child_created) {
        (Some(p), Some(c)) if p <= c => ParentState::Running,
        (Some(_), Some(_)) => ParentState::Reused,
        _ => ParentState::Unconfirmed,
    }
}

/// CPU share of one process between two samples, as a percentage of total machine capacity
/// (the Task Manager convention). `system_total_delta` is the delta of kernel + user system
/// time from `GetSystemTimes`, which already sums all logical processors.
pub fn process_cpu_percent(prev: u64, cur: u64, system_total_delta: u64) -> Option<f64> {
    let used = cur.checked_sub(prev)?;
    if system_total_delta == 0 {
        return None;
    }
    let pct = used as f64 / system_total_delta as f64 * 100.0;
    // Counter skew between the two APIs can push a tiny bit over 100.
    Some((pct.min(100.0) * 100.0).round() / 100.0)
}

/// One process as shown in the UI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfo {
    pub uid: String,
    pub pid: u32,
    pub parent_pid: u32,
    pub parent_name: Option<String>,
    pub parent_uid: Option<String>,
    pub parent_state: ParentState,
    pub name: String,
    pub status: ProcessStatus,
    #[ts(type = "number | null")]
    pub created_at_ms: Option<i64>,
    pub executable_path: Option<String>,
    /// `null` on the first sample of a process or when CPU times are unreadable.
    pub cpu_percent: Option<f64>,
    #[ts(type = "number | null")]
    pub cpu_time_ms: Option<u64>,
    #[ts(type = "number | null")]
    pub working_set_bytes: Option<u64>,
    #[ts(type = "number | null")]
    pub private_bytes: Option<u64>,
    pub thread_count: u32,
    pub handle_count: Option<u32>,
    pub session_id: Option<u32>,
    #[ts(type = "number")]
    pub first_seen_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum LifecycleKind {
    Started,
    Exited,
}

/// A detected process start or exit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct ProcessLifecycleEvent {
    pub kind: LifecycleKind,
    pub uid: String,
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub executable_path: Option<String>,
    #[ts(type = "number | null")]
    pub process_created_at_ms: Option<i64>,
    /// For starts: the creation time when known, else detection time.
    /// For exits: the detection time (snapshot monitoring cannot see the exact exit time).
    #[ts(type = "number")]
    pub occurred_at_ms: i64,
    /// True when `occurred_at_ms` is the detection time rather than the exact event time.
    pub approximate_time: bool,
}

impl ProcessLifecycleEvent {
    pub fn kind_str(&self) -> &'static str {
        match self.kind {
            LifecycleKind::Started => "started",
            LifecycleKind::Exited => "exited",
        }
    }

    /// Deterministic key for de-duplication in `process_events`. With a known creation time
    /// the uid identifies the instance; otherwise the detection time is added so that a
    /// later process with the same PID and name is not mistaken for a duplicate.
    pub fn dedup_key(&self) -> String {
        match self.process_created_at_ms {
            Some(_) => format!("proc:{}:{}", self.kind_str(), self.uid),
            None => format!(
                "proc:{}:{}:{}",
                self.kind_str(),
                self.uid,
                self.occurred_at_ms
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct ProcessSummary {
    #[ts(type = "number")]
    pub collected_at_ms: i64,
    pub total: u32,
    pub access_denied: u32,
    pub metadata_unavailable: u32,
    /// Starts/exits detected since PortLens started (the first snapshot is the baseline).
    pub started_since_launch: u32,
    pub exited_since_launch: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct ProcessSnapshot {
    pub summary: ProcessSummary,
    pub processes: Vec<ProcessInfo>,
    /// Most recent lifecycle events, newest first.
    pub recent_events: Vec<ProcessLifecycleEvent>,
}

/// On-demand details that need extra handles (token, architecture).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct ProcessDetails {
    pub pid: u32,
    #[ts(type = "number | null")]
    pub created_at_ms: Option<i64>,
    /// `DOMAIN\user` of the process token; `null` when access is denied.
    pub user: Option<String>,
    pub is_elevated: Option<bool>,
    pub architecture: Option<CpuArchitecture>,
    /// Sanitized reasons for fields that could not be read (API + error number).
    pub unavailable: Vec<String>,
}

/// Index helpers used by the engine.
pub fn index_by_pid(list: &[RawProcess]) -> HashMap<u32, &RawProcess> {
    list.iter().map(|p| (p.pid, p)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(pid: u32, ppid: u32, created: Option<i64>) -> RawProcess {
        RawProcess {
            pid,
            parent_pid: ppid,
            name: format!("p{pid}.exe"),
            status: ProcessStatus::Running,
            created_at_ms: created,
            executable_path: None,
            cpu_time_100ns: Some(0),
            working_set_bytes: None,
            private_bytes: None,
            thread_count: 1,
            handle_count: None,
            session_id: None,
        }
    }

    #[test]
    fn identity_distinguishes_pid_reuse() {
        let a = ProcessKey::of(&raw(100, 1, Some(1_000)));
        let b = ProcessKey::of(&raw(100, 1, Some(2_000)));
        assert_ne!(a, b);
        assert_ne!(a.uid(), b.uid());
        assert!(a.is_persistable());
        assert!(!ProcessKey::of(&raw(100, 1, None)).is_persistable());
    }

    #[test]
    fn uid_without_creation_time_uses_name() {
        let mut p = raw(7, 1, None);
        p.name = "Secure System".into();
        assert_eq!(ProcessKey::of(&p).uid(), "7-x-secure system");
    }

    #[test]
    fn parent_resolution() {
        let parent = raw(10, 1, Some(100));
        assert_eq!(
            resolve_parent(20, 10, Some(200), Some(&parent)),
            ParentState::Running
        );
        // Parent PID now belongs to a process started after the child: reused.
        let newer = raw(10, 1, Some(300));
        assert_eq!(
            resolve_parent(20, 10, Some(200), Some(&newer)),
            ParentState::Reused
        );
        assert_eq!(resolve_parent(20, 10, Some(200), None), ParentState::Exited);
        assert_eq!(
            resolve_parent(20, 10, None, Some(&parent)),
            ParentState::Unconfirmed
        );
        assert_eq!(resolve_parent(0, 0, None, None), ParentState::None);
        assert_eq!(resolve_parent(4, 0, None, None), ParentState::None);
    }

    #[test]
    fn cpu_percent_of_machine() {
        // 20 ticks of 200 total system ticks => 10%
        assert_eq!(process_cpu_percent(100, 120, 200), Some(10.0));
        assert_eq!(process_cpu_percent(100, 120, 0), None);
        assert_eq!(
            process_cpu_percent(120, 100, 200),
            None,
            "backwards counter"
        );
        assert_eq!(process_cpu_percent(0, 300, 200), Some(100.0), "clamped");
    }

    #[test]
    fn dedup_key_is_stable() {
        let e = ProcessLifecycleEvent {
            kind: LifecycleKind::Exited,
            uid: "5-10".into(),
            pid: 5,
            parent_pid: 1,
            name: "a".into(),
            executable_path: None,
            process_created_at_ms: Some(10),
            occurred_at_ms: 99,
            approximate_time: true,
        };
        assert_eq!(e.dedup_key(), "proc:exited:5-10");
        let unknown = ProcessLifecycleEvent {
            process_created_at_ms: None,
            uid: "7-x-a".into(),
            ..e
        };
        assert_eq!(unknown.dedup_key(), "proc:exited:7-x-a:99");
    }
}
