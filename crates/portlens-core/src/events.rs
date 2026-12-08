//! Event engine model: event sources (ETW availability), the activity timeline and
//! activity statistics.
//!
//! Snapshot comparison is the primary source of process and connection events. ETW is
//! probed and reported; when a real-time session is not allowed (standard users), the
//! snapshot source keeps working and the UI says which source is in use (PRD 6.4).

use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct EtwProviderStatus {
    pub name: String,
    pub guid: String,
    /// Registered on this machine (from `TdhEnumerateProviders`).
    pub registered: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum SessionAccess {
    /// A real-time trace session could be created (and was stopped right away).
    Allowed,
    /// Creating a session was denied (needs administrator or Performance Log Users).
    Denied,
    /// The probe failed for another reason (see detail).
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct EtwStatus {
    pub providers: Vec<EtwProviderStatus>,
    pub session_access: SessionAccess,
    pub detail: Option<String>,
}

/// Providers PortLens would use for exact lifecycle and network events.
pub const ETW_PROVIDERS: &[(&str, &str)] = &[
    (
        "Microsoft-Windows-Kernel-Process",
        "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716",
    ),
    (
        "Microsoft-Windows-Kernel-Network",
        "7dd42a49-5329-4832-8dfd-43d979153a88",
    ),
    (
        "Microsoft-Windows-TCPIP",
        "2f07e2ee-15db-40f1-90ef-9d7ba282188a",
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum TimelineKind {
    ProcessStarted,
    ProcessExited,
    ListeningOpened,
    ListeningClosed,
    ConnectionOpened,
    ConnectionClosed,
    SecurityAlert,
    StartupAdded,
    StartupRemoved,
    StartupModified,
    /// A camera or microphone session recorded by Windows.
    DeviceUsed,
    /// A firewall change PortLens requested (created, enabled, disabled, removed), with outcome.
    FirewallChange,
}

impl TimelineKind {
    pub const ALL: [Self; 12] = [
        Self::ProcessStarted,
        Self::ProcessExited,
        Self::ListeningOpened,
        Self::ListeningClosed,
        Self::ConnectionOpened,
        Self::ConnectionClosed,
        Self::SecurityAlert,
        Self::StartupAdded,
        Self::StartupRemoved,
        Self::StartupModified,
        Self::DeviceUsed,
        Self::FirewallChange,
    ];
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct TimelineEntry {
    /// Stable id: `<table>:<row id>[:<suffix>]`.
    pub id: String,
    pub kind: TimelineKind,
    #[ts(type = "number")]
    pub occurred_at_ms: i64,
    /// True when the time is the detection time rather than the exact event time.
    pub approximate: bool,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub executable_path: Option<String>,
    /// Short human-readable facts, e.g. `TCP 10.0.0.2:50000 -> 1.1.1.1:443`.
    pub detail: String,
    /// `snapshot`, `etw` or `rule`.
    pub source: String,
    /// Severity for security alerts.
    pub severity: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TimelineQuery {
    /// Only events strictly before this time (paging); `None` = now.
    #[ts(type = "number | null")]
    pub before_ms: Option<i64>,
    /// Only events at or after this time; `None` = no lower bound.
    #[ts(type = "number | null")]
    pub since_ms: Option<i64>,
    /// Empty = all kinds.
    pub kinds: Vec<TimelineKind>,
    /// Case-insensitive match on process name, path or detail.
    pub search: Option<String>,
    pub limit: u32,
}

pub const TIMELINE_MAX_LIMIT: u32 = 1000;

impl TimelineQuery {
    pub fn validate(&self) -> Result<(), String> {
        if self.limit == 0 || self.limit > TIMELINE_MAX_LIMIT {
            return Err(format!("limit must be 1..={TIMELINE_MAX_LIMIT}"));
        }
        if self
            .search
            .as_ref()
            .is_some_and(|s| s.chars().count() > 200)
        {
            return Err("search must be at most 200 characters".into());
        }
        if let (Some(a), Some(b)) = (self.since_ms, self.before_ms)
            && a > b
        {
            return Err("sinceMs must not be after beforeMs".into());
        }
        Ok(())
    }

    pub fn wants(&self, kind: TimelineKind) -> bool {
        self.kinds.is_empty() || self.kinds.contains(&kind)
    }
}

/// Event counts in one time bucket (Dashboard, FR-008).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct ActivityBucket {
    #[ts(type = "number")]
    pub start_ms: i64,
    pub process_started: u32,
    pub process_exited: u32,
    pub connections_opened: u32,
    pub listening_changes: u32,
    pub security_alerts: u32,
    pub startup_changes: u32,
    pub device_sessions: u32,
}

/// Result of one retention run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct RetentionReport {
    #[ts(type = "number")]
    pub cutoff_ms: i64,
    pub process_events: u32,
    pub connections: u32,
    pub processes: u32,
    pub security_events: u32,
    pub startup_events: u32,
    pub device_sessions: u32,
    pub startup_items: u32,
}

/// Rows stored in one table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct TableCount {
    pub table: String,
    #[ts(type = "number")]
    pub rows: u64,
    /// True when history retention deletes old rows of this table.
    pub pruned_by_retention: bool,
}

/// Storage statistics and retention state for the Settings storage panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct StorageInfo {
    pub tables: Vec<TableCount>,
    pub retention_days: u32,
    pub last_retention: Option<RetentionReport>,
    #[ts(type = "number | null")]
    pub last_retention_at_ms: Option<i64>,
}

/// Where events come from right now, for the Timeline "Sources" panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct EventSources {
    /// `snapshot` (polling comparison) or `etw`.
    pub active_source: String,
    pub process_interval_secs: u32,
    pub network_interval_secs: u32,
    /// `None` until the probe ran (or when it failed, see `etw_error`).
    pub etw: Option<EtwStatus>,
    pub etw_error: Option<String>,
    pub retention_days: u32,
    pub last_retention: Option<RetentionReport>,
    #[ts(type = "number | null")]
    pub last_retention_at_ms: Option<i64>,
}

pub const ACTIVITY_MAX_HOURS: u32 = 168;

#[cfg(test)]
mod tests {
    use super::*;

    fn q() -> TimelineQuery {
        TimelineQuery {
            before_ms: None,
            since_ms: None,
            kinds: vec![],
            search: None,
            limit: 100,
        }
    }

    #[test]
    fn query_validation() {
        assert!(q().validate().is_ok());
        assert!(TimelineQuery { limit: 0, ..q() }.validate().is_err());
        assert!(TimelineQuery { limit: 5000, ..q() }.validate().is_err());
        assert!(
            TimelineQuery {
                since_ms: Some(10),
                before_ms: Some(5),
                ..q()
            }
            .validate()
            .is_err()
        );
        assert!(
            TimelineQuery {
                search: Some("x".repeat(201)),
                ..q()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn kinds_filter() {
        assert!(q().wants(TimelineKind::ProcessStarted));
        let only = TimelineQuery {
            kinds: vec![TimelineKind::ConnectionOpened],
            ..q()
        };
        assert!(only.wants(TimelineKind::ConnectionOpened));
        assert!(!only.wants(TimelineKind::ProcessExited));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let r: Result<TimelineQuery, _> = serde_json::from_str(
            r#"{"beforeMs":null,"sinceMs":null,"kinds":[],"search":null,"limit":1,"sql":"x"}"#,
        );
        assert!(r.is_err());
    }
}
