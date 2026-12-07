//! Security engine model: deterministic rules, explainable risk scores and alerts.
//!
//! Alerts prioritise what to look at. They are not proof of malware, and a valid signature
//! is not proof of safety (PRD FR-06). Every score is the sum of listed, weighted signals,
//! so the user can see exactly why an alert has its level (PRD 9.5).

use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[ts(export)]
pub enum RuleId {
    #[serde(rename = "SEC-001")]
    UnsignedConnects,
    #[serde(rename = "SEC-002")]
    NewProcessListens,
    #[serde(rename = "SEC-003")]
    NewStartupItem,
    #[serde(rename = "SEC-004")]
    ConnectionBurst,
    #[serde(rename = "SEC-005")]
    UnusualLocation,
    #[serde(rename = "SEC-006")]
    ProfileDeviation,
}

impl RuleId {
    pub const ALL: [Self; 6] = [
        Self::UnsignedConnects,
        Self::NewProcessListens,
        Self::NewStartupItem,
        Self::ConnectionBurst,
        Self::UnusualLocation,
        Self::ProfileDeviation,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsignedConnects => "SEC-001",
            Self::NewProcessListens => "SEC-002",
            Self::NewStartupItem => "SEC-003",
            Self::ConnectionBurst => "SEC-004",
            Self::UnusualLocation => "SEC-005",
            Self::ProfileDeviation => "SEC-006",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == s)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::UnsignedConnects => "Unsigned program opened a network connection",
            Self::NewProcessListens => "Newly started process opened a listening port",
            Self::NewStartupItem => "New or changed startup item",
            Self::ConnectionBurst => "Many short-lived connections",
            Self::UnusualLocation => "Program runs from an unusual writable location",
            Self::ProfileDeviation => "Program listens on a port it never used before",
        }
    }

    /// Weight of the rule itself before the signals it found.
    pub const fn base_weight(self) -> i32 {
        match self {
            Self::UnsignedConnects | Self::NewProcessListens | Self::ProfileDeviation => 25,
            Self::NewStartupItem | Self::UnusualLocation => 20,
            Self::ConnectionBurst => 15,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum Severity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// PRD 9.5 label bands.
    pub const fn from_score(score: u8) -> Self {
        match score {
            0..=19 => Self::Informational,
            20..=39 => Self::Low,
            40..=59 => Self::Medium,
            60..=79 => Self::High,
            _ => Self::Critical,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "informational" => Self::Informational,
            "low" => Self::Low,
            "medium" => Self::Medium,
            "high" => Self::High,
            "critical" => Self::Critical,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum AlertStatus {
    Open,
    Acknowledged,
    Resolved,
    Dismissed,
}

impl AlertStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Acknowledged => "acknowledged",
            Self::Resolved => "resolved",
            Self::Dismissed => "dismissed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "open" => Self::Open,
            "acknowledged" => Self::Acknowledged,
            "resolved" => Self::Resolved,
            "dismissed" => Self::Dismissed,
            _ => return None,
        })
    }

    /// Open and acknowledged alerts are active: new occurrences are added to them.
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Open | Self::Acknowledged)
    }
}

/// One weighted reason behind a score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct RiskSignal {
    pub label: String,
    pub weight: i32,
}

impl RiskSignal {
    pub fn new(label: impl Into<String>, weight: i32) -> Self {
        Self {
            label: label.into(),
            weight,
        }
    }
}

/// Signal weights (PRD 9.5).
pub mod weights {
    pub const UNSIGNED: i32 = 15;
    /// Signature present but broken: the file changed after signing.
    pub const INVALID_SIGNATURE: i32 = 30;
    pub const UNTRUSTED_SIGNATURE: i32 = 20;
    pub const UNEXPECTED_STARTUP: i32 = 20;
    pub const NEW_LISTENING_PORT: i32 = 15;
    pub const UNUSUAL_REMOTE_PATTERN: i32 = 10;
    pub const WRITABLE_LOCATION: i32 = 20;
    /// Contextual reduction for a verified publisher.
    pub const VERIFIED_PUBLISHER: i32 = -10;
    /// A listener reachable only from this PC.
    pub const LOOPBACK_ONLY: i32 = -10;
    pub const DISABLED_ITEM: i32 = -10;
}

/// Sum of the rule weight and signals, clamped to 0..=100.
pub fn risk_score(rule: RuleId, signals: &[RiskSignal]) -> u8 {
    let sum = rule.base_weight() + signals.iter().map(|s| s.weight).sum::<i32>();
    u8::try_from(sum.clamp(0, 100)).unwrap_or(100)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    pub label: String,
    pub value: String,
}

impl Evidence {
    pub fn new(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
        }
    }
}

/// A rule match produced by the engine, before it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule: RuleId,
    /// What the alert is about (executable path, path + port, startup fingerprint). New
    /// occurrences for the same rule and subject are added to the active alert.
    pub subject: String,
    pub title: String,
    pub explanation: String,
    pub suggested_action: String,
    pub signals: Vec<RiskSignal>,
    pub score: u8,
    pub severity: Severity,
    pub evidence: Vec<Evidence>,
    pub pid: Option<u32>,
    pub process_created_at_ms: Option<i64>,
    pub occurred_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct SecurityAlert {
    #[ts(type = "number")]
    pub id: i64,
    pub rule: RuleId,
    pub rule_name: String,
    pub subject: String,
    pub severity: Severity,
    pub risk_score: u8,
    pub title: String,
    pub explanation: String,
    pub suggested_action: String,
    pub signals: Vec<RiskSignal>,
    pub evidence: Vec<Evidence>,
    pub status: AlertStatus,
    pub user_decision: Option<String>,
    pub occurrences: u32,
    #[ts(type = "number")]
    pub occurred_at_ms: i64,
    #[ts(type = "number")]
    pub last_seen_ms: i64,
    #[ts(type = "number | null")]
    pub resolved_at_ms: Option<i64>,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub executable_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AlertQuery {
    /// Empty = all statuses.
    pub statuses: Vec<AlertStatus>,
    pub min_severity: Option<Severity>,
    pub limit: u32,
}

impl AlertQuery {
    pub fn validate(&self) -> Result<(), String> {
        if self.limit == 0 || self.limit > 1000 {
            return Err("limit must be 1..=1000".into());
        }
        Ok(())
    }
}

/// A user decision on an alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AlertDecision {
    #[ts(type = "number")]
    pub id: i64,
    pub status: AlertStatus,
    /// Free text note (at most 200 characters).
    pub note: Option<String>,
    /// Also stop raising this rule for this subject (only with `dismissed`).
    pub trust_subject: bool,
}

impl AlertDecision {
    pub fn validate(&self) -> Result<(), String> {
        if self.note.as_ref().is_some_and(|n| n.chars().count() > 200) {
            return Err("note must be at most 200 characters".into());
        }
        if self.trust_subject && self.status != AlertStatus::Dismissed {
            return Err("trustSubject requires status dismissed".into());
        }
        if self.status == AlertStatus::Open && self.trust_subject {
            return Err("an open alert cannot trust its subject".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct Suppression {
    #[ts(type = "number")]
    pub id: i64,
    pub rule: RuleId,
    pub subject: String,
    pub reason: Option<String>,
    #[ts(type = "number")]
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct SecuritySummary {
    pub active: u32,
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub informational: u32,
    #[ts(type = "number | null")]
    pub last_alert_ms: Option<i64>,
}

/// Plain-language facts about one connection ("Explain This Connection").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionExplanation {
    pub uid: String,
    pub headline: String,
    /// Ordered facts, each one sentence.
    pub facts: Vec<String>,
    /// Signals the rules would weigh for this program (informational).
    pub signals: Vec<RiskSignal>,
    pub related_alerts: Vec<SecurityAlert>,
    /// What PortLens cannot know about this connection.
    pub limits: Vec<String>,
}

/// Lower-cased path checks for folders any user process can write to and that installers
/// do not normally use for programs (PRD SEC-005).
pub fn writable_location(path: &str) -> Option<&'static str> {
    let p = path.to_lowercase().replace('/', "\\");
    const DIRS: &[(&str, &str)] = &[
        ("\\appdata\\local\\temp\\", "a temporary folder"),
        ("\\windows\\temp\\", "the Windows temporary folder"),
        ("\\downloads\\", "a Downloads folder"),
        ("\\users\\public\\", "the Public user folder"),
        ("\\$recycle.bin\\", "the Recycle Bin"),
        ("\\desktop\\", "a Desktop folder"),
    ];
    DIRS.iter().find(|(d, _)| p.contains(d)).map(|(_, l)| *l)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_ids_round_trip_and_serialize_with_prd_codes() {
        for r in RuleId::ALL {
            assert_eq!(RuleId::parse(r.as_str()), Some(r));
            assert_eq!(
                serde_json::to_string(&r).unwrap(),
                format!("\"{}\"", r.as_str())
            );
        }
    }

    #[test]
    fn scores_are_deterministic_and_clamped() {
        let s = |w| RiskSignal::new("x", w);
        assert_eq!(risk_score(RuleId::UnsignedConnects, &[s(15)]), 40);
        assert_eq!(Severity::from_score(40), Severity::Medium);
        assert_eq!(risk_score(RuleId::ConnectionBurst, &[s(-50)]), 0);
        assert_eq!(risk_score(RuleId::UnusualLocation, &[s(90)]), 100);
        assert_eq!(Severity::from_score(19), Severity::Informational);
        assert_eq!(Severity::from_score(20), Severity::Low);
        assert_eq!(Severity::from_score(60), Severity::High);
        assert_eq!(Severity::from_score(80), Severity::Critical);
    }

    #[test]
    fn prd_default_levels() {
        use weights::*;
        // SEC-001 unsigned + new connection: Medium.
        let s1 = risk_score(RuleId::UnsignedConnects, &[RiskSignal::new("u", UNSIGNED)]);
        assert_eq!(Severity::from_score(s1), Severity::Medium);
        // SEC-002 new listening port: Medium.
        let s2 = risk_score(
            RuleId::NewProcessListens,
            &[RiskSignal::new("l", NEW_LISTENING_PORT)],
        );
        assert_eq!(Severity::from_score(s2), Severity::Medium);
        // SEC-003 unexpected startup entry: Medium.
        let s3 = risk_score(
            RuleId::NewStartupItem,
            &[RiskSignal::new("s", UNEXPECTED_STARTUP)],
        );
        assert_eq!(Severity::from_score(s3), Severity::Medium);
        // SEC-004 burst alone: Low.
        let s4 = risk_score(
            RuleId::ConnectionBurst,
            &[RiskSignal::new("b", UNUSUAL_REMOTE_PATTERN)],
        );
        assert_eq!(Severity::from_score(s4), Severity::Low);
    }

    #[test]
    fn decisions_are_validated() {
        let d = |status, trust| AlertDecision {
            id: 1,
            status,
            note: None,
            trust_subject: trust,
        };
        assert!(d(AlertStatus::Dismissed, true).validate().is_ok());
        assert!(d(AlertStatus::Resolved, true).validate().is_err());
        assert!(d(AlertStatus::Acknowledged, false).validate().is_ok());
        let long = AlertDecision {
            note: Some("x".repeat(201)),
            ..d(AlertStatus::Resolved, false)
        };
        assert!(long.validate().is_err());
    }

    #[test]
    fn writable_locations() {
        assert!(writable_location(r"C:\Users\a\AppData\Local\Temp\x.exe").is_some());
        assert!(writable_location(r"C:\Users\a\Downloads\setup.exe").is_some());
        assert!(writable_location(r"C:\Program Files\App\app.exe").is_none());
        assert!(writable_location(r"C:\Users\a\AppData\Local\Programs\Code\Code.exe").is_none());
    }
}
