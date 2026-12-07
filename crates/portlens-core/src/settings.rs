//! User settings: typed, validated, persisted one key per row in `app_settings`.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::error::{AppError, AppResult};

pub const NETWORK_REFRESH_SECS: std::ops::RangeInclusive<u32> = 1..=5;
pub const PROCESS_REFRESH_SECS: std::ops::RangeInclusive<u32> = 2..=5;
pub const METRICS_REFRESH_SECS: std::ops::RangeInclusive<u32> = 1..=10;
pub const RETENTION_DAYS: std::ops::RangeInclusive<u32> = 1..=365;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AppSettings {
    /// TCP/UDP table refresh interval (PRD: configurable 1-5 s).
    pub network_refresh_secs: u32,
    /// Process list refresh interval (PRD: configurable 2-5 s).
    pub process_refresh_secs: u32,
    /// System CPU/RAM metrics push interval.
    pub metrics_refresh_secs: u32,
    /// Days of local history to keep before batched cleanup.
    pub retention_days: u32,
    /// Command lines can contain secrets, so they are not recorded unless the user opts in.
    pub record_command_lines: bool,
    pub notifications_enabled: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            network_refresh_secs: 2,
            process_refresh_secs: 3,
            metrics_refresh_secs: 2,
            retention_days: 30,
            record_command_lines: false,
            notifications_enabled: true,
        }
    }
}

/// Keys used in the `app_settings` table.
pub mod keys {
    pub const NETWORK_REFRESH_SECS: &str = "monitoring.networkRefreshSecs";
    pub const PROCESS_REFRESH_SECS: &str = "monitoring.processRefreshSecs";
    pub const METRICS_REFRESH_SECS: &str = "monitoring.metricsRefreshSecs";
    pub const RETENTION_DAYS: &str = "retention.days";
    pub const RECORD_COMMAND_LINES: &str = "privacy.recordCommandLines";
    pub const NOTIFICATIONS_ENABLED: &str = "notifications.enabled";
}

impl AppSettings {
    /// Validates every field and reports all violations at once.
    pub fn validate(&self) -> AppResult<()> {
        let mut problems = Vec::new();
        check_range(
            &mut problems,
            "networkRefreshSecs",
            self.network_refresh_secs,
            NETWORK_REFRESH_SECS,
        );
        check_range(
            &mut problems,
            "processRefreshSecs",
            self.process_refresh_secs,
            PROCESS_REFRESH_SECS,
        );
        check_range(
            &mut problems,
            "metricsRefreshSecs",
            self.metrics_refresh_secs,
            METRICS_REFRESH_SECS,
        );
        check_range(
            &mut problems,
            "retentionDays",
            self.retention_days,
            RETENTION_DAYS,
        );
        if problems.is_empty() {
            Ok(())
        } else {
            Err(AppError::invalid_input("Settings are out of range")
                .with_detail(problems.join("; ")))
        }
    }

    /// Flattens settings into `(key, json value)` pairs for persistence.
    pub fn to_entries(&self) -> Vec<(&'static str, serde_json::Value)> {
        use serde_json::json;
        vec![
            (keys::NETWORK_REFRESH_SECS, json!(self.network_refresh_secs)),
            (keys::PROCESS_REFRESH_SECS, json!(self.process_refresh_secs)),
            (keys::METRICS_REFRESH_SECS, json!(self.metrics_refresh_secs)),
            (keys::RETENTION_DAYS, json!(self.retention_days)),
            (keys::RECORD_COMMAND_LINES, json!(self.record_command_lines)),
            (
                keys::NOTIFICATIONS_ENABLED,
                json!(self.notifications_enabled),
            ),
        ]
    }

    /// Builds settings from stored entries. Missing, malformed or out-of-range values
    /// fall back to the default for that field (a corrupt row must not brick the app);
    /// the returned list names the keys that were ignored so the caller can log them.
    pub fn from_entries<'a>(
        entries: impl IntoIterator<Item = (&'a str, &'a serde_json::Value)>,
    ) -> (Self, Vec<String>) {
        let mut s = Self::default();
        let mut ignored = Vec::new();
        for (key, value) in entries {
            let ok = match key {
                keys::NETWORK_REFRESH_SECS => {
                    set_u32(&mut s.network_refresh_secs, value, NETWORK_REFRESH_SECS)
                }
                keys::PROCESS_REFRESH_SECS => {
                    set_u32(&mut s.process_refresh_secs, value, PROCESS_REFRESH_SECS)
                }
                keys::METRICS_REFRESH_SECS => {
                    set_u32(&mut s.metrics_refresh_secs, value, METRICS_REFRESH_SECS)
                }
                keys::RETENTION_DAYS => set_u32(&mut s.retention_days, value, RETENTION_DAYS),
                keys::RECORD_COMMAND_LINES => set_bool(&mut s.record_command_lines, value),
                keys::NOTIFICATIONS_ENABLED => set_bool(&mut s.notifications_enabled, value),
                // Unknown keys (e.g. written by a newer version) are left alone.
                _ => true,
            };
            if !ok {
                ignored.push(key.to_string());
            }
        }
        (s, ignored)
    }
}

fn check_range(
    problems: &mut Vec<String>,
    name: &str,
    value: u32,
    range: std::ops::RangeInclusive<u32>,
) {
    if !range.contains(&value) {
        problems.push(format!(
            "{name} must be between {} and {} (got {value})",
            range.start(),
            range.end()
        ));
    }
}

fn set_u32(
    target: &mut u32,
    value: &serde_json::Value,
    range: std::ops::RangeInclusive<u32>,
) -> bool {
    match value.as_u64().and_then(|v| u32::try_from(v).ok()) {
        Some(v) if range.contains(&v) => {
            *target = v;
            true
        }
        _ => false,
    }
}

fn set_bool(target: &mut bool, value: &serde_json::Value) -> bool {
    match value.as_bool() {
        Some(v) => {
            *target = v;
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_are_valid_and_private() {
        let s = AppSettings::default();
        assert!(s.validate().is_ok());
        assert!(
            !s.record_command_lines,
            "command lines must be opt-in (PRD 4.3)"
        );
    }

    #[test]
    fn validate_reports_every_violation() {
        let s = AppSettings {
            network_refresh_secs: 0,
            process_refresh_secs: 9,
            metrics_refresh_secs: 2,
            retention_days: 400,
            ..AppSettings::default()
        };
        let err = s.validate().unwrap_err();
        let detail = err.detail.unwrap();
        assert!(detail.contains("networkRefreshSecs"));
        assert!(detail.contains("processRefreshSecs"));
        assert!(detail.contains("retentionDays"));
        assert!(!detail.contains("metricsRefreshSecs"));
    }

    #[test]
    fn entries_round_trip() {
        let s = AppSettings {
            network_refresh_secs: 5,
            retention_days: 7,
            record_command_lines: true,
            ..AppSettings::default()
        };
        let entries = s.to_entries();
        let (back, ignored) = AppSettings::from_entries(entries.iter().map(|(k, v)| (*k, v)));
        assert_eq!(back, s);
        assert!(ignored.is_empty());
    }

    #[test]
    fn malformed_entries_fall_back_to_defaults() {
        let bad_range = json!(99);
        let bad_type = json!("yes");
        let unknown = json!(1);
        let (s, ignored) = AppSettings::from_entries([
            (keys::NETWORK_REFRESH_SECS, &bad_range),
            (keys::NOTIFICATIONS_ENABLED, &bad_type),
            ("future.setting", &unknown),
        ]);
        assert_eq!(s, AppSettings::default());
        assert_eq!(
            ignored,
            vec![keys::NETWORK_REFRESH_SECS, keys::NOTIFICATIONS_ENABLED]
        );
    }

    #[test]
    fn deserialization_rejects_unknown_fields() {
        let v = json!({
            "networkRefreshSecs": 2, "processRefreshSecs": 3, "metricsRefreshSecs": 2,
            "retentionDays": 30, "recordCommandLines": false, "notificationsEnabled": true,
            "runShell": "calc.exe"
        });
        assert!(serde_json::from_value::<AppSettings>(v).is_err());
    }
}
