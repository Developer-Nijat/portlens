//! Typed, user-presentable errors with stable codes (PRD section 10).

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Stable error codes. The string form (`PL-XXX-NNN`) is part of the IPC contract
/// and is shown to users; never renumber an existing code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
pub enum ErrorCode {
    #[serde(rename = "PL-NET-001")]
    NetworkTableUnavailable,
    #[serde(rename = "PL-NET-002")]
    ConnectionMetadataIncomplete,
    #[serde(rename = "PL-PROC-001")]
    ProcessAccessDenied,
    #[serde(rename = "PL-PROC-002")]
    ProcessExited,
    #[serde(rename = "PL-PRIV-001")]
    PrivacyMetadataUnavailable,
    #[serde(rename = "PL-FW-001")]
    FirewallAccessDenied,
    #[serde(rename = "PL-FW-002")]
    FirewallRuleCreationFailed,
    #[serde(rename = "PL-DB-001")]
    DatabaseUnavailable,
    #[serde(rename = "PL-DB-002")]
    DatabaseMigrationFailed,
    #[serde(rename = "PL-ETW-001")]
    EtwProviderUnavailable,
    #[serde(rename = "PL-SYS-001")]
    UnsupportedEnvironment,
    #[serde(rename = "PL-SYS-002")]
    SystemQueryFailed,
    #[serde(rename = "PL-VAL-001")]
    InvalidInput,
    #[serde(rename = "PL-APP-001")]
    Internal,
}

impl ErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NetworkTableUnavailable => "PL-NET-001",
            Self::ConnectionMetadataIncomplete => "PL-NET-002",
            Self::ProcessAccessDenied => "PL-PROC-001",
            Self::ProcessExited => "PL-PROC-002",
            Self::PrivacyMetadataUnavailable => "PL-PRIV-001",
            Self::FirewallAccessDenied => "PL-FW-001",
            Self::FirewallRuleCreationFailed => "PL-FW-002",
            Self::DatabaseUnavailable => "PL-DB-001",
            Self::DatabaseMigrationFailed => "PL-DB-002",
            Self::EtwProviderUnavailable => "PL-ETW-001",
            Self::UnsupportedEnvironment => "PL-SYS-001",
            Self::SystemQueryFailed => "PL-SYS-002",
            Self::InvalidInput => "PL-VAL-001",
            Self::Internal => "PL-APP-001",
        }
    }
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The error type returned by every IPC command.
///
/// `message` is a short, user-facing sentence. `detail` carries sanitized technical
/// context (API name, Win32 error number) and must never contain secrets, command
/// lines or file contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, thiserror::Error)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
#[error("{code}: {message}")]
pub struct AppError {
    pub code: ErrorCode,
    pub message: String,
    #[ts(optional)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl AppError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            detail: None,
        }
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    pub fn invalid_input(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidInput, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, message)
    }
}

pub type AppResult<T> = Result<T, AppError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_with_stable_code_string() {
        let err = AppError::new(ErrorCode::DatabaseUnavailable, "Database unavailable")
            .with_detail("open failed");
        let json = serde_json::to_value(&err).unwrap();
        assert_eq!(json["code"], "PL-DB-001");
        assert_eq!(json["message"], "Database unavailable");
        assert_eq!(json["detail"], "open failed");
    }

    #[test]
    fn omits_absent_detail() {
        let json = serde_json::to_value(AppError::internal("x")).unwrap();
        assert!(json.get("detail").is_none());
    }

    #[test]
    fn as_str_matches_serde_name_for_every_code() {
        let all = [
            ErrorCode::NetworkTableUnavailable,
            ErrorCode::ConnectionMetadataIncomplete,
            ErrorCode::ProcessAccessDenied,
            ErrorCode::ProcessExited,
            ErrorCode::PrivacyMetadataUnavailable,
            ErrorCode::FirewallAccessDenied,
            ErrorCode::FirewallRuleCreationFailed,
            ErrorCode::DatabaseUnavailable,
            ErrorCode::DatabaseMigrationFailed,
            ErrorCode::EtwProviderUnavailable,
            ErrorCode::UnsupportedEnvironment,
            ErrorCode::SystemQueryFailed,
            ErrorCode::InvalidInput,
            ErrorCode::Internal,
        ];
        for code in all {
            let json = serde_json::to_value(code).unwrap();
            assert_eq!(json, code.as_str());
        }
    }
}
