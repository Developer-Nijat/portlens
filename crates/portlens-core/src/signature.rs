//! Executable intelligence: SHA-256, Authenticode status and publisher.
//!
//! A valid signature identifies the publisher; it is not proof that a program is safe,
//! and an unsigned program is not automatically malicious (PRD 7.3).

use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum SignatureStatus {
    /// Signature verifies and chains to a trusted root.
    Valid,
    /// No embedded signature and no catalog entry.
    Unsigned,
    /// Signed, but the file content no longer matches the signature (modified file).
    Invalid,
    /// Signature is intact but the certificate is not trusted (untrusted root, distrusted,
    /// test certificate, policy).
    Untrusted,
    Expired,
    Revoked,
    /// Verification failed for another reason (see `detail`).
    Error,
    /// The file could not be read (access denied, missing, too large).
    Unavailable,
}

impl SignatureStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Unsigned => "unsigned",
            Self::Invalid => "invalid",
            Self::Untrusted => "untrusted",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::Error => "error",
            Self::Unavailable => "unavailable",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "valid" => Self::Valid,
            "unsigned" => Self::Unsigned,
            "invalid" => Self::Invalid,
            "untrusted" => Self::Untrusted,
            "expired" => Self::Expired,
            "revoked" => Self::Revoked,
            "error" => Self::Error,
            "unavailable" => Self::Unavailable,
            _ => return None,
        })
    }

    /// Maps a `WinVerifyTrust` result. `None` means "no embedded signature" (try catalog).
    pub fn from_win_verify_trust(hresult: i32) -> Option<Self> {
        // Compare as u32: HRESULTs are conventionally written as unsigned hex.
        Some(match hresult as u32 {
            0 => Self::Valid,
            // TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_PROVIDER_UNKNOWN
            0x800B_0100 | 0x800B_0003 | 0x800B_0001 => return None,
            // TRUST_E_BAD_DIGEST
            0x8009_6010 => Self::Invalid,
            // CERT_E_EXPIRED
            0x800B_0101 => Self::Expired,
            // CERT_E_REVOKED
            0x800B_010C => Self::Revoked,
            // CERT_E_UNTRUSTEDROOT, CERT_E_CHAINING, CERT_E_UNTRUSTEDTESTROOT,
            // TRUST_E_EXPLICIT_DISTRUST, TRUST_E_SUBJECT_NOT_TRUSTED
            0x800B_0109 | 0x800B_010A | 0x800B_010D | 0x800B_0111 | 0x800B_0004 => Self::Untrusted,
            _ => Self::Error,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum SignatureKind {
    /// Signature embedded in the file.
    Embedded,
    /// Signed through a Windows catalog (most built-in Windows binaries).
    Catalog,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct SignatureInfo {
    pub status: SignatureStatus,
    pub kind: SignatureKind,
    /// Subject display name of the signing certificate.
    pub publisher: Option<String>,
    /// Sanitized reason for non-valid results, e.g. `WinVerifyTrust: 0x800B0109`.
    pub detail: Option<String>,
}

/// Size and last-write time: a change invalidates cached results without re-hashing first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStamp {
    pub size: u64,
    pub modified_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct ExecutableInfo {
    pub path: String,
    /// Lower-case hex; `None` when the file could not be read.
    pub sha256: Option<String>,
    #[ts(type = "number | null")]
    pub size_bytes: Option<u64>,
    #[ts(type = "number | null")]
    pub modified_at_ms: Option<i64>,
    pub signature: SignatureInfo,
    #[ts(type = "number")]
    pub checked_at_ms: i64,
}

impl ExecutableInfo {
    pub fn stamp(&self) -> Option<FileStamp> {
        Some(FileStamp {
            size: self.size_bytes?,
            modified_ms: self.modified_at_ms?,
        })
    }
}

/// Files larger than this are not hashed (keeps background work bounded).
pub const MAX_HASH_BYTES: u64 = 512 * 1024 * 1024;

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[usize::from(b >> 4)] as char);
        s.push(HEX[usize::from(b & 0xf)] as char);
    }
    s
}

/// Case-insensitive cache key for a Windows path.
pub fn path_key(path: &str) -> String {
    path.to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win_verify_trust_codes() {
        assert_eq!(
            SignatureStatus::from_win_verify_trust(0),
            Some(SignatureStatus::Valid)
        );
        assert_eq!(
            SignatureStatus::from_win_verify_trust(0x800B_0100_u32 as i32),
            None
        );
        assert_eq!(
            SignatureStatus::from_win_verify_trust(0x8009_6010_u32 as i32),
            Some(SignatureStatus::Invalid)
        );
        assert_eq!(
            SignatureStatus::from_win_verify_trust(0x800B_0109_u32 as i32),
            Some(SignatureStatus::Untrusted)
        );
        assert_eq!(
            SignatureStatus::from_win_verify_trust(0x8000_4005_u32 as i32),
            Some(SignatureStatus::Error)
        );
    }

    #[test]
    fn status_round_trips_and_hex() {
        for s in [
            SignatureStatus::Valid,
            SignatureStatus::Unsigned,
            SignatureStatus::Invalid,
            SignatureStatus::Untrusted,
            SignatureStatus::Expired,
            SignatureStatus::Revoked,
            SignatureStatus::Error,
            SignatureStatus::Unavailable,
        ] {
            assert_eq!(SignatureStatus::parse(s.as_str()), Some(s));
        }
        assert_eq!(to_hex(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(path_key(r"C:\Windows\X.EXE"), r"c:\windows\x.exe");
    }
}
