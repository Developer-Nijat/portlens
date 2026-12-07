//! System information models and the pure logic around them.
//!
//! Raw values come from `portlens-platform`; the derived values (CPU %, normalized
//! product name, boot time) are computed here so they can be unit-tested without Windows.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// First Windows 11 build number. Windows 11 still reports major version 10.
pub const WINDOWS_11_FIRST_BUILD: u32 = 22_000;
/// Windows 10 RTM build; anything older is outside the supported range.
pub const WINDOWS_10_FIRST_BUILD: u32 = 10_240;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "lowercase")]
pub enum CpuArchitecture {
    X64,
    X86,
    Arm64,
    Unknown,
}

/// Operating system identity. Fields that Windows did not report are `None`, never guessed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct OsInfo {
    /// Normalized marketing name, e.g. "Windows 11 Pro".
    pub product_name: String,
    pub edition_id: Option<String>,
    /// Feature-update label such as "24H2" (absent on old Windows 10 builds).
    pub display_version: Option<String>,
    pub major_version: u32,
    pub minor_version: u32,
    pub build_number: u32,
    /// Update build revision (the number after the dot in "26100.2605").
    pub ubr: Option<u32>,
    pub installation_type: Option<String>,
    pub is_windows11: bool,
    /// False when the OS is older than Windows 10; the UI then shows an unsupported notice.
    pub is_supported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct HardwareInfo {
    pub architecture: CpuArchitecture,
    pub logical_processors: u32,
    #[ts(type = "number")]
    pub total_physical_memory_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct MemoryStatus {
    #[ts(type = "number")]
    pub total_bytes: u64,
    #[ts(type = "number")]
    pub available_bytes: u64,
    /// Percentage of physical memory in use (0-100), as computed from total/available.
    pub used_percent: f64,
}

impl MemoryStatus {
    pub fn from_total_available(total_bytes: u64, available_bytes: u64) -> Self {
        let used_percent = if total_bytes == 0 {
            0.0
        } else {
            let used = total_bytes.saturating_sub(available_bytes) as f64;
            round2(used / total_bytes as f64 * 100.0)
        };
        Self {
            total_bytes,
            available_bytes,
            used_percent,
        }
    }
}

/// How the current process token is elevated (TOKEN_ELEVATION_TYPE).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum ElevationType {
    /// UAC disabled or built-in account: no split token.
    Default,
    /// Elevated (running as administrator).
    Full,
    /// Standard user token of a split (UAC) admin, or a plain standard user.
    Limited,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct PrivilegeInfo {
    pub is_elevated: bool,
    pub elevation_type: ElevationType,
}

/// Raw cumulative CPU times from `GetSystemTimes`, in 100 ns units.
///
/// Note: on Windows, `kernel` already *includes* `idle`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuTimes {
    pub idle: u64,
    pub kernel: u64,
    pub user: u64,
}

/// System-wide CPU utilisation between two samples, in percent (0-100).
///
/// Returns `None` when no time elapsed or a counter went backwards (e.g. after
/// hibernation counter anomalies), instead of inventing a value.
pub fn cpu_percent_between(prev: CpuTimes, cur: CpuTimes) -> Option<f64> {
    let idle = cur.idle.checked_sub(prev.idle)?;
    let kernel = cur.kernel.checked_sub(prev.kernel)?;
    let user = cur.user.checked_sub(prev.user)?;
    let total = kernel.checked_add(user)?;
    if total == 0 || idle > total {
        return None;
    }
    let busy = total - idle;
    Some(round2(busy as f64 / total as f64 * 100.0))
}

/// Windows 11 keeps "Windows 10" in the registry `ProductName`; correct it from the build number.
pub fn normalize_product_name(raw: &str, build_number: u32) -> String {
    let trimmed = raw.trim();
    if build_number >= WINDOWS_11_FIRST_BUILD
        && let Some(rest) = trimmed.strip_prefix("Windows 10")
    {
        return format!("Windows 11{rest}");
    }
    trimmed.to_string()
}

pub fn is_windows11(major: u32, build_number: u32) -> bool {
    major == 10 && build_number >= WINDOWS_11_FIRST_BUILD
}

pub fn is_supported_os(major: u32, build_number: u32) -> bool {
    major > 10 || (major == 10 && build_number >= WINDOWS_10_FIRST_BUILD)
}

/// Static facts about the machine. Collected once per request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct SystemInfo {
    pub os: OsInfo,
    pub hardware: HardwareInfo,
    /// DNS host name of this machine. Stays local: never sent off the device.
    pub computer_name: Option<String>,
    #[ts(type = "number")]
    pub boot_time_ms: i64,
    pub privileges: PrivilegeInfo,
    #[ts(type = "number")]
    pub collected_at_ms: i64,
}

/// Live metrics, pushed periodically on the `portlens://system-metrics` event.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct SystemMetrics {
    #[ts(type = "number")]
    pub collected_at_ms: i64,
    /// `None` for the first sample: a CPU percentage needs two samples.
    pub cpu_percent: Option<f64>,
    pub memory: MemoryStatus,
    #[ts(type = "number")]
    pub uptime_ms: u64,
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_percent_basic() {
        let prev = CpuTimes {
            idle: 1_000,
            kernel: 2_000,
            user: 1_000,
        };
        // +100 total kernel (of which +75 idle) and +100 user => busy 125 of 200
        let cur = CpuTimes {
            idle: 1_075,
            kernel: 2_100,
            user: 1_100,
        };
        assert_eq!(cpu_percent_between(prev, cur), Some(62.5));
    }

    #[test]
    fn cpu_percent_fully_idle_and_fully_busy() {
        let prev = CpuTimes::default();
        let idle = CpuTimes {
            idle: 100,
            kernel: 100,
            user: 0,
        };
        assert_eq!(cpu_percent_between(prev, idle), Some(0.0));
        let busy = CpuTimes {
            idle: 0,
            kernel: 50,
            user: 50,
        };
        assert_eq!(cpu_percent_between(prev, busy), Some(100.0));
    }

    #[test]
    fn cpu_percent_rejects_no_elapsed_time_and_backwards_counters() {
        let s = CpuTimes {
            idle: 5,
            kernel: 10,
            user: 10,
        };
        assert_eq!(cpu_percent_between(s, s), None);
        let earlier = CpuTimes {
            idle: 1,
            kernel: 2,
            user: 2,
        };
        assert_eq!(cpu_percent_between(s, earlier), None);
    }

    #[test]
    fn cpu_percent_rejects_idle_greater_than_total() {
        let prev = CpuTimes::default();
        let cur = CpuTimes {
            idle: 500,
            kernel: 100,
            user: 100,
        };
        assert_eq!(cpu_percent_between(prev, cur), None);
    }

    #[test]
    fn product_name_is_corrected_on_windows_11() {
        assert_eq!(
            normalize_product_name("Windows 10 Pro", 26_100),
            "Windows 11 Pro"
        );
        assert_eq!(
            normalize_product_name("Windows 10 Pro", 19_045),
            "Windows 10 Pro"
        );
        assert_eq!(
            normalize_product_name("  Windows 11 Home ", 26_100),
            "Windows 11 Home"
        );
    }

    #[test]
    fn os_support_boundaries() {
        assert!(is_windows11(10, 22_000));
        assert!(!is_windows11(10, 19_045));
        assert!(is_supported_os(10, 10_240));
        assert!(!is_supported_os(6, 9_600));
        assert!(!is_supported_os(10, 9_999));
    }

    #[test]
    fn memory_used_percent() {
        let m = MemoryStatus::from_total_available(16_000, 4_000);
        assert_eq!(m.used_percent, 75.0);
        assert_eq!(MemoryStatus::from_total_available(0, 0).used_percent, 0.0);
        // available > total must not underflow
        assert_eq!(MemoryStatus::from_total_available(10, 20).used_percent, 0.0);
    }
}
