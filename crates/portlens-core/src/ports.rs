//! Port traits: the boundary between engines (business logic) and platform adapters.
//!
//! Engines depend only on these traits, so they can be tested with fakes and the
//! Windows-specific code stays in `portlens-platform`.

use crate::error::AppResult;
use crate::events::EtwStatus;
use crate::firewall::{FirewallRule, HelperOp, HelperOutcome, RawFirewall};
use crate::network::RawNetworkTables;
use crate::privacy::{DeviceStatus, RawStartupInventory};
use crate::process::{ProcessDetails, RawProcess};
use crate::signature::{FileStamp, SignatureInfo};
use crate::system::{CpuTimes, HardwareInfo, MemoryStatus, OsInfo, PrivilegeInfo};

/// Read-only access to machine-level information. Implementations must report
/// failures as errors and must never substitute made-up values.
pub trait SystemInfoProvider: Send + Sync {
    fn os_info(&self) -> AppResult<OsInfo>;
    fn hardware_info(&self) -> AppResult<HardwareInfo>;
    /// `Ok(None)` when the name is not available to the current user.
    fn computer_name(&self) -> AppResult<Option<String>>;
    fn memory_status(&self) -> AppResult<MemoryStatus>;
    /// Cumulative system CPU times (see [`CpuTimes`]).
    fn cpu_times(&self) -> AppResult<CpuTimes>;
    /// Milliseconds since the system started.
    fn uptime_ms(&self) -> AppResult<u64>;
    fn privileges(&self) -> AppResult<PrivilegeInfo>;
}

/// Process enumeration. Implementations return every process Windows lists, marking the
/// ones that cannot be queried instead of dropping them.
pub trait ProcessProvider: Send + Sync {
    fn snapshot(&self) -> AppResult<Vec<RawProcess>>;
    /// Token user, elevation and architecture of one process. `created_at_ms` must match
    /// the live process, so a reused PID is reported as exited instead of returning
    /// details of a different program.
    fn details(&self, pid: u32, created_at_ms: Option<i64>) -> AppResult<ProcessDetails>;
}

/// TCP and UDP tables (IPv4 and IPv6) with owning PIDs. A table that cannot be read is
/// listed in `unavailable`; the call fails only when no table could be read.
pub trait NetworkProvider: Send + Sync {
    fn sockets(&self) -> AppResult<RawNetworkTables>;
}

/// File facts for executables. Reads only; never executes or modifies the file.
pub trait FileIntelProvider: Send + Sync {
    /// Size and last-write time.
    fn stamp(&self, path: &str) -> AppResult<FileStamp>;
    /// Lower-case hex SHA-256 of the file content.
    fn sha256(&self, path: &str) -> AppResult<String>;
    /// Authenticode status (embedded signature, then Windows catalog). Revocation is not
    /// checked online: no network request is made.
    fn verify(&self, path: &str) -> AppResult<SignatureInfo>;
}

/// ETW availability: registered providers and whether a real-time session may be created.
pub trait EtwProbe: Send + Sync {
    fn probe(&self) -> AppResult<EtwStatus>;
}

/// Startup configuration and camera/microphone metadata. Never fails as a whole: each
/// source reports its own availability.
pub trait PrivacyProvider: Send + Sync {
    fn startup_inventory(&self) -> RawStartupInventory;
    fn device_usage(&self) -> Vec<DeviceStatus>;
}

/// Windows Defender Firewall. Reading needs no privileges; changes go through the elevated
/// helper, which Windows starts only with the user's administrator approval.
pub trait FirewallProvider: Send + Sync {
    /// Profile states and every rule.
    fn read(&self) -> AppResult<RawFirewall>;
    /// One rule by name; `Ok(None)` when it does not exist.
    fn rule(&self, name: &str) -> AppResult<Option<FirewallRule>>;
    /// True when the elevated helper is installed (changes are possible).
    fn helper_available(&self) -> bool;
    /// Runs one operation in the elevated helper and waits for it.
    fn apply_elevated(&self, op: &HelperOp) -> AppResult<HelperOutcome>;
}
