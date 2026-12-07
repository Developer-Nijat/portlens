//! Port traits: the boundary between engines (business logic) and platform adapters.
//!
//! Engines depend only on these traits, so they can be tested with fakes and the
//! Windows-specific code stays in `portlens-platform`.

use crate::error::AppResult;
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
