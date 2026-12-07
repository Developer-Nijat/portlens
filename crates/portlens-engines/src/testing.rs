//! Test doubles for the port traits.

use parking_lot::Mutex;
use portlens_core::error::{AppError, AppResult, ErrorCode};
use portlens_core::ports::SystemInfoProvider;
use portlens_core::system::{
    CpuArchitecture, CpuTimes, ElevationType, HardwareInfo, MemoryStatus, OsInfo, PrivilegeInfo,
};

#[derive(Default)]
pub(crate) struct FakeSystem {
    cpu: Mutex<CpuTimes>,
    cpu_fails: Mutex<bool>,
}

impl FakeSystem {
    pub(crate) const UPTIME_MS: u64 = 3_600_000;

    pub(crate) fn advance_cpu(&self, idle: u64, kernel: u64, user: u64) {
        let mut c = self.cpu.lock();
        c.idle += idle;
        c.kernel += kernel;
        c.user += user;
    }

    pub(crate) fn fail_cpu(&self) {
        *self.cpu_fails.lock() = true;
    }
}

impl SystemInfoProvider for FakeSystem {
    fn os_info(&self) -> AppResult<OsInfo> {
        Ok(OsInfo {
            product_name: "Windows 11 Pro".into(),
            edition_id: Some("Professional".into()),
            display_version: Some("24H2".into()),
            major_version: 10,
            minor_version: 0,
            build_number: 26_100,
            ubr: Some(1),
            installation_type: Some("Client".into()),
            is_windows11: true,
            is_supported: true,
        })
    }
    fn hardware_info(&self) -> AppResult<HardwareInfo> {
        Ok(HardwareInfo {
            architecture: CpuArchitecture::X64,
            logical_processors: 8,
            total_physical_memory_bytes: 16 << 30,
        })
    }
    fn computer_name(&self) -> AppResult<Option<String>> {
        Ok(Some("TEST-PC".into()))
    }
    fn memory_status(&self) -> AppResult<MemoryStatus> {
        Ok(MemoryStatus::from_total_available(16 << 30, 8 << 30))
    }
    fn cpu_times(&self) -> AppResult<CpuTimes> {
        if *self.cpu_fails.lock() {
            return Err(AppError::new(
                ErrorCode::SystemQueryFailed,
                "GetSystemTimes failed",
            ));
        }
        Ok(*self.cpu.lock())
    }
    fn uptime_ms(&self) -> AppResult<u64> {
        Ok(Self::UPTIME_MS)
    }
    fn privileges(&self) -> AppResult<PrivilegeInfo> {
        Ok(PrivilegeInfo {
            is_elevated: false,
            elevation_type: ElevationType::Limited,
        })
    }
}
