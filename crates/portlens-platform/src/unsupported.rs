//! Non-Windows fallback: every query reports an explicit unsupported state.

use portlens_core::error::{AppError, AppResult, ErrorCode};
use portlens_core::events::EtwStatus;
use portlens_core::network::RawNetworkTables;
use portlens_core::ports::{
    EtwProbe, FileIntelProvider, NetworkProvider, ProcessProvider, SystemInfoProvider,
};
use portlens_core::process::{ProcessDetails, RawProcess};
use portlens_core::signature::{FileStamp, SignatureInfo};
use portlens_core::system::{CpuTimes, HardwareInfo, MemoryStatus, OsInfo, PrivilegeInfo};

pub struct UnsupportedSystemInfo;

fn unsupported<T>() -> AppResult<T> {
    Err(AppError::new(
        ErrorCode::UnsupportedEnvironment,
        "PortLens system monitoring requires Windows 10 or Windows 11",
    ))
}

impl SystemInfoProvider for UnsupportedSystemInfo {
    fn os_info(&self) -> AppResult<OsInfo> {
        unsupported()
    }
    fn hardware_info(&self) -> AppResult<HardwareInfo> {
        unsupported()
    }
    fn computer_name(&self) -> AppResult<Option<String>> {
        unsupported()
    }
    fn memory_status(&self) -> AppResult<MemoryStatus> {
        unsupported()
    }
    fn cpu_times(&self) -> AppResult<CpuTimes> {
        unsupported()
    }
    fn uptime_ms(&self) -> AppResult<u64> {
        unsupported()
    }
    fn privileges(&self) -> AppResult<PrivilegeInfo> {
        unsupported()
    }
}

pub struct UnsupportedProcesses;

impl ProcessProvider for UnsupportedProcesses {
    fn snapshot(&self) -> AppResult<Vec<RawProcess>> {
        unsupported()
    }
    fn details(&self, _pid: u32, _created_at_ms: Option<i64>) -> AppResult<ProcessDetails> {
        unsupported()
    }
}

pub struct UnsupportedNetwork;

impl NetworkProvider for UnsupportedNetwork {
    fn sockets(&self) -> AppResult<RawNetworkTables> {
        unsupported()
    }
}

pub struct UnsupportedFileIntel;

impl FileIntelProvider for UnsupportedFileIntel {
    fn stamp(&self, _path: &str) -> AppResult<FileStamp> {
        unsupported()
    }
    fn sha256(&self, _path: &str) -> AppResult<String> {
        unsupported()
    }
    fn verify(&self, _path: &str) -> AppResult<SignatureInfo> {
        unsupported()
    }
}

pub struct UnsupportedPrivacy;

impl portlens_core::ports::PrivacyProvider for UnsupportedPrivacy {
    fn startup_inventory(&self) -> portlens_core::privacy::RawStartupInventory {
        portlens_core::privacy::RawStartupInventory::default()
    }
    fn device_usage(&self) -> Vec<portlens_core::privacy::DeviceStatus> {
        Vec::new()
    }
}

pub struct UnsupportedEtw;

impl EtwProbe for UnsupportedEtw {
    fn probe(&self) -> AppResult<EtwStatus> {
        unsupported()
    }
}

pub struct UnsupportedFirewall;

impl portlens_core::ports::FirewallProvider for UnsupportedFirewall {
    fn read(&self) -> AppResult<portlens_core::firewall::RawFirewall> {
        unsupported()
    }
    fn rule(&self, _name: &str) -> AppResult<Option<portlens_core::firewall::FirewallRule>> {
        unsupported()
    }
    fn helper_available(&self) -> bool {
        false
    }
    fn apply_elevated(
        &self,
        _op: &portlens_core::firewall::HelperOp,
    ) -> AppResult<portlens_core::firewall::HelperOutcome> {
        unsupported()
    }
}
