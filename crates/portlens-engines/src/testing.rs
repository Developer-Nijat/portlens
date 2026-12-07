//! Test doubles for the port traits.

use parking_lot::Mutex;
use portlens_core::error::{AppError, AppResult, ErrorCode};
use portlens_core::network::{ConnectionState, Protocol, RawNetworkTables, RawSocket};
use portlens_core::ports::{
    FileIntelProvider, NetworkProvider, ProcessProvider, SystemInfoProvider,
};
use portlens_core::process::{ProcessDetails, ProcessStatus, RawProcess};
use portlens_core::signature::{FileStamp, SignatureInfo, SignatureKind, SignatureStatus};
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

pub(crate) fn raw_process(pid: u32, parent_pid: u32, created_at_ms: Option<i64>) -> RawProcess {
    RawProcess {
        pid,
        parent_pid,
        name: format!("p{pid}.exe"),
        status: ProcessStatus::Running,
        created_at_ms,
        executable_path: Some(format!(r"C:\Apps\p{pid}.exe")),
        cpu_time_100ns: Some(0),
        working_set_bytes: Some(1 << 20),
        private_bytes: Some(1 << 20),
        thread_count: 1,
        handle_count: Some(10),
        session_id: Some(1),
    }
}

#[derive(Default)]
pub(crate) struct FakeProcesses {
    list: Mutex<Vec<RawProcess>>,
    fails: Mutex<bool>,
}

impl FakeProcesses {
    pub(crate) fn set(&self, list: Vec<RawProcess>) {
        *self.list.lock() = list;
    }
    pub(crate) fn fail(&self) {
        *self.fails.lock() = true;
    }
}

impl ProcessProvider for FakeProcesses {
    fn snapshot(&self) -> AppResult<Vec<RawProcess>> {
        if *self.fails.lock() {
            return Err(AppError::new(
                ErrorCode::SystemQueryFailed,
                "CreateToolhelp32Snapshot failed",
            ));
        }
        Ok(self.list.lock().clone())
    }
    fn details(&self, pid: u32, created_at_ms: Option<i64>) -> AppResult<ProcessDetails> {
        Ok(ProcessDetails {
            pid,
            created_at_ms,
            user: None,
            is_elevated: None,
            architecture: None,
            unavailable: vec![],
        })
    }
}

/// TCP row; `remote` is `None` for LISTEN. `state` is the `MIB_TCP_STATE` number.
pub(crate) fn tcp(
    local: &str,
    port: u16,
    remote: Option<(&str, u16)>,
    state: u32,
    pid: u32,
) -> RawSocket {
    let local_address: std::net::IpAddr = local.parse().unwrap();
    RawSocket {
        protocol: if local_address.is_ipv6() {
            Protocol::Tcp6
        } else {
            Protocol::Tcp
        },
        local_address,
        local_scope_id: 0,
        local_port: port,
        remote_address: remote.map(|(a, _)| a.parse().unwrap()),
        remote_scope_id: 0,
        remote_port: remote.map(|(_, p)| p),
        state: ConnectionState::from_mib(state),
        pid,
    }
}

pub(crate) fn udp(local: &str, port: u16, pid: u32) -> RawSocket {
    let local_address: std::net::IpAddr = local.parse().unwrap();
    RawSocket {
        protocol: if local_address.is_ipv6() {
            Protocol::Udp6
        } else {
            Protocol::Udp
        },
        local_address,
        local_scope_id: 0,
        local_port: port,
        remote_address: None,
        remote_scope_id: 0,
        remote_port: None,
        state: ConnectionState::Endpoint,
        pid,
    }
}

#[derive(Default)]
pub(crate) struct FakeNetwork {
    list: Mutex<Vec<RawSocket>>,
    fails: Mutex<bool>,
}

impl FakeNetwork {
    pub(crate) fn set(&self, list: Vec<RawSocket>) {
        *self.list.lock() = list;
    }
    pub(crate) fn fail(&self) {
        *self.fails.lock() = true;
    }
}

impl NetworkProvider for FakeNetwork {
    fn sockets(&self) -> AppResult<RawNetworkTables> {
        if *self.fails.lock() {
            return Err(AppError::new(
                ErrorCode::NetworkTableUnavailable,
                "GetExtendedTcpTable failed",
            ));
        }
        Ok(RawNetworkTables {
            sockets: self.list.lock().clone(),
            unavailable: vec![],
        })
    }
}

#[derive(Default)]
pub(crate) struct FakeOwners {
    map: Mutex<std::collections::HashMap<u32, crate::network::Owner>>,
}

impl FakeOwners {
    pub(crate) fn add(&self, pid: u32, name: &str, created_at_ms: Option<i64>) {
        self.map.lock().insert(
            pid,
            crate::network::Owner {
                name: name.to_string(),
                uid: created_at_ms.map_or_else(|| format!("{pid}-x"), |t| format!("{pid}-{t}")),
                executable_path: Some(format!(r"C:\Apps\{name}")),
                created_at_ms,
            },
        );
    }
}

impl crate::network::OwnerSource for FakeOwners {
    fn owners(&self) -> std::collections::HashMap<u32, crate::network::Owner> {
        self.map.lock().clone()
    }
}

/// Content, signature status and mtime of one fake file.
type FakeFile = (Vec<u8>, SignatureStatus, i64);

/// In-memory files per (case-insensitive) path.
#[derive(Default)]
pub(crate) struct FakeFiles {
    files: Mutex<std::collections::HashMap<String, FakeFile>>,
    hashes: Mutex<u32>,
}

impl FakeFiles {
    pub(crate) fn put(&self, path: &str, content: &[u8], status: SignatureStatus, mtime: i64) {
        self.files
            .lock()
            .insert(path.to_lowercase(), (content.to_vec(), status, mtime));
    }
    pub(crate) fn hash_calls(&self) -> u32 {
        *self.hashes.lock()
    }
    fn get(&self, path: &str) -> AppResult<FakeFile> {
        self.files
            .lock()
            .get(&path.to_lowercase())
            .cloned()
            .ok_or_else(|| AppError::new(ErrorCode::SystemQueryFailed, "CreateFileW failed"))
    }
}

impl FileIntelProvider for FakeFiles {
    fn stamp(&self, path: &str) -> AppResult<FileStamp> {
        let (c, _, m) = self.get(path)?;
        Ok(FileStamp {
            size: c.len() as u64,
            modified_ms: m,
        })
    }
    fn sha256(&self, path: &str) -> AppResult<String> {
        *self.hashes.lock() += 1;
        let (c, _, _) = self.get(path)?;
        // Not a real hash: unique per content, 64 hex chars.
        let mut s = portlens_core::signature::to_hex(&c);
        s.truncate(64);
        Ok(format!("{s:0<64}"))
    }
    fn verify(&self, path: &str) -> AppResult<SignatureInfo> {
        let (_, status, _) = self.get(path)?;
        Ok(SignatureInfo {
            status,
            kind: if status == SignatureStatus::Unsigned {
                SignatureKind::None
            } else {
                SignatureKind::Embedded
            },
            publisher: (status == SignatureStatus::Valid).then(|| "Test Publisher".to_string()),
            detail: None,
        })
    }
}

/// Startup entries in one HKCU Run location; `fail_sources` makes that source unreadable.
#[derive(Default)]
pub(crate) struct FakePrivacy {
    entries: Mutex<Vec<portlens_core::privacy::StartupEntry>>,
    failing: Mutex<bool>,
}

pub(crate) const FAKE_RUN: &str = "HKCU Run (test)";

pub(crate) fn startup_entry(name: &str, exe: &str) -> portlens_core::privacy::StartupEntry {
    portlens_core::privacy::StartupEntry {
        source: portlens_core::privacy::StartupSource::RegistryRun,
        scope: portlens_core::privacy::ItemScope::User,
        location: FAKE_RUN.into(),
        name: name.into(),
        command: Some(format!("\"{exe}\"")),
        executable_path: Some(exe.into()),
        arguments: None,
        enabled: Some(true),
        detail: None,
    }
}

impl FakePrivacy {
    pub(crate) fn set(&self, entries: Vec<portlens_core::privacy::StartupEntry>) {
        *self.entries.lock() = entries;
        *self.failing.lock() = false;
    }
    pub(crate) fn fail_sources(&self) {
        *self.failing.lock() = true;
    }
}

impl portlens_core::ports::PrivacyProvider for FakePrivacy {
    fn startup_inventory(&self) -> portlens_core::privacy::RawStartupInventory {
        use portlens_core::privacy::{Availability, ItemScope, SourceStatus, StartupSource};
        let failing = *self.failing.lock();
        let entries = if failing {
            Vec::new()
        } else {
            self.entries.lock().clone()
        };
        portlens_core::privacy::RawStartupInventory {
            sources: vec![SourceStatus {
                source: StartupSource::RegistryRun,
                scope: ItemScope::User,
                location: FAKE_RUN.into(),
                availability: if failing {
                    Availability::AccessDenied
                } else {
                    Availability::Available
                },
                item_count: u32::try_from(entries.len()).unwrap_or(0),
                detail: None,
            }],
            entries,
        }
    }

    fn device_usage(&self) -> Vec<portlens_core::privacy::DeviceStatus> {
        Vec::new()
    }
}
