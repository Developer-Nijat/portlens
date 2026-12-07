//! `ProcessProvider` for Windows.
//!
//! | Data                  | Source                                                     |
//! |-----------------------|------------------------------------------------------------|
//! | PID, parent, name, threads | `CreateToolhelp32Snapshot` + `Process32FirstW/NextW`  |
//! | Creation + CPU time   | `GetProcessTimes`                                          |
//! | Executable path       | `QueryFullProcessImageNameW(PROCESS_NAME_WIN32)`           |
//! | Memory                | `GetProcessMemoryInfo` (`PROCESS_MEMORY_COUNTERS_EX`)      |
//! | Handles               | `GetProcessHandleCount`                                    |
//! | Session               | `ProcessIdToSessionId`                                     |
//! | User / elevation      | `OpenProcessToken` + `GetTokenInformation` + `LookupAccountSidW` |
//! | Architecture          | `IsWow64Process2`                                          |
//!
//! Every per-process query uses `PROCESS_QUERY_LIMITED_INFORMATION`, the least access that
//! still works for most processes of other users when PortLens runs unelevated.

use portlens_core::error::{AppError, AppResult, ErrorCode};
use portlens_core::ports::ProcessProvider;
use portlens_core::process::{ProcessDetails, ProcessStatus, RawProcess};
use portlens_core::system::CpuArchitecture;
use portlens_core::time::{filetime_parts_to_u64, filetime_to_unix_ms};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, FILETIME,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{
    GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::SystemInformation::{
    IMAGE_FILE_MACHINE, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64,
    IMAGE_FILE_MACHINE_I386, IMAGE_FILE_MACHINE_UNKNOWN,
};
use windows::Win32::System::Threading::{
    GetProcessHandleCount, GetProcessTimes, IsWow64Process2, OpenProcess, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::PWSTR;

use super::error::win32_error;
use super::handle::OwnedHandle;
use super::token::{is_elevated, open_token, token_user};

/// Longest path QueryFullProcessImageNameW can return (extended-length paths).
const MAX_IMAGE_PATH: usize = 32_768;

#[derive(Default)]
pub struct WindowsProcesses;

impl WindowsProcesses {
    pub fn new() -> Self {
        Self
    }
}

struct Entry {
    pid: u32,
    parent_pid: u32,
    name: String,
    threads: u32,
}

enum Open {
    Handle(OwnedHandle),
    Denied,
    Gone,
    Failed,
}

fn open(pid: u32) -> Open {
    // SAFETY: plain call; the returned handle is owned by OwnedHandle.
    match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(h) => Open::Handle(OwnedHandle::new(h)),
        Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => Open::Denied,
        // ERROR_INVALID_PARAMETER: no process with this PID (exited after the snapshot).
        Err(e) if e.code() == ERROR_INVALID_PARAMETER.to_hresult() => Open::Gone,
        Err(_) => Open::Failed,
    }
}

fn toolhelp_entries() -> AppResult<Vec<Entry>> {
    // SAFETY: plain call; the handle is owned and closed by OwnedHandle.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
        .map_err(|e| win32_error(ErrorCode::SystemQueryFailed, "CreateToolhelp32Snapshot", &e))?;
    let snap = OwnedHandle::new(snap);
    let mut pe = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut out = Vec::with_capacity(512);
    // SAFETY: `pe` is writable with dwSize set; the snapshot handle is valid.
    let mut next = unsafe { Process32FirstW(snap.raw(), &mut pe) };
    if let Err(e) = &next {
        return Err(win32_error(
            ErrorCode::SystemQueryFailed,
            "Process32FirstW",
            e,
        ));
    }
    while next.is_ok() {
        let end = pe
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(pe.szExeFile.len());
        out.push(Entry {
            pid: pe.th32ProcessID,
            parent_pid: pe.th32ParentProcessID,
            name: String::from_utf16_lossy(&pe.szExeFile[..end]),
            threads: pe.cntThreads,
        });
        // SAFETY: as above. Ends with ERROR_NO_MORE_FILES.
        next = unsafe { Process32NextW(snap.raw(), &mut pe) };
    }
    Ok(out)
}

struct Times {
    created_at_ms: Option<i64>,
    cpu_100ns: u64,
    /// A terminated process stays queryable while anyone holds a handle to it.
    has_exited: bool,
}

fn times(h: &OwnedHandle) -> Option<Times> {
    let (mut c, mut x, mut k, mut u) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    // SAFETY: all four out pointers reference writable FILETIMEs.
    unsafe { GetProcessTimes(h.raw(), &mut c, &mut x, &mut k, &mut u) }.ok()?;
    let ft = |f: FILETIME| filetime_parts_to_u64(f.dwLowDateTime, f.dwHighDateTime);
    // System processes started at boot can report 0 here; that is "unknown", not 1601.
    let created = filetime_to_unix_ms(ft(c)).filter(|&ms| ms > 0);
    Some(Times {
        created_at_ms: created,
        cpu_100ns: ft(k).saturating_add(ft(u)),
        has_exited: ft(x) != 0,
    })
}

fn image_path(h: &OwnedHandle, buf: &mut Vec<u16>) -> Option<String> {
    let mut size = buf.len() as u32;
    // SAFETY: `buf` holds `size` UTF-16 units; on success `size` is the length without NUL.
    let r = unsafe {
        QueryFullProcessImageNameW(
            h.raw(),
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut size,
        )
    };
    match r {
        Ok(()) => Some(String::from_utf16_lossy(
            &buf[..(size as usize).min(buf.len())],
        )),
        Err(e)
            if e.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() && buf.len() < MAX_IMAGE_PATH =>
        {
            buf.resize(MAX_IMAGE_PATH, 0);
            image_path(h, buf)
        }
        Err(_) => None,
    }
}

fn memory(h: &OwnedHandle) -> Option<(u64, u64)> {
    let mut pmc = PROCESS_MEMORY_COUNTERS_EX {
        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
        ..Default::default()
    };
    // SAFETY: PROCESS_MEMORY_COUNTERS_EX starts with PROCESS_MEMORY_COUNTERS and `cb`
    // tells the API that the extended structure is available.
    unsafe {
        GetProcessMemoryInfo(
            h.raw(),
            (&raw mut pmc).cast::<PROCESS_MEMORY_COUNTERS>(),
            pmc.cb,
        )
    }
    .ok()?;
    Some((pmc.WorkingSetSize as u64, pmc.PrivateUsage as u64))
}

fn handle_count(h: &OwnedHandle) -> Option<u32> {
    let mut n = 0u32;
    // SAFETY: `n` is a writable u32.
    unsafe { GetProcessHandleCount(h.raw(), &mut n) }.ok()?;
    Some(n)
}

fn session_id(pid: u32) -> Option<u32> {
    let mut s = 0u32;
    // SAFETY: `s` is a writable u32.
    unsafe { ProcessIdToSessionId(pid, &mut s) }.ok()?;
    Some(s)
}

fn query(e: Entry, path_buf: &mut Vec<u16>) -> Option<RawProcess> {
    let mut p = RawProcess {
        pid: e.pid,
        parent_pid: e.parent_pid,
        name: e.name,
        status: ProcessStatus::MetadataUnavailable,
        created_at_ms: None,
        executable_path: None,
        cpu_time_100ns: None,
        working_set_bytes: None,
        private_bytes: None,
        thread_count: e.threads,
        handle_count: None,
        session_id: session_id(e.pid),
    };
    if e.pid == 0 {
        // The Idle pseudo process cannot be opened; Toolhelp names it "[System Process]".
        p.name = "System Idle Process".into();
        return Some(p);
    }
    let h = match open(e.pid) {
        Open::Handle(h) => h,
        Open::Denied => {
            p.status = ProcessStatus::AccessDenied;
            return Some(p);
        }
        Open::Gone => return None,
        Open::Failed => return Some(p),
    };
    p.status = ProcessStatus::Running;
    if let Some(t) = times(&h) {
        if t.has_exited {
            return None;
        }
        p.created_at_ms = t.created_at_ms;
        p.cpu_time_100ns = Some(t.cpu_100ns);
    }
    p.executable_path = image_path(&h, path_buf);
    if let Some((ws, private)) = memory(&h) {
        p.working_set_bytes = Some(ws);
        p.private_bytes = Some(private);
    }
    p.handle_count = handle_count(&h);
    Some(p)
}

fn map_machine(m: IMAGE_FILE_MACHINE) -> CpuArchitecture {
    if m == IMAGE_FILE_MACHINE_AMD64 {
        CpuArchitecture::X64
    } else if m == IMAGE_FILE_MACHINE_ARM64 {
        CpuArchitecture::Arm64
    } else if m == IMAGE_FILE_MACHINE_I386 {
        CpuArchitecture::X86
    } else {
        CpuArchitecture::Unknown
    }
}

fn reason(api: &str, e: &windows::core::Error) -> String {
    format!("{api}: HRESULT 0x{:08X}", e.code().0)
}

impl ProcessProvider for WindowsProcesses {
    fn snapshot(&self) -> AppResult<Vec<RawProcess>> {
        let entries = toolhelp_entries()?;
        let mut buf = vec![0u16; 1024];
        Ok(entries
            .into_iter()
            .filter_map(|e| query(e, &mut buf))
            .collect())
    }

    fn details(&self, pid: u32, created_at_ms: Option<i64>) -> AppResult<ProcessDetails> {
        let gone = || {
            AppError::new(ErrorCode::ProcessExited, "The process has exited")
                .with_detail(format!("PID {pid} is no longer the same process"))
        };
        let mut d = ProcessDetails {
            pid,
            created_at_ms,
            user: None,
            is_elevated: None,
            architecture: None,
            unavailable: Vec::new(),
        };
        let h = match open(pid) {
            Open::Handle(h) => h,
            Open::Gone => return Err(gone()),
            Open::Denied => {
                d.unavailable
                    .push("OpenProcess: access denied (Win32 error 5)".into());
                return Ok(d);
            }
            Open::Failed => {
                d.unavailable.push("OpenProcess failed".into());
                return Ok(d);
            }
        };
        // Guard against PID reuse and terminated-but-referenced processes: the handle must
        // belong to the same, still running process instance.
        match times(&h) {
            Some(t) if t.has_exited => return Err(gone()),
            Some(t) if created_at_ms.is_some() && t.created_at_ms != created_at_ms => {
                return Err(gone());
            }
            Some(_) => {}
            None => d.unavailable.push("GetProcessTimes failed".into()),
        }

        match open_token(h.raw()) {
            Ok(token) => {
                match token_user(&token) {
                    Ok(u) => d.user = Some(u),
                    Err(e) => d.unavailable.push(reason("Token user", &e)),
                }
                match is_elevated(&token) {
                    Ok(v) => d.is_elevated = Some(v),
                    Err(e) => d.unavailable.push(reason("Token elevation", &e)),
                }
            }
            Err(e) => d.unavailable.push(reason("OpenProcessToken", &e)),
        }

        let (mut process_m, mut native_m) =
            (IMAGE_FILE_MACHINE::default(), IMAGE_FILE_MACHINE::default());
        // SAFETY: both out pointers reference writable IMAGE_FILE_MACHINE values.
        match unsafe { IsWow64Process2(h.raw(), &mut process_m, Some(&mut native_m)) } {
            // UNKNOWN means "not running under WOW64": the process uses the native architecture.
            Ok(()) if process_m == IMAGE_FILE_MACHINE_UNKNOWN => {
                d.architecture = Some(map_machine(native_m))
            }
            Ok(()) => d.architecture = Some(map_machine(process_m)),
            Err(e) => d.unavailable.push(reason("IsWow64Process2", &e)),
        }
        Ok(d)
    }
}
