//! Startup inventory: Run/RunOnce registry keys, Startup folders and Task Scheduler tasks
//! with a logon or boot trigger. Read-only: nothing is enabled, disabled or modified.

use portlens_core::privacy::{
    Availability, ItemScope, RawStartupInventory, SourceStatus, StartupEntry, StartupSource,
    split_command,
};
use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, VARIANT_BOOL};
use windows::Win32::Storage::FileSystem::WIN32_FIND_DATAW;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoTaskMemFree,
    CoUninitialize, IPersistFile, STGM_READ,
};
use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use windows::Win32::System::TaskScheduler::{
    IExecAction, ITaskFolder, ITaskService, TASK_ACTION_EXEC, TASK_ACTION_TYPE, TASK_ENUM_HIDDEN,
    TASK_TRIGGER_BOOT, TASK_TRIGGER_LOGON, TASK_TRIGGER_TYPE2, TaskScheduler,
};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::Shell::{
    FOLDERID_CommonStartup, FOLDERID_Startup, IShellLinkW, KF_FLAG_DEFAULT, SHGetKnownFolderPath,
    SLGP_RAWPATH, ShellLink,
};
use windows::core::{BSTR, GUID, HSTRING, Interface};

use super::regkey::{OpenError, RegKey, RegValue, View};

/// Initializes COM (multithreaded) for the current thread for the guard's lifetime. A
/// thread already in another apartment keeps it (`RPC_E_CHANGED_MODE`); COM still works.
pub(crate) struct ComGuard {
    uninit: bool,
}

impl ComGuard {
    pub(crate) fn new() -> Self {
        // SAFETY: plain COM initialization for this thread; balanced in Drop when it succeeded.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        Self {
            uninit: hr.is_ok() && hr != RPC_E_CHANGED_MODE,
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.uninit {
            // SAFETY: balances the successful CoInitializeEx above on the same thread.
            unsafe { CoUninitialize() };
        }
    }
}

/// Expands `%VAR%` references using the current user's environment.
pub(crate) fn expand_env(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let src = HSTRING::from(s);
    // SAFETY: size query with no output buffer.
    let needed = unsafe { ExpandEnvironmentStringsW(&src, None) };
    if needed == 0 || needed > 32_768 {
        return s.to_string();
    }
    let mut buf = vec![0u16; needed as usize];
    // SAFETY: `buf` has room for `needed` chars including the terminator.
    let written = unsafe { ExpandEnvironmentStringsW(&src, Some(&mut buf)) };
    if written == 0 || written as usize > buf.len() {
        return s.to_string();
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

fn entry(
    source: StartupSource,
    scope: ItemScope,
    location: &str,
    name: String,
    command: Option<String>,
    enabled: Option<bool>,
    detail: Option<String>,
) -> StartupEntry {
    let (executable_path, arguments) = command
        .as_deref()
        .map(|c| split_command(&expand_env(c)))
        .unwrap_or((None, None));
    StartupEntry {
        source,
        scope,
        location: location.to_string(),
        name,
        command,
        executable_path,
        arguments,
        enabled,
        detail,
    }
}

fn status(
    source: StartupSource,
    scope: ItemScope,
    location: &str,
    availability: Availability,
    item_count: usize,
    detail: Option<String>,
) -> SourceStatus {
    SourceStatus {
        source,
        scope,
        location: location.to_string(),
        availability,
        item_count: u32::try_from(item_count).unwrap_or(u32::MAX),
        detail,
    }
}

fn open_error_status(
    source: StartupSource,
    scope: ItemScope,
    location: &str,
    e: OpenError,
) -> SourceStatus {
    let (availability, detail) = match e {
        OpenError::NotFound => (Availability::NotPresent, None),
        OpenError::AccessDenied => (
            Availability::AccessDenied,
            Some("RegOpenKeyExW: access denied".to_string()),
        ),
        OpenError::Failed(code) => (
            Availability::Failed,
            Some(format!("RegOpenKeyExW: Win32 error {code}")),
        ),
    };
    status(source, scope, location, availability, 0, detail)
}

/// `StartupApproved` data: the first byte is even when enabled, odd when disabled in Task
/// Manager / Settings. Absent entries have no recorded state.
fn approved_states(root: HKEY, sub: &str) -> Vec<(String, bool)> {
    let path = format!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\{sub}");
    let Ok(key) = RegKey::open(root, &path, View::Default) else {
        return Vec::new();
    };
    key.values()
        .into_iter()
        .filter_map(|(name, v)| match v {
            RegValue::Binary(b) if !b.is_empty() => Some((name, b[0] & 1 == 0)),
            _ => None,
        })
        .collect()
}

fn lookup(states: &[(String, bool)], name: &str) -> Option<bool> {
    states
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, e)| *e)
}

struct RunKey {
    root: HKEY,
    root_name: &'static str,
    path: &'static str,
    view: View,
    source: StartupSource,
    scope: ItemScope,
    /// `StartupApproved` subkey that records the enabled state, if any.
    approved: Option<&'static str>,
}

const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_ONCE: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
const RUN_32: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
const RUN_ONCE_32: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce";

fn run_keys() -> [RunKey; 6] {
    let k = |root, root_name, path, view, source, scope, approved| RunKey {
        root,
        root_name,
        path,
        view,
        source,
        scope,
        approved,
    };
    use ItemScope::{Machine, User};
    use StartupSource::{RegistryRun as R, RegistryRunOnce as O};
    [
        k(
            HKEY_CURRENT_USER,
            "HKCU",
            RUN,
            View::Default,
            R,
            User,
            Some("Run"),
        ),
        k(
            HKEY_CURRENT_USER,
            "HKCU",
            RUN_ONCE,
            View::Default,
            O,
            User,
            None,
        ),
        k(
            HKEY_LOCAL_MACHINE,
            "HKLM",
            RUN,
            View::Wow64_64,
            R,
            Machine,
            Some("Run"),
        ),
        k(
            HKEY_LOCAL_MACHINE,
            "HKLM",
            RUN_ONCE,
            View::Wow64_64,
            O,
            Machine,
            None,
        ),
        // The 32-bit view, shown under its WOW6432Node path.
        k(
            HKEY_LOCAL_MACHINE,
            "HKLM",
            RUN_32,
            View::Wow64_64,
            R,
            Machine,
            Some("Run32"),
        ),
        k(
            HKEY_LOCAL_MACHINE,
            "HKLM",
            RUN_ONCE_32,
            View::Wow64_64,
            O,
            Machine,
            None,
        ),
    ]
}

fn registry(inv: &mut RawStartupInventory) {
    for rk in run_keys() {
        let location = format!(r"{}\{}", rk.root_name, rk.path);
        let key = match RegKey::open(rk.root, rk.path, rk.view) {
            Ok(k) => k,
            Err(e) => {
                inv.sources
                    .push(open_error_status(rk.source, rk.scope, &location, e));
                continue;
            }
        };
        let states = rk
            .approved
            .map(|a| approved_states(rk.root, a))
            .unwrap_or_default();
        let before = inv.entries.len();
        for (name, value) in key.values() {
            let Some(cmd) = value.as_string() else {
                continue;
            };
            if name.is_empty() {
                continue; // the unnamed default value is not a startup entry
            }
            let enabled = rk.approved.and_then(|_| lookup(&states, &name));
            inv.entries.push(entry(
                rk.source,
                rk.scope,
                &location,
                name,
                Some(cmd.to_string()),
                enabled,
                None,
            ));
        }
        inv.sources.push(status(
            rk.source,
            rk.scope,
            &location,
            Availability::Available,
            inv.entries.len() - before,
            None,
        ));
    }
}

pub(crate) fn known_folder(id: &GUID) -> Option<String> {
    // SAFETY: valid folder id; the returned buffer is freed with CoTaskMemFree.
    unsafe {
        let p = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).ok()?;
        let s = p.to_string().ok();
        CoTaskMemFree(Some(p.as_ptr() as *const _));
        s
    }
}

/// Target path and arguments of a `.lnk` file (raw, unexpanded).
fn resolve_shortcut(path: &str) -> Option<(String, String)> {
    // SAFETY: COM objects are used on this thread (ComGuard held by the caller); buffers
    // are sized slices.
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
        let file: IPersistFile = link.cast().ok()?;
        file.Load(&HSTRING::from(path), STGM_READ).ok()?;
        let mut target = vec![0u16; 1024];
        let mut fd = WIN32_FIND_DATAW::default();
        link.GetPath(&mut target, &mut fd, SLGP_RAWPATH.0 as u32)
            .ok()?;
        let mut args = vec![0u16; 2048];
        let _ = link.GetArguments(&mut args);
        let s = |b: &[u16]| {
            let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
            String::from_utf16_lossy(&b[..end])
        };
        Some((s(&target), s(&args)))
    }
}

fn startup_folders(inv: &mut RawStartupInventory) {
    for (id, scope, approved_root) in [
        (&FOLDERID_Startup, ItemScope::User, HKEY_CURRENT_USER),
        (
            &FOLDERID_CommonStartup,
            ItemScope::Machine,
            HKEY_LOCAL_MACHINE,
        ),
    ] {
        let Some(dir) = known_folder(id) else {
            inv.sources.push(status(
                StartupSource::StartupFolder,
                scope,
                if scope == ItemScope::User {
                    "Startup folder (user)"
                } else {
                    "Startup folder (all users)"
                },
                Availability::Failed,
                0,
                Some("SHGetKnownFolderPath failed".into()),
            ));
            continue;
        };
        let read = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(e) => {
                let availability = match e.kind() {
                    std::io::ErrorKind::NotFound => Availability::NotPresent,
                    std::io::ErrorKind::PermissionDenied => Availability::AccessDenied,
                    _ => Availability::Failed,
                };
                inv.sources.push(status(
                    StartupSource::StartupFolder,
                    scope,
                    &dir,
                    availability,
                    0,
                    Some(e.kind().to_string()),
                ));
                continue;
            }
        };
        let states = approved_states(approved_root, "StartupFolder");
        let before = inv.entries.len();
        for item in read.flatten() {
            let name = item.file_name().to_string_lossy().to_string();
            if name.eq_ignore_ascii_case("desktop.ini") || item.path().is_dir() {
                continue;
            }
            let full = item.path().to_string_lossy().to_string();
            let command = if name.to_ascii_lowercase().ends_with(".lnk") {
                match resolve_shortcut(&full) {
                    Some((target, args)) if args.is_empty() => Some(format!("\"{target}\"")),
                    Some((target, args)) => Some(format!("\"{target}\" {args}")),
                    None => None,
                }
            } else {
                Some(format!("\"{full}\""))
            };
            let detail = command
                .is_none()
                .then(|| "Shortcut target could not be read".to_string());
            let enabled = lookup(&states, &name);
            inv.entries.push(entry(
                StartupSource::StartupFolder,
                scope,
                &dir,
                name,
                command,
                enabled,
                detail,
            ));
        }
        inv.sources.push(status(
            StartupSource::StartupFolder,
            scope,
            &dir,
            Availability::Available,
            inv.entries.len() - before,
            None,
        ));
    }
}

const TASKS_LOCATION: &str = "Task Scheduler";
const MAX_TASK_FOLDERS: usize = 2_000;

struct TaskWalk {
    entries: Vec<StartupEntry>,
    denied_folders: usize,
    folders: usize,
}

fn bstr(b: &BSTR) -> String {
    b.to_string()
}

/// Logon/boot triggers of a task, e.g. "At logon".
unsafe fn startup_triggers(
    task: &windows::Win32::System::TaskScheduler::IRegisteredTask,
) -> Option<String> {
    // SAFETY: the caller holds COM initialized; all interfaces come from the task service.
    unsafe {
        let def = task.Definition().ok()?;
        let triggers = def.Triggers().ok()?;
        let mut count = 0i32;
        triggers.Count(&mut count).ok()?;
        let mut kinds = Vec::new();
        for i in 1..=count {
            let Ok(t) = triggers.get_Item(i) else {
                continue;
            };
            let mut kind = TASK_TRIGGER_TYPE2::default();
            if t.Type(&mut kind).is_err() {
                continue;
            }
            let label = if kind == TASK_TRIGGER_LOGON {
                "at logon"
            } else if kind == TASK_TRIGGER_BOOT {
                "at startup"
            } else {
                continue;
            };
            if !kinds.contains(&label) {
                kinds.push(label);
            }
        }
        if kinds.is_empty() {
            None
        } else {
            Some(format!("Runs {}", kinds.join(" and ")))
        }
    }
}

/// First executable action: (path, arguments).
unsafe fn exec_action(
    task: &windows::Win32::System::TaskScheduler::IRegisteredTask,
) -> Option<(String, String)> {
    // SAFETY: the caller holds COM initialized; all interfaces come from the task service.
    unsafe {
        let actions = task.Definition().ok()?.Actions().ok()?;
        let mut count = 0i32;
        actions.Count(&mut count).ok()?;
        for i in 1..=count {
            let Ok(a) = actions.get_Item(i) else { continue };
            let mut kind = TASK_ACTION_TYPE::default();
            if a.Type(&mut kind).is_err() || kind != TASK_ACTION_EXEC {
                continue;
            }
            let Ok(exec) = a.cast::<IExecAction>() else {
                continue;
            };
            let mut path = BSTR::new();
            let mut args = BSTR::new();
            exec.Path(&mut path).ok()?;
            let _ = exec.Arguments(&mut args);
            return Some((bstr(&path), bstr(&args)));
        }
        None
    }
}

fn walk(folder: &ITaskFolder, w: &mut TaskWalk) {
    if w.folders >= MAX_TASK_FOLDERS {
        return;
    }
    w.folders += 1;
    // SAFETY: COM is initialized by the caller; every interface comes from the service.
    unsafe {
        let folder_path = folder.Path().map(|p| bstr(&p)).unwrap_or_default();
        match folder.GetTasks(TASK_ENUM_HIDDEN.0) {
            Ok(tasks) => {
                let count = tasks.Count().unwrap_or(0);
                for i in 1..=count {
                    let Ok(task) = tasks.get_Item(&VARIANT::from(i)) else {
                        continue;
                    };
                    let Some(triggers) = startup_triggers(&task) else {
                        continue;
                    };
                    let name = task.Name().map(|n| bstr(&n)).unwrap_or_default();
                    let enabled = task.Enabled().ok().map(|b: VARIANT_BOOL| b.as_bool());
                    let command = exec_action(&task).map(|(p, a)| {
                        if a.is_empty() {
                            format!("\"{p}\"")
                        } else {
                            format!("\"{p}\" {a}")
                        }
                    });
                    let detail = if command.is_none() {
                        format!("{triggers}; no program action (COM handler or other)")
                    } else {
                        triggers
                    };
                    let location = if folder_path.is_empty() {
                        TASKS_LOCATION.to_string()
                    } else {
                        folder_path.clone()
                    };
                    // Tasks in the user's own folder run as the user; others are machine-wide.
                    w.entries.push(entry(
                        StartupSource::ScheduledTask,
                        ItemScope::Machine,
                        &location,
                        name,
                        command,
                        enabled,
                        Some(detail),
                    ));
                }
            }
            Err(_) => w.denied_folders += 1,
        }
        if let Ok(subs) = folder.GetFolders(0) {
            let count = subs.Count().unwrap_or(0);
            for i in 1..=count {
                if let Ok(sub) = subs.get_Item(&VARIANT::from(i)) {
                    walk(&sub, w);
                }
            }
        }
    }
}

fn scheduled_tasks(inv: &mut RawStartupInventory) {
    let fail = |inv: &mut RawStartupInventory, availability, detail: String| {
        inv.sources.push(status(
            StartupSource::ScheduledTask,
            ItemScope::Machine,
            TASKS_LOCATION,
            availability,
            0,
            Some(detail),
        ));
    };
    // SAFETY: COM is initialized by the caller (ComGuard).
    let service: ITaskService =
        match unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER) } {
            Ok(s) => s,
            Err(e) => {
                return fail(
                    inv,
                    Availability::Failed,
                    format!("Task Scheduler: HRESULT 0x{:08X}", e.code().0),
                );
            }
        };
    let empty = VARIANT::default();
    // SAFETY: local connection with the current user's credentials.
    if let Err(e) = unsafe { service.Connect(&empty, &empty, &empty, &empty) } {
        return fail(
            inv,
            Availability::Failed,
            format!("ITaskService::Connect: HRESULT 0x{:08X}", e.code().0),
        );
    }
    // SAFETY: as above.
    let root = match unsafe { service.GetFolder(&BSTR::from("\\")) } {
        Ok(r) => r,
        Err(e) => {
            return fail(
                inv,
                Availability::AccessDenied,
                format!("GetFolder: HRESULT 0x{:08X}", e.code().0),
            );
        }
    };
    let mut w = TaskWalk {
        entries: Vec::new(),
        denied_folders: 0,
        folders: 0,
    };
    walk(&root, &mut w);
    let detail = (w.denied_folders > 0).then(|| {
        format!(
            "{} of {} task folders could not be read by this user",
            w.denied_folders, w.folders
        )
    });
    inv.sources.push(status(
        StartupSource::ScheduledTask,
        ItemScope::Machine,
        TASKS_LOCATION,
        Availability::Available,
        w.entries.len(),
        detail,
    ));
    inv.entries.extend(w.entries);
}

pub(crate) fn inventory() -> RawStartupInventory {
    let _com = ComGuard::new();
    let mut inv = RawStartupInventory::default();
    registry(&mut inv);
    startup_folders(&mut inv);
    scheduled_tasks(&mut inv);
    inv
}
