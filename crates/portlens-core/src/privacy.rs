//! Privacy engine model: startup items and camera/microphone usage metadata.
//!
//! Everything here is read from what Windows records. Each source reports its own
//! availability, so a missing or denied source is shown as such instead of an empty list
//! that would look like "nothing found" (PRD 6.5, phase 06 acceptance).

use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum StartupSource {
    RegistryRun,
    RegistryRunOnce,
    StartupFolder,
    ScheduledTask,
}

impl StartupSource {
    /// Value stored in `startup_items.source`.
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::RegistryRun => "registry_run",
            Self::RegistryRunOnce => "registry_run_once",
            Self::StartupFolder => "startup_folder",
            Self::ScheduledTask => "scheduled_task",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        Some(match s {
            "registry_run" => Self::RegistryRun,
            "registry_run_once" => Self::RegistryRunOnce,
            "startup_folder" => Self::StartupFolder,
            "scheduled_task" => Self::ScheduledTask,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum ItemScope {
    User,
    Machine,
}

impl ItemScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Machine => "machine",
        }
    }
}

/// One startup entry as read from Windows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct StartupEntry {
    pub source: StartupSource,
    pub scope: ItemScope,
    /// Registry key, folder or task folder the entry was read from.
    pub location: String,
    /// Value name, file name or task name.
    pub name: String,
    /// Raw command as stored (registry value data, shortcut target + arguments, task action).
    pub command: Option<String>,
    /// Executable resolved from the command (environment variables expanded).
    pub executable_path: Option<String>,
    pub arguments: Option<String>,
    /// From `StartupApproved` (registry/folder) or the task's enabled flag; `None` = not recorded.
    pub enabled: Option<bool>,
    /// Extra facts, e.g. task triggers.
    pub detail: Option<String>,
}

impl StartupEntry {
    /// Stable identity: source + location + entry name (case-insensitive).
    pub fn fingerprint(&self) -> String {
        format!(
            "{}|{}|{}",
            self.source.as_db_str(),
            self.location.to_lowercase(),
            self.name.to_lowercase()
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum Availability {
    /// Read successfully.
    Available,
    /// The location does not exist on this machine (normal, e.g. no RunOnce key).
    NotPresent,
    /// Windows denied access to this user.
    AccessDenied,
    /// Read failed for another reason (see detail).
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct SourceStatus {
    pub source: StartupSource,
    pub scope: ItemScope,
    pub location: String,
    pub availability: Availability,
    pub item_count: u32,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawStartupInventory {
    pub entries: Vec<StartupEntry>,
    pub sources: Vec<SourceStatus>,
}

/// A startup entry with its stored history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct StartupItem {
    pub fingerprint: String,
    #[serde(flatten)]
    #[ts(flatten)]
    pub entry: StartupEntry,
    /// First time PortLens saw it (the first inventory is a baseline, not "added").
    #[ts(type = "number")]
    pub first_seen_ms: i64,
    /// Added after the first inventory PortLens took.
    pub added_since_baseline: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum StartupChangeKind {
    Added,
    Removed,
    Modified,
}

impl StartupChangeKind {
    pub const fn as_db_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct StartupChange {
    pub kind: StartupChangeKind,
    pub fingerprint: String,
    pub source: StartupSource,
    pub scope: ItemScope,
    pub name: String,
    pub location: String,
    pub executable_path: Option<String>,
    /// Previous command for `modified`.
    pub previous_command: Option<String>,
    pub command: Option<String>,
    /// Detection time (startup configuration has no change timestamp).
    #[ts(type = "number")]
    pub detected_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct StartupInventory {
    #[ts(type = "number")]
    pub collected_at_ms: i64,
    pub items: Vec<StartupItem>,
    pub sources: Vec<SourceStatus>,
    /// Changes detected since PortLens started (newest first, bounded).
    pub recent_changes: Vec<StartupChange>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum DeviceKind {
    Camera,
    Microphone,
}

impl DeviceKind {
    pub const ALL: [Self; 2] = [Self::Camera, Self::Microphone];

    /// ConsentStore capability key name.
    pub const fn capability(self) -> &'static str {
        match self {
            Self::Camera => "webcam",
            Self::Microphone => "microphone",
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Camera => "camera",
            Self::Microphone => "microphone",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "camera" => Some(Self::Camera),
            "microphone" => Some(Self::Microphone),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum Consent {
    Allow,
    Deny,
    /// Value present but not one of the documented strings.
    Other,
}

impl Consent {
    pub fn parse(s: &str) -> Self {
        match s {
            "Allow" => Self::Allow,
            "Deny" => Self::Deny,
            _ => Self::Other,
        }
    }
}

/// Usage metadata Windows recorded for one app and one device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct DeviceAppUsage {
    pub device: DeviceKind,
    /// Package family name, or the executable path for desktop (non-packaged) apps.
    pub app_id: String,
    pub display_name: String,
    pub packaged: bool,
    pub consent: Option<Consent>,
    #[ts(type = "number | null")]
    pub last_start_ms: Option<i64>,
    #[ts(type = "number | null")]
    pub last_stop_ms: Option<i64>,
    /// Windows records a start without a stop while the device is in use.
    pub in_use: bool,
    /// Windows recorded a start without a stop, but the program is not running: the session
    /// ended without being reported (e.g. a crash). Not counted as in use.
    pub stale: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct DeviceStatus {
    pub device: DeviceKind,
    pub availability: Availability,
    /// Machine-wide setting (HKLM ConsentStore `Value`).
    pub system_consent: Option<Consent>,
    /// This user's setting (HKCU ConsentStore `Value`).
    pub user_consent: Option<Consent>,
    pub apps: Vec<DeviceAppUsage>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct DeviceSnapshot {
    #[ts(type = "number")]
    pub collected_at_ms: i64,
    pub devices: Vec<DeviceStatus>,
}

/// Marks "in use" sessions of programs that are not running as stale. `running_paths` are
/// the executable paths of running processes. Desktop apps match by path; Store apps by
/// their package folder (`WindowsApps\<Name>_..._<PublisherId>`).
pub fn reconcile_in_use(devices: &mut [DeviceStatus], running_paths: &[String]) {
    let lower: Vec<String> = running_paths.iter().map(|p| p.to_lowercase()).collect();
    for d in devices {
        for a in &mut d.apps {
            if !a.in_use {
                continue;
            }
            let id = a.app_id.to_lowercase();
            let running = if a.packaged {
                match id.rsplit_once('_') {
                    Some((name, publisher)) => lower.iter().any(|p| {
                        p.contains(&format!("{name}_")) && p.contains(&format!("__{publisher}"))
                    }),
                    None => lower.iter().any(|p| p.contains(&id)),
                }
            } else {
                lower.contains(&id)
            };
            if !running {
                a.in_use = false;
                a.stale = true;
            }
        }
    }
}

/// Splits a startup command into executable and arguments. `command` must already have
/// environment variables expanded. Handles quoted paths and unquoted paths with spaces
/// (`C:\Program Files\App\app.exe -x`, resolved at the first `.exe`/`.com`/`.bat`/`.cmd`).
pub fn split_command(command: &str) -> (Option<String>, Option<String>) {
    let cmd = command.trim();
    if cmd.is_empty() {
        return (None, None);
    }
    let rest_args = |rest: &str| {
        let r = rest.trim();
        (!r.is_empty()).then(|| r.to_string())
    };
    if let Some(stripped) = cmd.strip_prefix('"') {
        return match stripped.find('"') {
            Some(end) => (
                Some(stripped[..end].to_string()),
                rest_args(&stripped[end + 1..]),
            ),
            None => (Some(stripped.to_string()), None),
        };
    }
    let lower = cmd.to_ascii_lowercase();
    for ext in [".exe", ".com", ".bat", ".cmd"] {
        let mut from = 0;
        while let Some(pos) = lower[from..].find(ext) {
            let end = from + pos + ext.len();
            if end == cmd.len() || cmd.as_bytes()[end] == b' ' {
                return (Some(cmd[..end].to_string()), rest_args(&cmd[end..]));
            }
            from = end;
        }
    }
    match cmd.split_once(' ') {
        Some((exe, args)) => (Some(exe.to_string()), rest_args(args)),
        None => (Some(cmd.to_string()), None),
    }
}

/// `Microsoft.WindowsCamera_8wekyb3d8bbwe` -> `Microsoft.WindowsCamera`; a path -> its file name.
pub fn app_display_name(app_id: &str, packaged: bool) -> String {
    if packaged {
        return app_id
            .rsplit_once('_')
            .map_or(app_id, |(name, _)| name)
            .to_string();
    }
    app_id
        .rsplit(['\\', '/'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(app_id)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_quoted_and_unquoted_commands() {
        assert_eq!(
            split_command(r#""C:\Program Files\A\a.exe" --tray"#),
            (
                Some(r"C:\Program Files\A\a.exe".into()),
                Some("--tray".into())
            )
        );
        assert_eq!(
            split_command(r"C:\Program Files\A\a.exe /background"),
            (
                Some(r"C:\Program Files\A\a.exe".into()),
                Some("/background".into())
            )
        );
        assert_eq!(
            split_command(r"C:\Windows\system32\SecurityHealthSystray.exe"),
            (
                Some(r"C:\Windows\system32\SecurityHealthSystray.exe".into()),
                None
            )
        );
        assert_eq!(
            split_command("rundll32.exe shell32.dll,Control_RunDLL"),
            (
                Some("rundll32.exe".into()),
                Some("shell32.dll,Control_RunDLL".into())
            )
        );
        // ".exe" inside a folder name is not the end of the path.
        assert_eq!(
            split_command(r"C:\x.exed\run.exe -a").0.as_deref(),
            Some(r"C:\x.exed\run.exe")
        );
        assert_eq!(split_command("   "), (None, None));
        assert_eq!(
            split_command(r#""C:\unterminated"#).0.as_deref(),
            Some(r"C:\unterminated")
        );
    }

    #[test]
    fn display_names() {
        assert_eq!(
            app_display_name("Microsoft.WindowsCamera_8wekyb3d8bbwe", true),
            "Microsoft.WindowsCamera"
        );
        assert_eq!(
            app_display_name(r"C:\Program Files\Zoom\bin\Zoom.exe", false),
            "Zoom.exe"
        );
    }

    #[test]
    fn fingerprint_is_case_insensitive() {
        let e = |loc: &str, name: &str| StartupEntry {
            source: StartupSource::RegistryRun,
            scope: ItemScope::User,
            location: loc.into(),
            name: name.into(),
            command: None,
            executable_path: None,
            arguments: None,
            enabled: None,
            detail: None,
        };
        assert_eq!(
            e(r"HKCU\Run", "OneDrive").fingerprint(),
            e(r"hkcu\run", "onedrive").fingerprint()
        );
    }

    #[test]
    fn in_use_sessions_of_programs_not_running_are_stale() {
        let app = |id: &str, packaged: bool| DeviceAppUsage {
            device: DeviceKind::Camera,
            app_id: id.into(),
            display_name: id.into(),
            packaged,
            consent: None,
            last_start_ms: Some(1),
            last_stop_ms: None,
            in_use: true,
            stale: false,
        };
        let mut devices = vec![DeviceStatus {
            device: DeviceKind::Camera,
            availability: Availability::Available,
            system_consent: None,
            user_consent: None,
            apps: vec![
                app("C:/Apps/Live.exe", false),
                app("C:/Apps/Gone.exe", false),
                app("Microsoft.WindowsCamera_8wekyb3d8bbwe", true),
            ],
            detail: None,
        }];
        let running = vec![
            "c:/apps/live.exe".to_string(),
            "C:/Program Files/WindowsApps/Microsoft.WindowsCamera_2025.1.0.0_x64__8wekyb3d8bbwe/WindowsCamera.exe"
                .to_string(),
        ];
        reconcile_in_use(&mut devices, &running);
        let a = &devices[0].apps;
        assert!(a[0].in_use && !a[0].stale);
        assert!(!a[1].in_use && a[1].stale);
        assert!(a[2].in_use, "Store app matched by package folder");
    }
}
