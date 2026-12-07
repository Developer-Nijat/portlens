//! Camera and microphone usage metadata from the `CapabilityAccessManager\ConsentStore`
//! registry keys that Windows maintains for its privacy settings page.
//!
//! What this can and cannot show:
//! - Windows writes `LastUsedTimeStart`/`LastUsedTimeStop` (FILETIME) per app that used the
//!   device through the capability access manager. A start without a stop means "in use".
//! - Only the last session per app is kept, and apps that open the device another way are
//!   not recorded. This is best-effort metadata, not real-time monitoring (PRD 6.5).

use portlens_core::ports::PrivacyProvider;
use portlens_core::privacy::{
    Availability, Consent, DeviceAppUsage, DeviceKind, DeviceStatus, RawStartupInventory,
    app_display_name,
};
use portlens_core::time::filetime_to_unix_ms;
use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

use super::regkey::{OpenError, RegKey, View};

const CONSENT_STORE: &str =
    r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

pub struct WindowsPrivacy;

impl WindowsPrivacy {
    pub fn new() -> Self {
        Self
    }
}

fn consent_of(key: &RegKey) -> Option<Consent> {
    key.value("Value")
        .and_then(|v| v.as_string().map(Consent::parse))
}

fn usage(key: &RegKey, device: DeviceKind, app_id: String, packaged: bool) -> DeviceAppUsage {
    let time = |name: &str| {
        key.value(name)
            .and_then(|v| v.as_qword())
            .filter(|&t| t > 0)
            .and_then(filetime_to_unix_ms)
    };
    let last_start_ms = time("LastUsedTimeStart");
    let last_stop_ms = time("LastUsedTimeStop");
    DeviceAppUsage {
        device,
        display_name: app_display_name(&app_id, packaged),
        app_id,
        packaged,
        consent: consent_of(key),
        last_start_ms,
        last_stop_ms,
        // In use: a start with no stop, or a stop older than the latest start.
        stale: false,
        in_use: match (last_start_ms, last_stop_ms) {
            (Some(_), None) => true,
            (Some(s), Some(e)) => e < s,
            _ => false,
        },
    }
}

fn device_status(device: DeviceKind) -> DeviceStatus {
    let path = format!(r"{CONSENT_STORE}\{}", device.capability());
    let system_consent = RegKey::open(HKEY_LOCAL_MACHINE, &path, View::Wow64_64)
        .ok()
        .and_then(|k| consent_of(&k));
    let user = match RegKey::open(HKEY_CURRENT_USER, &path, View::Default) {
        Ok(k) => k,
        Err(e) => {
            let (availability, detail) = match e {
                OpenError::NotFound => (
                    Availability::NotPresent,
                    "Windows has not recorded any use of this device for this user".to_string(),
                ),
                OpenError::AccessDenied => (
                    Availability::AccessDenied,
                    "RegOpenKeyExW: access denied".to_string(),
                ),
                OpenError::Failed(code) => (
                    Availability::Failed,
                    format!("RegOpenKeyExW: Win32 error {code}"),
                ),
            };
            return DeviceStatus {
                device,
                availability,
                system_consent,
                user_consent: None,
                apps: Vec::new(),
                detail: Some(detail),
            };
        }
    };
    let mut apps = Vec::new();
    for name in user.subkey_names() {
        let Ok(sub) = user.subkey(&name) else {
            continue;
        };
        if name.eq_ignore_ascii_case("NonPackaged") {
            // Desktop apps: one subkey per executable, `\` stored as `#`.
            for exe in sub.subkey_names() {
                if let Ok(k) = sub.subkey(&exe) {
                    apps.push(usage(&k, device, exe.replace('#', "\\"), false));
                }
            }
        } else {
            apps.push(usage(&sub, device, name, true));
        }
    }
    // Apps that never used the device only carry a consent value; keep apps with usage data.
    apps.retain(|a| a.last_start_ms.is_some());
    apps.sort_by(|a, b| {
        b.in_use
            .cmp(&a.in_use)
            .then(b.last_start_ms.cmp(&a.last_start_ms))
    });
    DeviceStatus {
        device,
        availability: Availability::Available,
        system_consent,
        user_consent: consent_of(&user),
        apps,
        detail: None,
    }
}

impl PrivacyProvider for WindowsPrivacy {
    fn startup_inventory(&self) -> RawStartupInventory {
        super::startup::inventory()
    }

    fn device_usage(&self) -> Vec<DeviceStatus> {
        DeviceKind::ALL.into_iter().map(device_status).collect()
    }
}
