//! Platform adapters for PortLens.
//!
//! Every operating-system call is made here, behind the port traits defined in
//! `portlens_core::ports`. On non-Windows targets the crate still compiles and every
//! provider reports `PL-SYS-001` (unsupported environment) instead of fabricating data.

use std::sync::Arc;

use portlens_core::ports::{
    EtwProbe, FileIntelProvider, NetworkProvider, ProcessProvider, SystemInfoProvider,
};

#[cfg(windows)]
mod windows;

#[cfg(not(windows))]
mod unsupported;

/// Returns the system information provider for the current platform.
pub fn system_info_provider() -> Arc<dyn SystemInfoProvider> {
    #[cfg(windows)]
    {
        Arc::new(windows::system_info::WindowsSystemInfo::new())
    }
    #[cfg(not(windows))]
    {
        Arc::new(unsupported::UnsupportedSystemInfo)
    }
}

/// Returns the process provider for the current platform.
pub fn process_provider() -> Arc<dyn ProcessProvider> {
    #[cfg(windows)]
    {
        Arc::new(windows::process::WindowsProcesses::new())
    }
    #[cfg(not(windows))]
    {
        Arc::new(unsupported::UnsupportedProcesses)
    }
}

/// Returns the TCP/UDP table provider for the current platform.
pub fn network_provider() -> Arc<dyn NetworkProvider> {
    #[cfg(windows)]
    {
        Arc::new(windows::network::WindowsNetwork::new())
    }
    #[cfg(not(windows))]
    {
        Arc::new(unsupported::UnsupportedNetwork)
    }
}

/// Returns the executable hash/signature provider for the current platform.
pub fn file_intel_provider() -> Arc<dyn FileIntelProvider> {
    #[cfg(windows)]
    {
        Arc::new(windows::file_intel::WindowsFileIntel::new())
    }
    #[cfg(not(windows))]
    {
        Arc::new(unsupported::UnsupportedFileIntel)
    }
}

/// Returns the ETW availability probe for the current platform.
pub fn etw_probe() -> Arc<dyn EtwProbe> {
    #[cfg(windows)]
    {
        Arc::new(windows::etw::WindowsEtw::new())
    }
    #[cfg(not(windows))]
    {
        Arc::new(unsupported::UnsupportedEtw)
    }
}

/// Returns the startup and camera/microphone metadata reader for the current platform.
pub fn privacy_provider() -> Arc<dyn portlens_core::ports::PrivacyProvider> {
    #[cfg(windows)]
    {
        Arc::new(windows::privacy::WindowsPrivacy::new())
    }
    #[cfg(not(windows))]
    {
        Arc::new(unsupported::UnsupportedPrivacy)
    }
}

/// Returns the Windows Defender Firewall adapter for the current platform.
pub fn firewall_provider() -> Arc<dyn portlens_core::ports::FirewallProvider> {
    #[cfg(windows)]
    {
        Arc::new(windows::firewall::WindowsFirewall::new())
    }
    #[cfg(not(windows))]
    {
        Arc::new(unsupported::UnsupportedFirewall)
    }
}

/// The signed-in user's Downloads folder (`FOLDERID_Downloads`), if Windows reports one.
pub fn downloads_folder() -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    {
        windows::startup::known_folder(&::windows::Win32::UI::Shell::FOLDERID_Downloads)
            .map(std::path::PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// File name of the elevated firewall helper, expected next to the app executable.
pub const FIREWALL_HELPER_EXE: &str = "portlens-fw-helper.exe";

/// Performs one firewall operation in the current process. Only the elevated helper calls
/// this; it refuses anything but PortLens rules.
pub fn firewall_apply(
    op: &portlens_core::firewall::HelperOp,
) -> portlens_core::firewall::HelperOutcome {
    #[cfg(windows)]
    {
        windows::firewall::apply(op)
    }
    #[cfg(not(windows))]
    {
        let _ = op;
        portlens_core::firewall::HelperOutcome::Failed
    }
}
