//! Real ETW probe: providers are registered on every supported Windows; session access
//! depends on the user's rights and is only checked for consistency.
#![cfg(windows)]

use portlens_core::events::SessionAccess;

#[test]
fn kernel_process_provider_is_registered_and_access_is_reported() {
    let status = portlens_platform::etw_probe().probe().expect("probe");
    let kp = status
        .providers
        .iter()
        .find(|p| p.name == "Microsoft-Windows-Kernel-Process")
        .unwrap();
    assert!(kp.registered, "{status:?}");
    let elevated = portlens_platform::system_info_provider()
        .privileges()
        .unwrap()
        .is_elevated;
    if !elevated {
        assert_eq!(status.session_access, SessionAccess::Denied, "{status:?}");
        assert!(status.detail.is_some());
    }
    eprintln!("{status:?}");
}
