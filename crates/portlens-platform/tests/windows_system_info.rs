//! Integration tests against the real Windows APIs of the machine running the tests.
//! They assert plausibility (not exact values), since hardware differs between machines.
#![cfg(windows)]

use portlens_core::system::{CpuArchitecture, cpu_percent_between};
use portlens_platform::system_info_provider;

#[test]
fn os_info_is_real_windows_10_or_11() {
    let os = system_info_provider().os_info().expect("os_info");
    assert_eq!(
        os.major_version, 10,
        "Windows 10 and 11 both report major version 10"
    );
    assert!(os.build_number >= 10_240);
    assert!(os.is_supported);
    assert!(os.product_name.starts_with("Windows"));
    assert_eq!(os.is_windows11, os.build_number >= 22_000);
    // Windows Server 2022/2025 (CI runners) share client build numbers but keep their own
    // product name, so only client installations must read "Windows 11".
    if os.is_windows11 && os.installation_type.as_deref() == Some("Client") {
        assert!(
            os.product_name.starts_with("Windows 11"),
            "{}",
            os.product_name
        );
    }
}

#[test]
fn hardware_and_memory_are_plausible() {
    let p = system_info_provider();
    let hw = p.hardware_info().expect("hardware_info");
    assert!(hw.logical_processors >= 1);
    assert_ne!(hw.architecture, CpuArchitecture::Unknown);
    assert!(hw.total_physical_memory_bytes > 512 * 1024 * 1024);

    let mem = p.memory_status().expect("memory_status");
    assert!(mem.available_bytes <= mem.total_bytes);
    assert!((0.0..=100.0).contains(&mem.used_percent));
}

#[test]
fn cpu_times_advance_and_yield_a_valid_percentage() {
    let p = system_info_provider();
    let a = p.cpu_times().expect("cpu_times");
    // Burn a little CPU so that time measurably passes on every core's clock.
    let start = std::time::Instant::now();
    let mut x: u64 = 0;
    while start.elapsed() < std::time::Duration::from_millis(200) {
        x = x.wrapping_mul(31).wrapping_add(7);
    }
    std::hint::black_box(x);
    let b = p.cpu_times().expect("cpu_times");
    assert!(b.kernel >= a.kernel && b.user >= a.user && b.idle >= a.idle);
    let pct = cpu_percent_between(a, b).expect("time elapsed between samples");
    assert!((0.0..=100.0).contains(&pct), "{pct}");
}

#[test]
fn uptime_and_privileges_are_reported() {
    let p = system_info_provider();
    assert!(p.uptime_ms().expect("uptime") > 0);
    // Tests normally run unelevated; either way the call must succeed.
    let privs = p.privileges().expect("privileges");
    let _ = privs.is_elevated;
}

#[test]
fn computer_name_is_non_empty_when_available() {
    if let Some(name) = system_info_provider()
        .computer_name()
        .expect("computer_name")
    {
        assert!(!name.is_empty());
        assert!(!name.contains('\0'));
    }
}
