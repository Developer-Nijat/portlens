//! Integration tests against the real Windows startup locations and ConsentStore.
#![cfg(windows)]

use portlens_core::privacy::{Availability, DeviceKind, ItemScope, StartupSource};

#[test]
fn startup_inventory_reports_every_source() {
    let inv = portlens_platform::privacy_provider().startup_inventory();
    for source in [
        StartupSource::RegistryRun,
        StartupSource::RegistryRunOnce,
        StartupSource::StartupFolder,
        StartupSource::ScheduledTask,
    ] {
        assert!(
            inv.sources.iter().any(|s| s.source == source),
            "{source:?} has no status"
        );
    }
    // The user's Run key exists on every Windows installation.
    let hkcu_run = inv
        .sources
        .iter()
        .find(|s| s.source == StartupSource::RegistryRun && s.scope == ItemScope::User)
        .unwrap();
    assert_eq!(hkcu_run.availability, Availability::Available);
    // Counts match the entries.
    for s in &inv.sources {
        let n = inv
            .entries
            .iter()
            // Tasks carry their task folder as location; the source status covers them all.
            .filter(|e| {
                e.source == s.source
                    && (e.source == StartupSource::ScheduledTask || e.location == s.location)
            })
            .count();
        assert_eq!(n as u32, s.item_count, "{}", s.location);
    }
    let tasks = inv
        .sources
        .iter()
        .find(|s| s.source == StartupSource::ScheduledTask)
        .unwrap();
    assert_eq!(
        tasks.availability,
        Availability::Available,
        "{:?}",
        tasks.detail
    );
    for e in &inv.entries {
        assert!(!e.name.is_empty());
        if e.source == StartupSource::ScheduledTask {
            assert!(e.detail.as_deref().unwrap().starts_with("Runs at"));
        }
    }
    eprintln!(
        "startup: {} entries; {:?}",
        inv.entries.len(),
        inv.sources
            .iter()
            .map(|s| (s.location.clone(), s.availability, s.item_count))
            .collect::<Vec<_>>()
    );
}

#[test]
fn device_usage_reports_both_devices() {
    let devices = portlens_platform::privacy_provider().device_usage();
    assert_eq!(devices.len(), 2);
    for d in &devices {
        assert!(DeviceKind::ALL.contains(&d.device));
        for a in &d.apps {
            assert!(
                a.last_start_ms.is_some(),
                "only apps with usage data are listed"
            );
            if let (Some(s), Some(e)) = (a.last_start_ms, a.last_stop_ms) {
                // A stop older than the start means a new session is running.
                assert!(e > 0 && s > 0);
            }
        }
        eprintln!(
            "{:?}: {:?}, {} apps, user consent {:?}",
            d.device,
            d.availability,
            d.apps.len(),
            d.user_consent
        );
    }
}
