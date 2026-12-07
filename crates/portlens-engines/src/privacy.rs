//! Privacy engine: startup inventory with change detection, and camera/microphone usage.
//!
//! - The engine is seeded with the startup items stored by the previous run, so items added,
//!   removed or changed while PortLens was not running are reported on the first scan. With
//!   no stored state the first scan is a silent baseline.
//! - An item is reported removed only when its source was read successfully this time: a
//!   source that failed or was denied never makes its items look deleted.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use portlens_core::ports::PrivacyProvider;
use portlens_core::privacy::{
    Availability, DeviceSnapshot, SourceStatus, StartupChange, StartupChangeKind, StartupEntry,
    StartupInventory, StartupItem, StartupSource, reconcile_in_use,
};

pub const RECENT_CHANGES_LIMIT: usize = 200;

pub struct PrivacyEngine {
    provider: Arc<dyn PrivacyProvider>,
    state: Mutex<State>,
    latest_startup: RwLock<Option<Arc<StartupInventory>>>,
    latest_devices: RwLock<Option<Arc<DeviceSnapshot>>>,
}

#[derive(Default)]
struct State {
    known: HashMap<String, StartupItem>,
    /// True once a baseline exists (seeded from storage or after the first scan).
    has_baseline: bool,
    recent: VecDeque<StartupChange>,
}

#[derive(Debug, Clone)]
pub struct StartupRefresh {
    pub inventory: Arc<StartupInventory>,
    /// Changes detected by this scan (to persist).
    pub changes: Vec<StartupChange>,
    pub is_baseline: bool,
}

/// True when the item's source location was read successfully in this scan.
fn covered(sources: &[SourceStatus], e: &StartupEntry) -> bool {
    sources.iter().any(|s| {
        s.availability == Availability::Available
            && s.source == e.source
            // Tasks carry their task folder as location; one status covers them all.
            && (e.source == StartupSource::ScheduledTask
                || s.location.eq_ignore_ascii_case(&e.location))
    })
}

fn change(
    kind: StartupChangeKind,
    e: &StartupEntry,
    previous: Option<String>,
    now: i64,
) -> StartupChange {
    StartupChange {
        kind,
        fingerprint: e.fingerprint(),
        source: e.source,
        scope: e.scope,
        name: e.name.clone(),
        location: e.location.clone(),
        executable_path: e.executable_path.clone(),
        previous_command: previous,
        command: e.command.clone(),
        detected_at_ms: now,
    }
}

impl PrivacyEngine {
    pub fn new(provider: Arc<dyn PrivacyProvider>) -> Self {
        Self {
            provider,
            state: Mutex::new(State::default()),
            latest_startup: RwLock::new(None),
            latest_devices: RwLock::new(None),
        }
    }

    /// Loads the items present at the end of the previous run. An empty list leaves the
    /// first scan as the baseline.
    pub fn seed(&self, items: Vec<StartupItem>) {
        if items.is_empty() {
            return;
        }
        let mut st = self.state.lock();
        for i in items {
            st.known.insert(i.fingerprint.clone(), i);
        }
        st.has_baseline = true;
    }

    pub fn latest_startup(&self) -> Option<Arc<StartupInventory>> {
        self.latest_startup.read().clone()
    }

    pub fn latest_devices(&self) -> Option<Arc<DeviceSnapshot>> {
        self.latest_devices.read().clone()
    }

    pub fn refresh_startup(&self, now_ms: i64) -> StartupRefresh {
        let raw = self.provider.startup_inventory();
        let mut st = self.state.lock();
        let is_baseline = !st.has_baseline;
        let mut changes = Vec::new();
        let mut next: HashMap<String, StartupItem> = HashMap::new();

        for e in raw.entries {
            let fp = e.fingerprint();
            if next.contains_key(&fp) {
                continue; // same name twice in one location: keep the first
            }
            let item = match st.known.get(&fp) {
                Some(old) => {
                    if !is_baseline && old.entry.command != e.command {
                        changes.push(change(
                            StartupChangeKind::Modified,
                            &e,
                            old.entry.command.clone(),
                            now_ms,
                        ));
                    }
                    StartupItem {
                        fingerprint: fp.clone(),
                        entry: e,
                        first_seen_ms: old.first_seen_ms,
                        added_since_baseline: old.added_since_baseline,
                    }
                }
                None => {
                    if !is_baseline {
                        changes.push(change(StartupChangeKind::Added, &e, None, now_ms));
                    }
                    StartupItem {
                        fingerprint: fp.clone(),
                        entry: e,
                        first_seen_ms: now_ms,
                        added_since_baseline: !is_baseline,
                    }
                }
            };
            next.insert(fp, item);
        }

        for (fp, old) in &st.known {
            if next.contains_key(fp) {
                continue;
            }
            if covered(&raw.sources, &old.entry) {
                changes.push(change(StartupChangeKind::Removed, &old.entry, None, now_ms));
            } else {
                // Source unreadable this time: keep the item as last seen.
                next.insert(fp.clone(), old.clone());
            }
        }

        st.known = next;
        st.has_baseline = true;
        for c in &changes {
            st.recent.push_front(c.clone());
        }
        st.recent.truncate(RECENT_CHANGES_LIMIT);

        let mut items: Vec<StartupItem> = st.known.values().cloned().collect();
        items.sort_by(|a, b| {
            (a.entry.source.as_db_str(), a.entry.name.to_lowercase())
                .cmp(&(b.entry.source.as_db_str(), b.entry.name.to_lowercase()))
        });
        let inventory = Arc::new(StartupInventory {
            collected_at_ms: now_ms,
            items,
            sources: raw.sources,
            recent_changes: st.recent.iter().cloned().collect(),
        });
        *self.latest_startup.write() = Some(inventory.clone());
        StartupRefresh {
            inventory,
            changes,
            is_baseline,
        }
    }

    /// Reads camera/microphone metadata. With `running_paths` (executables of running
    /// processes), sessions of programs that are no longer running are marked stale.
    pub fn refresh_devices(
        &self,
        now_ms: i64,
        running_paths: Option<&[String]>,
    ) -> Arc<DeviceSnapshot> {
        let mut devices = self.provider.device_usage();
        if let Some(paths) = running_paths {
            reconcile_in_use(&mut devices, paths);
        }
        let snap = Arc::new(DeviceSnapshot {
            collected_at_ms: now_ms,
            devices,
        });
        *self.latest_devices.write() = Some(snap.clone());
        snap
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{FakePrivacy, startup_entry};

    fn engine() -> (Arc<FakePrivacy>, PrivacyEngine) {
        let p = Arc::new(FakePrivacy::default());
        (p.clone(), PrivacyEngine::new(p))
    }

    #[test]
    fn first_scan_is_a_baseline_then_changes_are_reported() {
        let (p, e) = engine();
        p.set(vec![
            startup_entry("A", "a.exe"),
            startup_entry("B", "b.exe"),
        ]);
        let r = e.refresh_startup(1);
        assert!(r.is_baseline);
        assert!(r.changes.is_empty());
        assert_eq!(r.inventory.items.len(), 2);
        assert!(r.inventory.items.iter().all(|i| !i.added_since_baseline));

        p.set(vec![
            startup_entry("A", "a2.exe"),
            startup_entry("C", "c.exe"),
        ]);
        let r = e.refresh_startup(2);
        let kinds: Vec<_> = r.changes.iter().map(|c| (c.kind, c.name.clone())).collect();
        assert!(kinds.contains(&(StartupChangeKind::Modified, "A".into())));
        assert!(kinds.contains(&(StartupChangeKind::Added, "C".into())));
        assert!(kinds.contains(&(StartupChangeKind::Removed, "B".into())));
        let modified = r
            .changes
            .iter()
            .find(|c| c.kind == StartupChangeKind::Modified)
            .unwrap();
        assert_eq!(modified.previous_command.as_deref(), Some("\"a.exe\""));
        let c = r
            .inventory
            .items
            .iter()
            .find(|i| i.entry.name == "C")
            .unwrap();
        assert!(c.added_since_baseline);
        assert_eq!(c.first_seen_ms, 2);
        assert_eq!(r.inventory.recent_changes.len(), 3);
    }

    #[test]
    fn seeded_state_reports_changes_made_while_not_running() {
        let (p, e) = engine();
        let old = startup_entry("Old", "old.exe");
        e.seed(vec![StartupItem {
            fingerprint: old.fingerprint(),
            entry: old,
            first_seen_ms: 1,
            added_since_baseline: false,
        }]);
        p.set(vec![startup_entry("New", "new.exe")]);
        let r = e.refresh_startup(5);
        assert!(!r.is_baseline);
        assert_eq!(r.changes.len(), 2);
    }

    #[test]
    fn unreadable_sources_never_look_like_removals() {
        let (p, e) = engine();
        p.set(vec![startup_entry("A", "a.exe")]);
        e.refresh_startup(1);
        p.fail_sources();
        let r = e.refresh_startup(2);
        assert!(r.changes.is_empty(), "{:?}", r.changes);
        assert_eq!(r.inventory.items.len(), 1, "kept as last seen");
    }

    #[test]
    fn devices_are_snapshotted() {
        let (_, e) = engine();
        assert!(e.latest_devices().is_none());
        let s = e.refresh_devices(9, None);
        assert_eq!(s.collected_at_ms, 9);
        assert!(e.latest_devices().is_some());
    }
}
