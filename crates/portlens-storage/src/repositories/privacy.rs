//! Startup items, startup change events and camera/microphone sessions.

use portlens_core::privacy::{
    DeviceStatus, ItemScope, StartupChange, StartupChangeKind, StartupEntry, StartupItem,
    StartupSource,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::error::StorageResult;

fn scope_parse(s: &str) -> ItemScope {
    if s == "machine" {
        ItemScope::Machine
    } else {
        ItemScope::User
    }
}

/// Stores the current inventory and the detected changes in one transaction.
/// - every current item is upserted (present, last seen now),
/// - removed items are marked `is_present = 0` with `removed_at`,
/// - one `startup_events` row per change.
pub fn record_startup(
    conn: &mut Connection,
    items: &[StartupItem],
    changes: &[StartupChange],
    now_ms: i64,
) -> StorageResult<()> {
    let tx = conn.transaction()?;
    {
        let mut upsert = tx.prepare(
            "INSERT INTO startup_items
                 (fingerprint, source, location, scope, name, executable_path, arguments, command,
                  enabled, detail, added_since_baseline, first_seen, last_seen, removed_at, is_present)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, NULL, 1)
             ON CONFLICT(fingerprint) DO UPDATE SET
                 location = excluded.location, name = excluded.name,
                 executable_path = excluded.executable_path, arguments = excluded.arguments,
                 command = excluded.command, enabled = excluded.enabled, detail = excluded.detail,
                 added_since_baseline = excluded.added_since_baseline,
                 last_seen = excluded.last_seen, removed_at = NULL, is_present = 1",
        )?;
        for i in items {
            let e = &i.entry;
            upsert.execute(params![
                i.fingerprint,
                e.source.as_db_str(),
                e.location,
                e.scope.as_str(),
                e.name,
                e.executable_path,
                e.arguments,
                e.command,
                e.enabled,
                e.detail,
                i.added_since_baseline,
                i.first_seen_ms,
                now_ms,
            ])?;
        }
        let mut remove = tx.prepare(
            "UPDATE startup_items SET is_present = 0, removed_at = ?2
              WHERE fingerprint = ?1 AND is_present = 1",
        )?;
        let mut event = tx.prepare(
            "INSERT INTO startup_events
                 (startup_item_id, event_type, source, scope, location, name, executable_path,
                  command, previous_command, occurred_at)
             VALUES ((SELECT id FROM startup_items WHERE fingerprint = ?1),
                     ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )?;
        for c in changes {
            if c.kind == StartupChangeKind::Removed {
                remove.execute(params![c.fingerprint, c.detected_at_ms])?;
            }
            event.execute(params![
                c.fingerprint,
                c.kind.as_db_str(),
                c.source.as_db_str(),
                c.scope.as_str(),
                c.location,
                c.name,
                c.executable_path,
                c.command,
                c.previous_command,
                c.detected_at_ms,
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

/// Items present at the end of the last inventory (seeds the engine at start-up).
pub fn load_present(conn: &Connection) -> StorageResult<Vec<StartupItem>> {
    let mut stmt = conn.prepare(
        "SELECT fingerprint, source, scope, location, name, command, executable_path, arguments,
                enabled, detail, first_seen, added_since_baseline
           FROM startup_items WHERE is_present = 1",
    )?;
    let rows = stmt.query_map([], |r| {
        let source: String = r.get(1)?;
        let scope: String = r.get(2)?;
        Ok((
            StartupSource::from_db_str(&source),
            StartupItem {
                fingerprint: r.get(0)?,
                entry: StartupEntry {
                    source: StartupSource::RegistryRun,
                    scope: scope_parse(&scope),
                    location: r.get(3)?,
                    name: r.get(4)?,
                    command: r.get(5)?,
                    executable_path: r.get(6)?,
                    arguments: r.get(7)?,
                    enabled: r.get(8)?,
                    detail: r.get(9)?,
                },
                first_seen_ms: r.get(10)?,
                added_since_baseline: r.get(11)?,
            },
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (source, mut item) = row?;
        // Rows with an unknown source (written by a newer version) are not seeded.
        let Some(source) = source else { continue };
        item.entry.source = source;
        out.push(item);
    }
    Ok(out)
}

/// Records the sessions Windows currently reports. A session is identified by device, app
/// and start time; its stop time is filled in when Windows records it.
/// Stores new camera/microphone sessions. Sessions that started before `since_ms` (the
/// retention cutoff) are skipped: Windows keeps old sessions for a long time, and storing
/// them only for retention to delete them again would churn the database on every start.
pub fn record_device_usage(
    conn: &mut Connection,
    devices: &[DeviceStatus],
    since_ms: i64,
) -> StorageResult<usize> {
    let tx = conn.transaction()?;
    let mut new_sessions = 0;
    {
        let mut find = tx.prepare(
            "SELECT stopped_at FROM device_usage WHERE device = ?1 AND app_id = ?2 AND started_at = ?3",
        )?;
        let mut insert = tx.prepare(
            "INSERT INTO device_usage (device, app_id, display_name, packaged, started_at, stopped_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        let mut stop = tx.prepare(
            "UPDATE device_usage SET stopped_at = ?4
              WHERE device = ?1 AND app_id = ?2 AND started_at = ?3 AND stopped_at IS NULL",
        )?;
        for d in devices {
            for a in &d.apps {
                let Some(start) = a.last_start_ms.filter(|s| *s >= since_ms) else {
                    continue;
                };
                // A stop older than the start belongs to the previous session.
                let stopped = a.last_stop_ms.filter(|s| *s >= start);
                let existing: Option<Option<i64>> = find
                    .query_row(params![d.device.as_str(), a.app_id, start], |r| r.get(0))
                    .optional()?;
                match existing {
                    None => {
                        insert.execute(params![
                            d.device.as_str(),
                            a.app_id,
                            a.display_name,
                            a.packaged,
                            start,
                            stopped
                        ])?;
                        new_sessions += 1;
                    }
                    Some(None) if stopped.is_some() => {
                        stop.execute(params![d.device.as_str(), a.app_id, start, stopped])?;
                    }
                    Some(_) => {}
                }
            }
        }
    }
    tx.commit()?;
    Ok(new_sessions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;
    use portlens_core::privacy::{Availability, DeviceAppUsage, DeviceKind};

    fn item(name: &str, cmd: &str, at: i64) -> StartupItem {
        let entry = StartupEntry {
            source: StartupSource::RegistryRun,
            scope: ItemScope::User,
            location: "HKCU Run".into(),
            name: name.into(),
            command: Some(cmd.into()),
            executable_path: Some(cmd.into()),
            arguments: None,
            enabled: Some(true),
            detail: None,
        };
        StartupItem {
            fingerprint: entry.fingerprint(),
            entry,
            first_seen_ms: at,
            added_since_baseline: false,
        }
    }

    fn change(kind: StartupChangeKind, i: &StartupItem, at: i64) -> StartupChange {
        StartupChange {
            kind,
            fingerprint: i.fingerprint.clone(),
            source: i.entry.source,
            scope: i.entry.scope,
            name: i.entry.name.clone(),
            location: i.entry.location.clone(),
            executable_path: i.entry.executable_path.clone(),
            previous_command: None,
            command: i.entry.command.clone(),
            detected_at_ms: at,
        }
    }

    #[test]
    fn startup_round_trip_and_removal() {
        let db = Database::open_in_memory().unwrap();
        let a = item("A", "a.exe", 1);
        let b = item("B", "b.exe", 1);
        db.with_conn(|c| record_startup(c, &[a.clone(), b.clone()], &[], 1))
            .unwrap();
        db.with_conn(|c| {
            record_startup(
                c,
                std::slice::from_ref(&a),
                &[change(StartupChangeKind::Removed, &b, 2)],
                2,
            )
        })
        .unwrap();
        let present = db.with_conn(|c| load_present(c)).unwrap();
        assert_eq!(present.len(), 1);
        assert_eq!(present[0], a);
        let events: i64 = db
            .with_conn(|c| {
                Ok(c.query_row(
                    "SELECT COUNT(*) FROM startup_events WHERE event_type = 'removed' AND startup_item_id IS NOT NULL",
                    [],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        assert_eq!(events, 1);
        // Re-added: same row becomes present again.
        db.with_conn(|c| record_startup(c, &[a.clone(), b.clone()], &[], 3))
            .unwrap();
        assert_eq!(db.with_conn(|c| load_present(c)).unwrap().len(), 2);
    }

    #[test]
    fn device_sessions_are_recorded_once_and_closed() {
        let db = Database::open_in_memory().unwrap();
        let status = |stop: Option<i64>| DeviceStatus {
            device: DeviceKind::Camera,
            availability: Availability::Available,
            system_consent: None,
            user_consent: None,
            apps: vec![DeviceAppUsage {
                device: DeviceKind::Camera,
                app_id: "Zoom".into(),
                display_name: "Zoom".into(),
                packaged: true,
                consent: None,
                last_start_ms: Some(100),
                last_stop_ms: stop,
                in_use: stop.is_none(),
                stale: false,
            }],
            detail: None,
        };
        assert_eq!(
            db.with_conn(|c| record_device_usage(c, &[status(None)], 0))
                .unwrap(),
            1
        );
        assert_eq!(
            db.with_conn(|c| record_device_usage(c, &[status(None)], 0))
                .unwrap(),
            0
        );
        db.with_conn(|c| record_device_usage(c, &[status(Some(160))], 0))
            .unwrap();
        let stopped: Option<i64> = db
            .with_conn(
                |c| Ok(c.query_row("SELECT stopped_at FROM device_usage", [], |r| r.get(0))?),
            )
            .unwrap();
        assert_eq!(stopped, Some(160));
        // A stop older than the start is not this session's stop.
        let db2 = Database::open_in_memory().unwrap();
        db2.with_conn(|c| record_device_usage(c, &[status(Some(50))], 0))
            .unwrap();
        let s2: Option<i64> = db2
            .with_conn(
                |c| Ok(c.query_row("SELECT stopped_at FROM device_usage", [], |r| r.get(0))?),
            )
            .unwrap();
        assert_eq!(s2, None);
        // Sessions older than the retention cutoff are not stored at all.
        let db3 = Database::open_in_memory().unwrap();
        assert_eq!(
            db3.with_conn(|c| record_device_usage(c, &[status(None)], 101))
                .unwrap(),
            0
        );
    }
}
