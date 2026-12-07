//! `processes` and `process_events` repository.
//!
//! Only processes whose creation time is known are stored in `processes` (identity is
//! `(pid, created_at)`). Lifecycle events are stored for every process; events of
//! processes without a known creation time have `process_id = NULL`.
//! Command lines are never stored here.

use std::collections::HashSet;

use portlens_core::process::{LifecycleKind, ProcessLifecycleEvent, RawProcess};
use rusqlite::{Connection, Transaction, params};
use serde_json::json;

use crate::error::StorageResult;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct BaselineReport {
    pub upserted: usize,
    /// Rows that were running when PortLens last stopped but are gone now.
    pub marked_exited: usize,
}

fn upsert(tx: &Transaction<'_>, p: &RawProcess, now_ms: i64) -> StorageResult<bool> {
    let Some(created_at) = p.created_at_ms else {
        return Ok(false);
    };
    tx.execute(
        "INSERT INTO processes (pid, created_at, parent_pid, name, executable_path, status, first_seen, last_seen)
         VALUES (?1, ?2, ?3, ?4, ?5, 'running', ?6, ?6)
         ON CONFLICT(pid, created_at) DO UPDATE SET
             last_seen = excluded.last_seen,
             executable_path = COALESCE(excluded.executable_path, processes.executable_path),
             status = 'running',
             exited_at = NULL",
        params![
            p.pid,
            created_at,
            p.parent_pid,
            p.name,
            p.executable_path,
            now_ms
        ],
    )?;
    Ok(true)
}

/// Stores the first snapshot after start-up and closes rows of processes that exited
/// while PortLens was not running. Their `exited_at` stays NULL: the exit time is unknown.
pub fn record_baseline(
    conn: &mut Connection,
    current: &[RawProcess],
    now_ms: i64,
) -> StorageResult<BaselineReport> {
    let tx = conn.transaction()?;
    let mut report = BaselineReport::default();
    for p in current {
        if upsert(&tx, p, now_ms)? {
            report.upserted += 1;
        }
    }
    let live: HashSet<(u32, i64)> = current
        .iter()
        .filter_map(|p| p.created_at_ms.map(|c| (p.pid, c)))
        .collect();
    let stale: Vec<i64> = {
        let mut stmt =
            tx.prepare("SELECT id, pid, created_at FROM processes WHERE status != 'exited'")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, u32>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, pid, created) = row?;
            if !live.contains(&(pid, created)) {
                out.push(id);
            }
        }
        out
    };
    for id in &stale {
        tx.execute("UPDATE processes SET status = 'exited' WHERE id = ?1", [id])?;
    }
    report.marked_exited = stale.len();
    tx.commit()?;
    Ok(report)
}

/// Persists the starts/exits of one refresh in a single transaction.
/// Returns the number of new `process_events` rows (duplicates are ignored).
pub fn record_changes(
    conn: &mut Connection,
    started: &[RawProcess],
    events: &[ProcessLifecycleEvent],
    now_ms: i64,
) -> StorageResult<usize> {
    if started.is_empty() && events.is_empty() {
        return Ok(0);
    }
    let tx = conn.transaction()?;
    for p in started {
        upsert(&tx, p, now_ms)?;
        attach_network_owner(&tx, p)?;
    }
    let mut inserted = 0;
    {
        let mut exit = tx.prepare(
            "UPDATE processes SET status = 'exited', exited_at = ?3, last_seen = ?3
             WHERE pid = ?1 AND created_at = ?2 AND exited_at IS NULL",
        )?;
        let mut insert = tx.prepare(
            "INSERT OR IGNORE INTO process_events
                 (process_id, pid, process_created_at, event_type, source, details_json, dedup_key, occurred_at)
             VALUES ((SELECT id FROM processes WHERE pid = ?1 AND created_at = ?2),
                     ?1, ?2, ?3, 'snapshot', ?4, ?5, ?6)",
        )?;
        for e in events {
            if e.kind == LifecycleKind::Exited
                && let Some(created) = e.process_created_at_ms
            {
                exit.execute(params![e.pid, created, e.occurred_at_ms])?;
            }
            let details = json!({
                "name": e.name,
                "executablePath": e.executable_path,
                "parentPid": e.parent_pid,
                "approximateTime": e.approximate_time,
            });
            inserted += insert.execute(params![
                e.pid,
                e.process_created_at_ms,
                e.kind_str(),
                details.to_string(),
                e.dedup_key(),
                e.occurred_at_ms
            ])?;
        }
    }
    tx.commit()?;
    Ok(inserted)
}

/// A process can open a socket before the process snapshot that first lists it, so the
/// network history stored it without an owner. Once the process is recorded, attach it to
/// those rows (same PID, seen at or after the process' creation).
fn attach_network_owner(tx: &rusqlite::Transaction<'_>, p: &RawProcess) -> StorageResult<()> {
    let Some(created) = p.created_at_ms else {
        return Ok(());
    };
    let id = "(SELECT id FROM processes WHERE pid = ?1 AND created_at = ?2)";
    tx.execute(
        &format!(
            "UPDATE connections SET process_id = {id}, process_name = COALESCE(process_name, ?3)
              WHERE pid = ?1 AND process_id IS NULL AND first_seen >= ?2"
        ),
        params![p.pid, created, p.name],
    )?;
    tx.execute(
        &format!(
            "UPDATE process_events SET process_id = {id}, process_created_at = ?2,
                    details_json = json_set(details_json, '$.processName',
                        COALESCE(json_extract(details_json, '$.processName'), ?3))
              WHERE pid = ?1 AND process_id IS NULL AND occurred_at >= ?2
                AND event_type IN ('listening_opened', 'listening_closed')"
        ),
        params![p.pid, created, p.name],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;
    use portlens_core::process::ProcessStatus;

    fn raw(pid: u32, created: Option<i64>) -> RawProcess {
        RawProcess {
            pid,
            parent_pid: 4,
            name: format!("p{pid}.exe"),
            status: ProcessStatus::Running,
            created_at_ms: created,
            executable_path: Some(format!(r"C:\p{pid}.exe")),
            cpu_time_100ns: None,
            working_set_bytes: None,
            private_bytes: None,
            thread_count: 1,
            handle_count: None,
            session_id: None,
        }
    }

    fn event(kind: LifecycleKind, p: &RawProcess, at: i64) -> ProcessLifecycleEvent {
        ProcessLifecycleEvent {
            kind,
            uid: match p.created_at_ms {
                Some(c) => format!("{}-{c}", p.pid),
                None => format!("{}-x-{}", p.pid, p.name.to_lowercase()),
            },
            pid: p.pid,
            parent_pid: p.parent_pid,
            name: p.name.clone(),
            executable_path: p.executable_path.clone(),
            process_created_at_ms: p.created_at_ms,
            occurred_at_ms: at,
            approximate_time: kind == LifecycleKind::Exited,
        }
    }

    fn scalar(db: &Database, sql: &str) -> i64 {
        db.with_conn(|c| Ok(c.query_row(sql, [], |r| r.get(0))?))
            .unwrap()
    }

    #[test]
    fn baseline_stores_only_identified_processes() {
        let db = Database::open_in_memory().unwrap();
        let r = db
            .with_conn(|c| {
                record_baseline(c, &[raw(4, Some(1)), raw(0, None), raw(8, Some(2))], 10)
            })
            .unwrap();
        assert_eq!(
            r,
            BaselineReport {
                upserted: 2,
                marked_exited: 0
            }
        );
        assert_eq!(scalar(&db, "SELECT COUNT(*) FROM processes"), 2);
    }

    #[test]
    fn baseline_closes_processes_that_exited_while_not_running() {
        let db = Database::open_in_memory().unwrap();
        db.with_conn(|c| record_baseline(c, &[raw(10, Some(1)), raw(20, Some(2))], 10))
            .unwrap();
        // Next start-up: PID 20 is gone, PID 10 still runs.
        let r = db
            .with_conn(|c| record_baseline(c, &[raw(10, Some(1))], 99))
            .unwrap();
        assert_eq!(r.marked_exited, 1);
        assert_eq!(
            scalar(
                &db,
                "SELECT COUNT(*) FROM processes WHERE status = 'exited' AND exited_at IS NULL AND pid = 20"
            ),
            1,
            "exit time is unknown, so it is not invented"
        );
        assert_eq!(
            scalar(&db, "SELECT last_seen FROM processes WHERE pid = 10"),
            99
        );
    }

    #[test]
    fn lifecycle_changes_are_persisted_and_deduplicated() {
        let db = Database::open_in_memory().unwrap();
        let a = raw(100, Some(50));
        let started = vec![a.clone()];
        let events = vec![event(LifecycleKind::Started, &a, 50)];
        assert_eq!(
            db.with_conn(|c| record_changes(c, &started, &events, 60))
                .unwrap(),
            1
        );
        // Same observation again (e.g. from another source): ignored.
        assert_eq!(
            db.with_conn(|c| record_changes(c, &started, &events, 61))
                .unwrap(),
            0
        );

        let exit = vec![event(LifecycleKind::Exited, &a, 200)];
        assert_eq!(
            db.with_conn(|c| record_changes(c, &[], &exit, 200))
                .unwrap(),
            1
        );
        assert_eq!(
            scalar(&db, "SELECT exited_at FROM processes WHERE pid = 100"),
            200
        );
        assert_eq!(
            scalar(
                &db,
                "SELECT COUNT(*) FROM process_events WHERE process_id IS NOT NULL"
            ),
            2,
            "events are linked to the process row"
        );
        let details: String = db
            .with_conn(|c| {
                Ok(
                    c.query_row("SELECT details_json FROM process_events LIMIT 1", [], |r| {
                        r.get(0)
                    })?,
                )
            })
            .unwrap();
        assert!(details.contains("executablePath") && !details.contains("commandLine"));
    }

    #[test]
    fn pid_reuse_creates_a_second_row() {
        let db = Database::open_in_memory().unwrap();
        let first = raw(100, Some(1));
        let second = raw(100, Some(500));
        db.with_conn(|c| {
            record_changes(
                c,
                std::slice::from_ref(&first),
                &[event(LifecycleKind::Started, &first, 1)],
                1,
            )?;
            record_changes(c, &[], &[event(LifecycleKind::Exited, &first, 400)], 400)?;
            record_changes(
                c,
                std::slice::from_ref(&second),
                &[event(LifecycleKind::Started, &second, 500)],
                500,
            )
        })
        .unwrap();
        assert_eq!(
            scalar(&db, "SELECT COUNT(*) FROM processes WHERE pid = 100"),
            2
        );
        assert_eq!(
            scalar(
                &db,
                "SELECT COUNT(*) FROM processes WHERE pid = 100 AND status = 'running'"
            ),
            1
        );
    }

    #[test]
    fn events_without_creation_time_are_kept_unlinked() {
        let db = Database::open_in_memory().unwrap();
        let p = raw(7, None);
        let n = db
            .with_conn(|c| {
                record_changes(
                    c,
                    std::slice::from_ref(&p),
                    &[event(LifecycleKind::Started, &p, 5)],
                    5,
                )
            })
            .unwrap();
        assert_eq!(n, 1);
        assert_eq!(scalar(&db, "SELECT COUNT(*) FROM processes"), 0);
        assert_eq!(
            scalar(
                &db,
                "SELECT COUNT(*) FROM process_events WHERE process_id IS NULL"
            ),
            1
        );
    }

    #[test]
    fn no_changes_is_a_no_op() {
        let db = Database::open_in_memory().unwrap();
        assert_eq!(db.with_conn(|c| record_changes(c, &[], &[], 1)).unwrap(), 0);
    }
}
