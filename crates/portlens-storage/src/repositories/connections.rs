//! `connections` repository and listening-port events.
//!
//! - A row is inserted when a connection is first seen and closed (`closed_at`) when it
//!   disappears. `last_seen` is refreshed in one statement for all open rows
//!   ([`touch_open`]), not per row per snapshot, to keep write volume low.
//! - On start-up ([`record_baseline`]) rows that are still open continue; rows that are gone
//!   are closed with `closed_at = last_seen`: the last time PortLens saw them open, so the
//!   real close happened at or after that time.
//! - TCP LISTEN opened/closed is also written to `process_events` (`listening_opened` /
//!   `listening_closed`) for port history and later detection rules.

use std::collections::HashSet;

use portlens_core::network::{ConnectionRecord, ConnectionState, PortHistoryEntry, Protocol};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::json;

use crate::error::StorageResult;

/// Most rows returned by [`port_history`].
pub const PORT_HISTORY_LIMIT: i64 = 200;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct NetworkBaselineReport {
    pub continued: usize,
    pub inserted: usize,
    pub closed: usize,
}

fn process_id(tx: &Transaction<'_>, r: &ConnectionRecord) -> StorageResult<Option<i64>> {
    let Some(created) = r.process_created_at_ms else {
        return Ok(None);
    };
    Ok(tx
        .query_row(
            "SELECT id FROM processes WHERE pid = ?1 AND created_at = ?2",
            params![r.pid, created],
            |row| row.get(0),
        )
        .optional()?)
}

fn insert(tx: &Transaction<'_>, r: &ConnectionRecord, baseline: bool) -> StorageResult<()> {
    let pid = process_id(tx, r)?;
    tx.execute(
        "INSERT INTO connections (fingerprint, process_id, protocol, local_address, local_port,
             remote_address, remote_port, state, direction, first_seen, last_seen, pid, process_name,
             baseline)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10, ?11, ?12, ?13)
         ON CONFLICT(fingerprint) WHERE closed_at IS NULL DO NOTHING",
        params![
            r.fingerprint,
            pid,
            r.protocol.as_str(),
            r.local_address,
            r.local_port,
            r.remote_address,
            r.remote_port,
            r.state.as_db_str(),
            r.direction.as_str(),
            r.first_seen_ms,
            r.pid,
            r.process_name,
            baseline,
        ],
    )?;
    Ok(())
}

fn close(tx: &Transaction<'_>, r: &ConnectionRecord, now_ms: i64) -> StorageResult<()> {
    tx.execute(
        "UPDATE connections SET closed_at = ?2, last_seen = ?2, state = ?3
         WHERE fingerprint = ?1 AND closed_at IS NULL",
        params![r.fingerprint, now_ms, r.state.as_db_str()],
    )?;
    Ok(())
}

fn listening_event(
    tx: &Transaction<'_>,
    r: &ConnectionRecord,
    kind: &str,
    now_ms: i64,
) -> StorageResult<()> {
    let pid = process_id(tx, r)?;
    let details = json!({
        "protocol": r.protocol.as_str(),
        "localAddress": r.local_address,
        "localPort": r.local_port,
        "processName": r.process_name,
    });
    tx.execute(
        "INSERT OR IGNORE INTO process_events
             (process_id, pid, process_created_at, event_type, source, details_json, dedup_key, occurred_at)
         VALUES (?1, ?2, ?3, ?4, 'snapshot', ?5, ?6, ?7)",
        params![
            pid,
            r.pid,
            r.process_created_at_ms,
            kind,
            details.to_string(),
            format!("net:{kind}:{}:{now_ms}", r.fingerprint),
            now_ms,
        ],
    )?;
    Ok(())
}

/// Reconciles stored open rows with the first snapshot after start-up.
pub fn record_baseline(
    conn: &mut Connection,
    current: &[ConnectionRecord],
    now_ms: i64,
) -> StorageResult<NetworkBaselineReport> {
    let tx = conn.transaction()?;
    let mut report = NetworkBaselineReport::default();
    let open: HashSet<String> = {
        let mut stmt = tx.prepare("SELECT fingerprint FROM connections WHERE closed_at IS NULL")?;
        stmt.query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<_, _>>()?
    };
    let live: HashSet<&str> = current.iter().map(|r| r.fingerprint.as_str()).collect();
    for r in current {
        if open.contains(&r.fingerprint) {
            // Rows written before the owner columns existed get them filled in.
            tx.execute(
                "UPDATE connections SET pid = COALESCE(pid, ?2),
                        process_name = COALESCE(process_name, ?3)
                  WHERE fingerprint = ?1 AND closed_at IS NULL",
                params![r.fingerprint, r.pid, r.process_name],
            )?;
            report.continued += 1;
        } else {
            insert(&tx, r, true)?;
            report.inserted += 1;
        }
    }
    for fp in open.iter().filter(|fp| !live.contains(fp.as_str())) {
        report.closed += tx.execute(
            "UPDATE connections SET closed_at = last_seen WHERE fingerprint = ?1 AND closed_at IS NULL",
            params![fp],
        )?;
    }
    tx.execute(
        "UPDATE connections SET last_seen = ?1 WHERE closed_at IS NULL",
        params![now_ms],
    )?;
    tx.commit()?;
    Ok(report)
}

/// Writes one snapshot's changes in a single transaction.
pub fn record_changes(
    conn: &mut Connection,
    opened: &[ConnectionRecord],
    closed: &[ConnectionRecord],
    state_changed: &[ConnectionRecord],
    now_ms: i64,
) -> StorageResult<()> {
    if opened.is_empty() && closed.is_empty() && state_changed.is_empty() {
        return Ok(());
    }
    let tx = conn.transaction()?;
    for r in closed {
        close(&tx, r, now_ms)?;
        if r.is_tcp_listener() {
            listening_event(&tx, r, "listening_closed", now_ms)?;
        }
    }
    for r in opened {
        insert(&tx, r, false)?;
        if r.is_tcp_listener() {
            listening_event(&tx, r, "listening_opened", now_ms)?;
        }
    }
    for r in state_changed {
        tx.execute(
            "UPDATE connections SET state = ?2 WHERE fingerprint = ?1 AND closed_at IS NULL",
            params![r.fingerprint, r.state.as_db_str()],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// Marks every open row as seen now (one statement).
pub fn touch_open(conn: &Connection, now_ms: i64) -> StorageResult<usize> {
    Ok(conn.execute(
        "UPDATE connections SET last_seen = ?1 WHERE closed_at IS NULL",
        params![now_ms],
    )?)
}

/// Listeners and UDP endpoints ever bound to a local port, newest first.
pub fn port_history(
    conn: &Connection,
    protocol: Protocol,
    port: u16,
) -> StorageResult<Vec<PortHistoryEntry>> {
    let mut stmt = conn.prepare(
        "SELECT c.protocol, c.local_address, c.local_port, c.state,
                COALESCE(p.pid, c.pid), COALESCE(p.name, c.process_name),
                p.executable_path, c.first_seen, c.closed_at
           FROM connections c LEFT JOIN processes p ON p.id = c.process_id
          WHERE c.protocol = ?1 AND c.local_port = ?2
            AND c.state IN ('LISTENING', 'endpoint')
          ORDER BY c.first_seen DESC, c.id DESC
          LIMIT ?3",
    )?;
    let rows = stmt.query_map(params![protocol.as_str(), port, PORT_HISTORY_LIMIT], |r| {
        let proto: String = r.get(0)?;
        let state: String = r.get(3)?;
        Ok(PortHistoryEntry {
            protocol: Protocol::parse(&proto).unwrap_or(protocol),
            local_address: r.get(1)?,
            local_port: r.get(2)?,
            state: ConnectionState::from_db_str(&state),
            pid: r.get(4)?,
            process_name: r.get(5)?,
            executable_path: r.get(6)?,
            first_seen_ms: r.get(7)?,
            closed_at_ms: r.get(8)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;
    use portlens_core::network::Direction;

    fn rec(fp: &str, state: ConnectionState, port: u16, created: Option<i64>) -> ConnectionRecord {
        ConnectionRecord {
            fingerprint: fp.to_string(),
            protocol: Protocol::Tcp,
            local_address: "0.0.0.0".into(),
            local_port: port,
            remote_address: None,
            remote_port: None,
            state,
            direction: if state == ConnectionState::Listen {
                Direction::Listening
            } else {
                Direction::Outbound
            },
            pid: 42,
            process_created_at_ms: created,
            process_name: Some("srv.exe".into()),
            first_seen_ms: 1,
        }
    }

    fn db() -> Database {
        let db = Database::open_in_memory().unwrap();
        db.with_conn(|c| {
            c.execute(
                "INSERT INTO processes (pid, created_at, parent_pid, name, executable_path, status, first_seen, last_seen)
                 VALUES (42, 7, 1, 'srv.exe', 'C:\\srv.exe', 'running', 1, 1)",
                [],
            )?;
            Ok(())
        })
        .unwrap();
        db
    }

    fn count(db: &Database, sql: &str) -> i64 {
        db.with_conn(|c| Ok(c.query_row(sql, [], |r| r.get(0))?))
            .unwrap()
    }

    #[test]
    fn open_close_and_listening_events() {
        let db = db();
        let l = rec(
            "tcp|0.0.0.0|80|-|-|42",
            ConnectionState::Listen,
            80,
            Some(7),
        );
        db.with_conn(|c| record_changes(c, std::slice::from_ref(&l), &[], &[], 10))
            .unwrap();
        assert_eq!(
            count(
                &db,
                "SELECT COUNT(*) FROM connections WHERE closed_at IS NULL AND process_id IS NOT NULL"
            ),
            1
        );
        db.with_conn(|c| record_changes(c, &[], std::slice::from_ref(&l), &[], 20))
            .unwrap();
        assert_eq!(count(&db, "SELECT closed_at FROM connections"), 20);
        assert_eq!(
            count(
                &db,
                "SELECT COUNT(*) FROM process_events WHERE event_type LIKE 'listening_%' AND process_id IS NOT NULL"
            ),
            2
        );
        // The same tuple can open again later as a new row.
        db.with_conn(|c| record_changes(c, std::slice::from_ref(&l), &[], &[], 30))
            .unwrap();
        assert_eq!(count(&db, "SELECT COUNT(*) FROM connections"), 2);

        let history = db
            .with_conn(|c| port_history(c, Protocol::Tcp, 80))
            .unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].closed_at_ms, None);
        assert_eq!(history[1].closed_at_ms, Some(20));
        assert_eq!(history[0].process_name.as_deref(), Some("srv.exe"));
        assert_eq!(history[0].state, ConnectionState::Listen);
    }

    #[test]
    fn state_changes_update_the_open_row() {
        let db = db();
        let mut c = rec("tcp|a|1|b|2|42", ConnectionState::Established, 1, None);
        db.with_conn(|conn| record_changes(conn, &[c.clone()], &[], &[], 10))
            .unwrap();
        c.state = ConnectionState::TimeWait;
        db.with_conn(|conn| record_changes(conn, &[], &[], &[c.clone()], 11))
            .unwrap();
        let state: String = db
            .with_conn(
                |conn| Ok(conn.query_row("SELECT state FROM connections", [], |r| r.get(0))?),
            )
            .unwrap();
        assert_eq!(state, "TIME_WAIT");
        assert_eq!(
            count(
                &db,
                "SELECT COUNT(*) FROM connections WHERE process_id IS NULL"
            ),
            1
        );
    }

    #[test]
    fn baseline_continues_live_rows_and_closes_gone_ones_at_last_seen() {
        let db = db();
        let keep = rec("keep", ConnectionState::Listen, 80, Some(7));
        let gone = rec("gone", ConnectionState::Established, 5, None);
        db.with_conn(|c| record_changes(c, &[keep.clone(), gone.clone()], &[], &[], 10))
            .unwrap();
        db.with_conn(|c| touch_open(c, 50)).unwrap();

        let fresh = rec("fresh", ConnectionState::Listen, 81, None);
        let report = db
            .with_conn(|c| record_baseline(c, &[keep.clone(), fresh.clone()], 100))
            .unwrap();
        assert_eq!(
            report,
            NetworkBaselineReport {
                continued: 1,
                inserted: 1,
                closed: 1
            }
        );
        let closed_at: i64 = db
            .with_conn(|c| {
                Ok(c.query_row(
                    "SELECT closed_at FROM connections WHERE fingerprint = 'gone'",
                    [],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        assert_eq!(
            closed_at, 50,
            "closed at the last time it was seen, not invented"
        );
        assert_eq!(
            count(
                &db,
                "SELECT COUNT(*) FROM connections WHERE closed_at IS NULL"
            ),
            2
        );
    }
}
