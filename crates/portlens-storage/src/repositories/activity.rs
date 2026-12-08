//! Activity timeline, activity statistics and retention.
//!
//! The timeline is read from the history tables (no separate copy):
//! - `process_events`: process starts/exits, TCP listeners opened/closed,
//! - `connections`: TCP connections opened/closed (rows already open at start-up are
//!   excluded from "opened"; UDP endpoints are left out as connectionless noise),
//! - `security_events`: alerts.
//!
//! Each source is queried with the same filters and limit, then merged newest first.

use portlens_core::events::{
    ActivityBucket, RetentionReport, TimelineEntry, TimelineKind, TimelineQuery,
};
use rusqlite::{Connection, Row, params_from_iter, types::Value};

use crate::error::StorageResult;

/// Rows deleted per statement during retention; keeps write locks short.
pub const RETENTION_BATCH: i64 = 2000;
pub const HOUR_MS: i64 = 3_600_000;

fn like(search: &str) -> String {
    let escaped = search
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    format!("%{escaped}%")
}

/// Appends time and search conditions for one source. `cols` are the searchable columns.
fn conditions(
    q: &TimelineQuery,
    time_col: &str,
    cols: &[&str],
    sql: &mut String,
    args: &mut Vec<Value>,
) {
    if let Some(b) = q.before_ms {
        sql.push_str(&format!(" AND {time_col} < ?"));
        args.push(Value::Integer(b));
    }
    if let Some(s) = q.since_ms {
        sql.push_str(&format!(" AND {time_col} >= ?"));
        args.push(Value::Integer(s));
    }
    if let Some(term) = q.search.as_deref().filter(|s| !s.trim().is_empty()) {
        let ors: Vec<String> = cols
            .iter()
            .map(|c| format!("COALESCE({c}, '') LIKE ? ESCAPE '\\'"))
            .collect();
        sql.push_str(&format!(" AND ({})", ors.join(" OR ")));
        for _ in cols {
            args.push(Value::Text(like(term.trim())));
        }
    }
}

fn opt_u32(r: &Row<'_>, i: usize) -> rusqlite::Result<Option<u32>> {
    let v: Option<i64> = r.get(i)?;
    Ok(v.and_then(|x| u32::try_from(x).ok()))
}

fn endpoint(addr: &str, port: i64) -> String {
    if addr.contains(':') {
        format!("[{addr}]:{port}")
    } else {
        format!("{addr}:{port}")
    }
}

fn proto_label(p: &str) -> &'static str {
    match p {
        "tcp6" => "TCPv6",
        "udp" => "UDP",
        "udp6" => "UDPv6",
        _ => "TCP",
    }
}

fn process_events(
    conn: &Connection,
    q: &TimelineQuery,
    out: &mut Vec<TimelineEntry>,
) -> StorageResult<()> {
    let wanted: Vec<(&str, TimelineKind)> = [
        ("started", TimelineKind::ProcessStarted),
        ("exited", TimelineKind::ProcessExited),
        ("listening_opened", TimelineKind::ListeningOpened),
        ("listening_closed", TimelineKind::ListeningClosed),
    ]
    .into_iter()
    .filter(|(_, k)| q.wants(*k))
    .collect();
    if wanted.is_empty() {
        return Ok(());
    }
    let name = "COALESCE(json_extract(e.details_json, '$.name'), json_extract(e.details_json, '$.processName'), p.name)";
    let path = "COALESCE(json_extract(e.details_json, '$.executablePath'), p.executable_path)";
    let mut sql = format!(
        "SELECT e.id, e.event_type, e.occurred_at, json_extract(e.details_json, '$.approximateTime'),
                e.pid, {name}, {path}, json_extract(e.details_json, '$.parentPid'),
                json_extract(e.details_json, '$.protocol'), json_extract(e.details_json, '$.localAddress'),
                json_extract(e.details_json, '$.localPort'), e.source
           FROM process_events e LEFT JOIN processes p ON p.id = e.process_id
          WHERE e.event_type IN ({})",
        vec!["?"; wanted.len()].join(",")
    );
    let mut args: Vec<Value> = wanted
        .iter()
        .map(|(t, _)| Value::Text((*t).to_string()))
        .collect();
    conditions(
        q,
        "e.occurred_at",
        &[name, path, "CAST(e.pid AS TEXT)"],
        &mut sql,
        &mut args,
    );
    sql.push_str(" ORDER BY e.occurred_at DESC, e.id DESC LIMIT ?");
    args.push(Value::Integer(i64::from(q.limit)));
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(args), |r| {
        let kind_s: String = r.get(1)?;
        let kind = wanted
            .iter()
            .find(|(t, _)| *t == kind_s)
            .map_or(TimelineKind::ProcessStarted, |(_, k)| *k);
        let approximate: Option<i64> = r.get(3)?;
        let pid = opt_u32(r, 4)?;
        let detail = match kind {
            TimelineKind::ListeningOpened | TimelineKind::ListeningClosed => {
                let proto: Option<String> = r.get(8)?;
                let addr: Option<String> = r.get(9)?;
                let port: Option<i64> = r.get(10)?;
                format!(
                    "{} {}",
                    proto_label(proto.as_deref().unwrap_or("tcp")),
                    endpoint(addr.as_deref().unwrap_or("?"), port.unwrap_or(0))
                )
            }
            _ => {
                let parent: Option<i64> = r.get(7)?;
                // The PID is shown next to the name; the detail adds the parent.
                parent.map_or_else(String::new, |pp| format!("parent PID {pp}"))
            }
        };
        Ok(TimelineEntry {
            id: format!("pe:{}", r.get::<_, i64>(0)?),
            kind,
            occurred_at_ms: r.get(2)?,
            // Listener changes are always detection times (snapshot polling).
            approximate: approximate.is_none_or(|a| a != 0)
                || matches!(
                    kind,
                    TimelineKind::ListeningOpened | TimelineKind::ListeningClosed
                ),
            pid,
            process_name: r.get(5)?,
            executable_path: r.get(6)?,
            detail,
            source: r.get(11)?,
            severity: None,
        })
    })?;
    for row in rows {
        out.push(row?);
    }
    Ok(())
}

fn connections(
    conn: &Connection,
    q: &TimelineQuery,
    kind: TimelineKind,
    out: &mut Vec<TimelineEntry>,
) -> StorageResult<()> {
    if !q.wants(kind) {
        return Ok(());
    }
    let opened = kind == TimelineKind::ConnectionOpened;
    let time_col = if opened {
        "c.first_seen"
    } else {
        "c.closed_at"
    };
    let name = "COALESCE(p.name, c.process_name)";
    let mut sql = format!(
        "SELECT c.id, {time_col}, COALESCE(p.pid, c.pid), {name}, p.executable_path, c.protocol,
                c.local_address, c.local_port, c.remote_address, c.remote_port, c.direction, c.state
           FROM connections c LEFT JOIN processes p ON p.id = c.process_id
          WHERE c.protocol IN ('tcp', 'tcp6') AND c.direction != 'listening'
            AND {}",
        if opened {
            "c.baseline = 0"
        } else {
            "c.closed_at IS NOT NULL"
        }
    );
    let mut args = Vec::new();
    conditions(
        q,
        time_col,
        &[
            name,
            "p.executable_path",
            "c.remote_address",
            "CAST(c.remote_port AS TEXT)",
            "CAST(c.local_port AS TEXT)",
        ],
        &mut sql,
        &mut args,
    );
    sql.push_str(&format!(" ORDER BY {time_col} DESC, c.id DESC LIMIT ?"));
    args.push(Value::Integer(i64::from(q.limit)));
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(args), |r| {
        let proto: String = r.get(5)?;
        let local: String = r.get(6)?;
        let lport: i64 = r.get(7)?;
        let remote: Option<String> = r.get(8)?;
        let rport: Option<i64> = r.get(9)?;
        let direction: String = r.get(10)?;
        let arrow = if direction == "inbound" { "<-" } else { "->" };
        let state: String = r.get(11)?;
        let mut detail = format!(
            "{} {} {arrow} {}",
            proto_label(&proto),
            endpoint(&local, lport),
            remote
                .as_deref()
                .map_or_else(|| "-".to_string(), |a| endpoint(a, rport.unwrap_or(0)))
        );
        if !opened {
            detail.push_str(&format!(" (last state {state})"));
        }
        Ok(TimelineEntry {
            id: format!(
                "cn:{}:{}",
                r.get::<_, i64>(0)?,
                if opened { "o" } else { "c" }
            ),
            kind,
            occurred_at_ms: r.get(1)?,
            approximate: true,
            pid: opt_u32(r, 2)?,
            process_name: r.get(3)?,
            executable_path: r.get(4)?,
            detail,
            source: "snapshot".into(),
            severity: None,
        })
    })?;
    for row in rows {
        out.push(row?);
    }
    Ok(())
}

fn alerts(conn: &Connection, q: &TimelineQuery, out: &mut Vec<TimelineEntry>) -> StorageResult<()> {
    if !q.wants(TimelineKind::SecurityAlert) {
        return Ok(());
    }
    let mut sql = String::from(
        "SELECT s.id, s.occurred_at, p.pid, p.name, p.executable_path, s.title, s.severity, s.rule_id
           FROM security_events s LEFT JOIN processes p ON p.id = s.process_id
          WHERE 1 = 1",
    );
    let mut args = Vec::new();
    conditions(
        q,
        "s.occurred_at",
        &["s.title", "p.name", "s.rule_id"],
        &mut sql,
        &mut args,
    );
    sql.push_str(" ORDER BY s.occurred_at DESC, s.id DESC LIMIT ?");
    args.push(Value::Integer(i64::from(q.limit)));
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(args), |r| {
        let title: String = r.get(5)?;
        let rule: String = r.get(7)?;
        Ok(TimelineEntry {
            id: format!("se:{}", r.get::<_, i64>(0)?),
            kind: TimelineKind::SecurityAlert,
            occurred_at_ms: r.get(1)?,
            approximate: true,
            pid: opt_u32(r, 2)?,
            process_name: r.get(3)?,
            executable_path: r.get(4)?,
            detail: format!("{rule}: {title}"),
            source: "rule".into(),
            severity: r.get(6)?,
        })
    })?;
    for row in rows {
        out.push(row?);
    }
    Ok(())
}

fn startup(
    conn: &Connection,
    q: &TimelineQuery,
    out: &mut Vec<TimelineEntry>,
) -> StorageResult<()> {
    let wanted: Vec<(&str, TimelineKind)> = [
        ("added", TimelineKind::StartupAdded),
        ("removed", TimelineKind::StartupRemoved),
        ("modified", TimelineKind::StartupModified),
    ]
    .into_iter()
    .filter(|(_, k)| q.wants(*k))
    .collect();
    if wanted.is_empty() {
        return Ok(());
    }
    let mut sql = format!(
        "SELECT id, event_type, occurred_at, name, executable_path, location, command, previous_command
           FROM startup_events WHERE event_type IN ({})",
        vec!["?"; wanted.len()].join(",")
    );
    let mut args: Vec<Value> = wanted
        .iter()
        .map(|(t, _)| Value::Text((*t).to_string()))
        .collect();
    conditions(
        q,
        "occurred_at",
        &["name", "executable_path", "location", "command"],
        &mut sql,
        &mut args,
    );
    sql.push_str(" ORDER BY occurred_at DESC, id DESC LIMIT ?");
    args.push(Value::Integer(i64::from(q.limit)));
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(args), |r| {
        let kind_s: String = r.get(1)?;
        let kind = wanted
            .iter()
            .find(|(t, _)| *t == kind_s)
            .map_or(TimelineKind::StartupAdded, |(_, k)| *k);
        let name: String = r.get(3)?;
        let location: String = r.get(5)?;
        let command: Option<String> = r.get(6)?;
        let previous: Option<String> = r.get(7)?;
        let detail = match (kind, previous) {
            (TimelineKind::StartupModified, Some(p)) => format!(
                "{location}: {p} changed to {}",
                command.as_deref().unwrap_or("-")
            ),
            _ => format!("{location}: {}", command.as_deref().unwrap_or("-")),
        };
        Ok(TimelineEntry {
            id: format!("st:{}", r.get::<_, i64>(0)?),
            kind,
            occurred_at_ms: r.get(2)?,
            approximate: true,
            pid: None,
            process_name: Some(name),
            executable_path: r.get(4)?,
            detail,
            source: "snapshot".into(),
            severity: None,
        })
    })?;
    for row in rows {
        out.push(row?);
    }
    Ok(())
}

fn devices(
    conn: &Connection,
    q: &TimelineQuery,
    out: &mut Vec<TimelineEntry>,
) -> StorageResult<()> {
    if !q.wants(TimelineKind::DeviceUsed) {
        return Ok(());
    }
    let mut sql = String::from(
        "SELECT id, device, started_at, stopped_at, display_name, app_id, packaged
           FROM device_usage WHERE 1 = 1",
    );
    let mut args = Vec::new();
    conditions(
        q,
        "started_at",
        &["display_name", "app_id", "device"],
        &mut sql,
        &mut args,
    );
    sql.push_str(" ORDER BY started_at DESC, id DESC LIMIT ?");
    args.push(Value::Integer(i64::from(q.limit)));
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(args), |r| {
        let device: String = r.get(1)?;
        let started: i64 = r.get(2)?;
        let stopped: Option<i64> = r.get(3)?;
        let packaged: bool = r.get(6)?;
        let app_id: String = r.get(5)?;
        let label = if device == "camera" {
            "Camera"
        } else {
            "Microphone"
        };
        let detail = match stopped {
            Some(s) => {
                let secs = (s - started).max(0) / 1000;
                format!("{label} used for {}m {}s", secs / 60, secs % 60)
            }
            None => format!("{label} in use (no stop recorded yet)"),
        };
        Ok(TimelineEntry {
            id: format!("du:{}", r.get::<_, i64>(0)?),
            kind: TimelineKind::DeviceUsed,
            occurred_at_ms: started,
            // Windows records the start time itself.
            approximate: false,
            pid: None,
            process_name: r.get(4)?,
            executable_path: (!packaged).then_some(app_id),
            detail,
            source: "consentStore".into(),
            severity: None,
        })
    })?;
    for row in rows {
        out.push(row?);
    }
    Ok(())
}

fn firewall_changes(
    conn: &Connection,
    q: &TimelineQuery,
    out: &mut Vec<TimelineEntry>,
) -> StorageResult<()> {
    if !q.wants(TimelineKind::FirewallChange) {
        return Ok(());
    }
    let mut sql = String::from(
        "SELECT id, operation, rule_name, outcome, message, created_at
           FROM firewall_actions WHERE 1 = 1",
    );
    let mut args = Vec::new();
    conditions(
        q,
        "created_at",
        &["rule_name", "message", "operation"],
        &mut sql,
        &mut args,
    );
    sql.push_str(" ORDER BY created_at DESC, id DESC LIMIT ?");
    args.push(Value::Integer(i64::from(q.limit)));
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(args), |r| {
        let operation: String = r.get(1)?;
        let rule: String = r.get(2)?;
        let outcome: String = r.get(3)?;
        let message: String = r.get(4)?;
        // Failed or declined changes are worth noticing; verified ones are informational.
        let severity = match outcome.as_str() {
            "verified" => "informational",
            "declined" => "low",
            _ => "medium",
        };
        Ok(TimelineEntry {
            id: format!("fa:{}", r.get::<_, i64>(0)?),
            kind: TimelineKind::FirewallChange,
            occurred_at_ms: r.get(5)?,
            approximate: false,
            pid: None,
            process_name: None,
            executable_path: None,
            detail: format!("{operation} {rule}: {outcome}. {message}"),
            source: "firewall".into(),
            severity: Some(severity.into()),
        })
    })?;
    for row in rows {
        out.push(row?);
    }
    Ok(())
}

/// Newest-first timeline page.
pub fn timeline(conn: &Connection, q: &TimelineQuery) -> StorageResult<Vec<TimelineEntry>> {
    let mut out = Vec::new();
    process_events(conn, q, &mut out)?;
    connections(conn, q, TimelineKind::ConnectionOpened, &mut out)?;
    connections(conn, q, TimelineKind::ConnectionClosed, &mut out)?;
    alerts(conn, q, &mut out)?;
    startup(conn, q, &mut out)?;
    devices(conn, q, &mut out)?;
    firewall_changes(conn, q, &mut out)?;
    out.sort_by(|a, b| {
        b.occurred_at_ms
            .cmp(&a.occurred_at_ms)
            .then(b.id.cmp(&a.id))
    });
    out.truncate(q.limit as usize);
    Ok(out)
}

/// Hourly counts for the `hours` hours ending at `now_ms` (oldest bucket first).
pub fn hourly_activity(
    conn: &Connection,
    now_ms: i64,
    hours: u32,
) -> StorageResult<Vec<ActivityBucket>> {
    let end = now_ms - now_ms.rem_euclid(HOUR_MS) + HOUR_MS;
    let start = end - i64::from(hours) * HOUR_MS;
    let mut buckets: Vec<ActivityBucket> = (0..hours)
        .map(|i| ActivityBucket {
            start_ms: start + i64::from(i) * HOUR_MS,
            ..Default::default()
        })
        .collect();
    let idx = |t: i64| usize::try_from((t - start) / HOUR_MS).ok();
    let mut add = |sql: &str, f: fn(&mut ActivityBucket, u32)| -> StorageResult<()> {
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([start, end], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (t, n) = row?;
            if let Some(b) = idx(t).and_then(|i| buckets.get_mut(i)) {
                f(b, u32::try_from(n).unwrap_or(u32::MAX));
            }
        }
        Ok(())
    };
    let bucket = |col: &str| format!("({col} - ?1) / {HOUR_MS} * {HOUR_MS} + ?1");
    add(
        &format!(
            "SELECT {}, COUNT(*) FROM process_events WHERE event_type = 'started' AND occurred_at >= ?1 AND occurred_at < ?2 GROUP BY 1",
            bucket("occurred_at")
        ),
        |b, n| b.process_started += n,
    )?;
    add(
        &format!(
            "SELECT {}, COUNT(*) FROM process_events WHERE event_type = 'exited' AND occurred_at >= ?1 AND occurred_at < ?2 GROUP BY 1",
            bucket("occurred_at")
        ),
        |b, n| b.process_exited += n,
    )?;
    add(
        &format!(
            "SELECT {}, COUNT(*) FROM process_events WHERE event_type IN ('listening_opened', 'listening_closed') AND occurred_at >= ?1 AND occurred_at < ?2 GROUP BY 1",
            bucket("occurred_at")
        ),
        |b, n| b.listening_changes += n,
    )?;
    add(
        &format!(
            "SELECT {}, COUNT(*) FROM connections WHERE baseline = 0 AND protocol IN ('tcp', 'tcp6') AND direction != 'listening' AND first_seen >= ?1 AND first_seen < ?2 GROUP BY 1",
            bucket("first_seen")
        ),
        |b, n| b.connections_opened += n,
    )?;
    add(
        &format!(
            "SELECT {}, COUNT(*) FROM security_events WHERE occurred_at >= ?1 AND occurred_at < ?2 GROUP BY 1",
            bucket("occurred_at")
        ),
        |b, n| b.security_alerts += n,
    )?;
    add(
        &format!(
            "SELECT {}, COUNT(*) FROM startup_events WHERE occurred_at >= ?1 AND occurred_at < ?2 GROUP BY 1",
            bucket("occurred_at")
        ),
        |b, n| b.startup_changes += n,
    )?;
    add(
        &format!(
            "SELECT {}, COUNT(*) FROM device_usage WHERE started_at >= ?1 AND started_at < ?2 GROUP BY 1",
            bucket("started_at")
        ),
        |b, n| b.device_sessions += n,
    )?;
    Ok(buckets)
}

/// Deletes one batch older than `cutoff_ms` from one table; returns rows deleted.
fn delete_batch(conn: &Connection, sql: &str, cutoff_ms: i64) -> StorageResult<usize> {
    Ok(conn.execute(sql, rusqlite::params![cutoff_ms, RETENTION_BATCH])?)
}

pub const RETENTION_STATEMENTS: [&str; 7] = [
    "DELETE FROM process_events WHERE id IN (SELECT id FROM process_events WHERE occurred_at < ?1 LIMIT ?2)",
    "DELETE FROM connections WHERE id IN (SELECT id FROM connections WHERE closed_at IS NOT NULL AND closed_at < ?1 LIMIT ?2)",
    // Only resolved/dismissed alerts expire; open alerts stay until the user decides.
    "DELETE FROM security_events WHERE id IN (SELECT id FROM security_events WHERE occurred_at < ?1 AND status IN ('resolved', 'dismissed') LIMIT ?2)",
    "DELETE FROM processes WHERE id IN (SELECT id FROM processes WHERE status = 'exited' AND last_seen < ?1 LIMIT ?2)",
    "DELETE FROM startup_events WHERE id IN (SELECT id FROM startup_events WHERE occurred_at < ?1 LIMIT ?2)",
    "DELETE FROM device_usage WHERE id IN (SELECT id FROM device_usage WHERE stopped_at IS NOT NULL AND stopped_at < ?1 LIMIT ?2)",
    // Present items are never deleted; removed ones expire like other history.
    "DELETE FROM startup_items WHERE id IN (SELECT id FROM startup_items WHERE is_present = 0 AND removed_at < ?1 LIMIT ?2)",
];

/// Runs one batch of every retention statement. Call repeatedly (releasing the connection in
/// between) until it returns `false`.
pub fn retention_step(
    conn: &Connection,
    cutoff_ms: i64,
    report: &mut RetentionReport,
) -> StorageResult<bool> {
    report.cutoff_ms = cutoff_ms;
    let mut more = false;
    for (i, sql) in RETENTION_STATEMENTS.iter().enumerate() {
        let n = delete_batch(conn, sql, cutoff_ms)?;
        let n32 = u32::try_from(n).unwrap_or(u32::MAX);
        match i {
            0 => report.process_events += n32,
            1 => report.connections += n32,
            2 => report.security_events += n32,
            3 => report.processes += n32,
            4 => report.startup_events += n32,
            5 => report.device_sessions += n32,
            _ => report.startup_items += n32,
        }
        if i64::try_from(n).unwrap_or(i64::MAX) >= RETENTION_BATCH {
            more = true;
        }
    }
    Ok(more)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;
    use crate::repositories::{connections as conns, processes as procs};
    use portlens_core::network::{ConnectionRecord, ConnectionState, Direction, Protocol};
    use portlens_core::process::{LifecycleKind, ProcessLifecycleEvent, ProcessStatus, RawProcess};

    fn raw(pid: u32, created: i64) -> RawProcess {
        RawProcess {
            pid,
            parent_pid: 1,
            name: format!("app{pid}.exe"),
            status: ProcessStatus::Running,
            created_at_ms: Some(created),
            executable_path: Some(format!(r"C:\app{pid}.exe")),
            cpu_time_100ns: None,
            working_set_bytes: None,
            private_bytes: None,
            thread_count: 1,
            handle_count: None,
            session_id: None,
        }
    }

    fn ev(kind: LifecycleKind, p: &RawProcess, at: i64) -> ProcessLifecycleEvent {
        ProcessLifecycleEvent {
            kind,
            uid: format!("{}-{}", p.pid, p.created_at_ms.unwrap()),
            pid: p.pid,
            parent_pid: 1,
            name: p.name.clone(),
            executable_path: p.executable_path.clone(),
            process_created_at_ms: p.created_at_ms,
            occurred_at_ms: at,
            approximate_time: kind == LifecycleKind::Exited,
        }
    }

    fn tcp(fp: &str, remote: &str, at: i64) -> ConnectionRecord {
        ConnectionRecord {
            fingerprint: fp.into(),
            protocol: Protocol::Tcp,
            local_address: "10.0.0.2".into(),
            local_port: 50000,
            remote_address: Some(remote.into()),
            remote_port: Some(443),
            state: ConnectionState::Established,
            direction: Direction::Outbound,
            pid: 7,
            process_name: Some("curl.exe".into()),
            process_created_at_ms: None,
            first_seen_ms: at,
        }
    }

    fn q(limit: u32) -> TimelineQuery {
        TimelineQuery {
            before_ms: None,
            since_ms: None,
            kinds: vec![],
            search: None,
            limit,
        }
    }

    fn seeded() -> Database {
        let db = Database::open_in_memory().unwrap();
        db.with_conn(|c| {
            let p = raw(10, 1_000);
            procs::record_changes(
                c,
                std::slice::from_ref(&p),
                &[ev(LifecycleKind::Started, &p, 1_000)],
                1_000,
            )?;
            procs::record_changes(c, &[], &[ev(LifecycleKind::Exited, &p, 5_000)], 5_000)?;
            // Already open at start-up: not an "opened" event.
            conns::record_baseline(c, &[tcp("old", "9.9.9.9", 500)], 500)?;
            let new = tcp("new", "1.1.1.1", 2_000);
            conns::record_changes(c, std::slice::from_ref(&new), &[], &[], 2_000)?;
            conns::record_changes(c, &[], std::slice::from_ref(&new), &[], 3_000)?;
            Ok(())
        })
        .unwrap();
        db
    }

    #[test]
    fn merges_sources_newest_first_and_excludes_baseline_opens() {
        let db = seeded();
        let t = db.with_conn(|c| timeline(c, &q(100))).unwrap();
        let kinds: Vec<_> = t.iter().map(|e| (e.kind, e.occurred_at_ms)).collect();
        assert_eq!(
            kinds,
            vec![
                (TimelineKind::ProcessExited, 5_000),
                (TimelineKind::ConnectionClosed, 3_000),
                (TimelineKind::ConnectionOpened, 2_000),
                (TimelineKind::ProcessStarted, 1_000),
            ]
        );
        assert_eq!(t[2].detail, "TCP 10.0.0.2:50000 -> 1.1.1.1:443");
        assert_eq!(t[2].process_name.as_deref(), Some("curl.exe"));
        assert!(!t[3].approximate, "start time is the exact creation time");
        assert!(t[0].approximate, "exit time is a detection time");
    }

    #[test]
    fn filters_by_kind_time_search_and_pages() {
        let db = seeded();
        let only = TimelineQuery {
            kinds: vec![TimelineKind::ConnectionOpened],
            ..q(100)
        };
        assert_eq!(db.with_conn(|c| timeline(c, &only)).unwrap().len(), 1);
        let page = TimelineQuery {
            before_ms: Some(3_000),
            ..q(100)
        };
        assert_eq!(db.with_conn(|c| timeline(c, &page)).unwrap().len(), 2);
        let search = TimelineQuery {
            search: Some("1.1.1".into()),
            ..q(100)
        };
        assert_eq!(db.with_conn(|c| timeline(c, &search)).unwrap().len(), 2);
        let literal = TimelineQuery {
            search: Some("%".into()),
            ..q(100)
        };
        assert!(
            db.with_conn(|c| timeline(c, &literal)).unwrap().is_empty(),
            "LIKE wildcards are escaped"
        );
        assert_eq!(db.with_conn(|c| timeline(c, &q(2))).unwrap().len(), 2);
    }

    #[test]
    fn owner_is_attached_when_the_process_is_recorded_after_its_connection() {
        let db = Database::open_in_memory().unwrap();
        db.with_conn(|c| {
            let mut early = tcp("early", "8.8.8.8", 2_000);
            early.pid = 10;
            early.process_name = None;
            conns::record_changes(c, std::slice::from_ref(&early), &[], &[], 2_000)?;
            let p = raw(10, 1_900);
            procs::record_changes(c, std::slice::from_ref(&p), &[], 3_000)?;
            Ok(())
        })
        .unwrap();
        let only = TimelineQuery {
            kinds: vec![TimelineKind::ConnectionOpened],
            ..q(10)
        };
        let t = db.with_conn(|c| timeline(c, &only)).unwrap();
        assert_eq!(t[0].process_name.as_deref(), Some("app10.exe"));
        assert_eq!(t[0].executable_path.as_deref(), Some(r"C:\app10.exe"));
    }

    #[test]
    fn hourly_buckets() {
        let db = seeded();
        let b = db.with_conn(|c| hourly_activity(c, 10_000, 3)).unwrap();
        assert_eq!(b.len(), 3);
        let last = b.last().unwrap();
        assert_eq!(last.start_ms, 0);
        assert_eq!(
            (
                last.process_started,
                last.process_exited,
                last.connections_opened
            ),
            (1, 1, 1)
        );
    }

    #[test]
    fn retention_deletes_old_history_only() {
        let db = seeded();
        let mut report = RetentionReport::default();
        let more = db
            .with_conn(|c| retention_step(c, 4_000, &mut report))
            .unwrap();
        assert!(!more);
        // Start event (1000) deleted, exit (5000) kept; closed connection (3000) deleted,
        // the open baseline connection kept.
        assert_eq!((report.process_events, report.connections), (1, 1));
        let left = db.with_conn(|c| timeline(c, &q(100))).unwrap();
        assert_eq!(left.len(), 1);
        let open: i64 = db
            .with_conn(|c| Ok(c.query_row("SELECT COUNT(*) FROM connections", [], |r| r.get(0))?))
            .unwrap();
        assert_eq!(open, 1);
    }

    #[test]
    fn firewall_changes_appear_with_outcome() {
        use crate::repositories::firewall as fw;
        use portlens_core::firewall::{ActionOutcome, FirewallOperation};
        let db = Database::open_in_memory().unwrap();
        db.with_conn(|c| {
            fw::record_action(
                c,
                FirewallOperation::Create,
                "PortLens - Block TCP port 8080 inbound [x]",
                ActionOutcome::Declined,
                "Administrator approval was declined",
                7_000,
            )?;
            Ok(())
        })
        .unwrap();
        let t = db.with_conn(|c| timeline(c, &q(100))).unwrap();
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].kind, TimelineKind::FirewallChange);
        assert_eq!(t[0].occurred_at_ms, 7_000);
        assert_eq!(t[0].severity.as_deref(), Some("low"));
        assert!(
            t[0].detail
                .starts_with("create PortLens - Block TCP port 8080")
        );
        let mut only = q(100);
        only.kinds = vec![TimelineKind::DeviceUsed];
        assert!(db.with_conn(|c| timeline(c, &only)).unwrap().is_empty());
    }
}
