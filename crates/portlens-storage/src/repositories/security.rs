//! Security alerts (`security_events`), user decisions and trusted subjects.

use std::collections::{HashMap, HashSet};

use portlens_core::network::Protocol;
use portlens_core::security::{
    AlertDecision, AlertQuery, AlertStatus, Evidence, Finding, RiskSignal, RuleId, SecurityAlert,
    SecuritySummary, Severity, Suppression,
};
use rusqlite::{Connection, OptionalExtension, Row, params, params_from_iter, types::Value};

use crate::error::StorageResult;

/// Outcome of storing findings.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RecordReport {
    /// Ids of alerts created now.
    pub created: Vec<i64>,
    /// Active alerts that got another occurrence.
    pub repeated: usize,
    /// Findings skipped because the user trusted the subject.
    pub suppressed: usize,
}

const SELECT: &str = "SELECT s.id, s.rule_id, s.subject, s.severity, s.risk_score, s.title,
        s.explanation, s.suggested_action, s.signals_json, s.evidence_json, s.status,
        s.user_decision, s.occurrences, s.occurred_at, COALESCE(s.last_seen_at, s.occurred_at),
        s.resolved_at, p.pid, p.name, p.executable_path
   FROM security_events s LEFT JOIN processes p ON p.id = s.process_id";

fn alert(r: &Row<'_>) -> rusqlite::Result<Option<SecurityAlert>> {
    let rule: String = r.get(1)?;
    let Some(rule) = RuleId::parse(&rule) else {
        return Ok(None);
    };
    let severity: String = r.get(3)?;
    let status: String = r.get(10)?;
    let signals: Option<String> = r.get(8)?;
    let evidence: Option<String> = r.get(9)?;
    let score: i64 = r.get(4)?;
    let occurrences: i64 = r.get(12)?;
    let pid: Option<i64> = r.get(16)?;
    Ok(Some(SecurityAlert {
        id: r.get(0)?,
        rule,
        rule_name: rule.name().to_string(),
        subject: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
        severity: Severity::parse(&severity).unwrap_or(Severity::Informational),
        risk_score: u8::try_from(score.clamp(0, 100)).unwrap_or(0),
        title: r.get(5)?,
        explanation: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
        suggested_action: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
        signals: signals
            .and_then(|s| serde_json::from_str::<Vec<RiskSignal>>(&s).ok())
            .unwrap_or_default(),
        evidence: evidence
            .and_then(|s| serde_json::from_str::<Vec<Evidence>>(&s).ok())
            .unwrap_or_default(),
        status: AlertStatus::parse(&status).unwrap_or(AlertStatus::Open),
        user_decision: r.get(11)?,
        occurrences: u32::try_from(occurrences.max(1)).unwrap_or(u32::MAX),
        occurred_at_ms: r.get(13)?,
        last_seen_ms: r.get(14)?,
        resolved_at_ms: r.get(15)?,
        pid: pid.and_then(|p| u32::try_from(p).ok()),
        process_name: r.get(17)?,
        executable_path: r.get(18)?,
    }))
}

/// Stores findings: a finding for a rule + subject with an active alert adds an occurrence
/// (and refreshes evidence and score); otherwise a new alert is created.
pub fn record_findings(conn: &mut Connection, findings: &[Finding]) -> StorageResult<RecordReport> {
    let tx = conn.transaction()?;
    let mut report = RecordReport::default();
    for f in findings {
        let trusted: bool = tx
            .query_row(
                "SELECT 1 FROM alert_suppressions WHERE rule_id = ?1 AND subject = ?2",
                params![f.rule.as_str(), f.subject],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if trusted {
            report.suppressed += 1;
            continue;
        }
        let signals = serde_json::to_string(&f.signals).unwrap_or_else(|_| "[]".into());
        let evidence = serde_json::to_string(&f.evidence).unwrap_or_else(|_| "[]".into());
        let active: Option<i64> = tx
            .query_row(
                "SELECT id FROM security_events
                  WHERE rule_id = ?1 AND subject = ?2 AND status IN ('open', 'acknowledged')
                  ORDER BY id DESC LIMIT 1",
                params![f.rule.as_str(), f.subject],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(id) = active {
            tx.execute(
                "UPDATE security_events
                    SET occurrences = occurrences + 1, last_seen_at = ?2, risk_score = ?3,
                        severity = ?4, signals_json = ?5, evidence_json = ?6
                  WHERE id = ?1",
                params![
                    id,
                    f.occurred_at_ms,
                    i64::from(f.score),
                    f.severity.as_str(),
                    signals,
                    evidence
                ],
            )?;
            report.repeated += 1;
            continue;
        }
        let process_id: Option<i64> = match (f.pid, f.process_created_at_ms) {
            (Some(pid), Some(created)) => tx
                .query_row(
                    "SELECT id FROM processes WHERE pid = ?1 AND created_at = ?2",
                    params![pid, created],
                    |r| r.get(0),
                )
                .optional()?,
            _ => None,
        };
        tx.execute(
            "INSERT INTO security_events
                 (process_id, rule_id, severity, risk_score, title, explanation, evidence_json,
                  suggested_action, status, dedup_key, occurred_at, subject, occurrences,
                  last_seen_at, signals_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'open', ?9, ?10, ?11, 1, ?10, ?12)
             ON CONFLICT(dedup_key) DO NOTHING",
            params![
                process_id,
                f.rule.as_str(),
                f.severity.as_str(),
                i64::from(f.score),
                f.title,
                f.explanation,
                evidence,
                f.suggested_action,
                format!("{}|{}|{}", f.rule.as_str(), f.subject, f.occurred_at_ms),
                f.occurred_at_ms,
                f.subject,
                signals,
            ],
        )?;
        if tx.changes() > 0 {
            report.created.push(tx.last_insert_rowid());
        }
    }
    tx.commit()?;
    Ok(report)
}

pub fn list_alerts(conn: &Connection, q: &AlertQuery) -> StorageResult<Vec<SecurityAlert>> {
    let mut sql = format!("{SELECT} WHERE 1 = 1");
    let mut args: Vec<Value> = Vec::new();
    if !q.statuses.is_empty() {
        sql.push_str(&format!(
            " AND s.status IN ({})",
            vec!["?"; q.statuses.len()].join(",")
        ));
        args.extend(q.statuses.iter().map(|s| Value::Text(s.as_str().into())));
    }
    if let Some(min) = q.min_severity {
        let allowed: Vec<&str> = [
            Severity::Informational,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ]
        .into_iter()
        .filter(|s| *s >= min)
        .map(Severity::as_str)
        .collect();
        sql.push_str(&format!(
            " AND s.severity IN ({})",
            vec!["?"; allowed.len()].join(",")
        ));
        args.extend(allowed.into_iter().map(|s| Value::Text(s.into())));
    }
    sql.push_str(" ORDER BY COALESCE(s.last_seen_at, s.occurred_at) DESC, s.id DESC LIMIT ?");
    args.push(Value::Integer(i64::from(q.limit)));
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(args), alert)?;
    let mut out = Vec::new();
    for r in rows {
        if let Some(a) = r? {
            out.push(a);
        }
    }
    Ok(out)
}

pub fn get_alert(conn: &Connection, id: i64) -> StorageResult<Option<SecurityAlert>> {
    Ok(conn
        .query_row(&format!("{SELECT} WHERE s.id = ?1"), [id], alert)
        .optional()?
        .flatten())
}

/// Active alerts about one executable (subject starts with its lower-cased path).
pub fn active_for_executable(conn: &Connection, path: &str) -> StorageResult<Vec<SecurityAlert>> {
    let key = path.to_lowercase();
    let mut stmt = conn.prepare(&format!(
        "{SELECT} WHERE s.status IN ('open', 'acknowledged')
           AND (s.subject = ?1 OR substr(s.subject, 1, length(?1) + 1) = ?1 || '|')
         ORDER BY s.id DESC LIMIT 20"
    ))?;
    let rows = stmt.query_map([key], alert)?;
    let mut out = Vec::new();
    for r in rows {
        if let Some(a) = r? {
            out.push(a);
        }
    }
    Ok(out)
}

/// Applies a user decision. Returns the updated alert, or `None` if it does not exist.
/// With `trust_subject`, the rule + subject is added to the suppressions.
pub fn decide(
    conn: &mut Connection,
    d: &AlertDecision,
    now_ms: i64,
) -> StorageResult<Option<SecurityAlert>> {
    let tx = conn.transaction()?;
    let current: Option<(String, Option<String>)> = tx
        .query_row(
            "SELECT rule_id, subject FROM security_events WHERE id = ?1",
            [d.id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((rule, subject)) = current else {
        return Ok(None);
    };
    let resolved_at = (!d.status.is_active()).then_some(now_ms);
    let note = d.note.as_deref().map(str::trim).filter(|n| !n.is_empty());
    let decision = match (d.trust_subject, note) {
        (true, Some(n)) => Some(format!("Trusted: {n}")),
        (true, None) => Some("Trusted".to_string()),
        (false, n) => n.map(String::from),
    };
    tx.execute(
        "UPDATE security_events SET status = ?2, user_decision = COALESCE(?3, user_decision),
                resolved_at = ?4
          WHERE id = ?1",
        params![d.id, d.status.as_str(), decision, resolved_at],
    )?;
    if d.trust_subject
        && let Some(subject) = &subject
    {
        tx.execute(
            "INSERT INTO alert_suppressions (rule_id, subject, reason, created_at)
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT(rule_id, subject) DO NOTHING",
            params![rule, subject, note, now_ms],
        )?;
    }
    tx.commit()?;
    get_alert(conn, d.id)
}

pub fn list_suppressions(conn: &Connection) -> StorageResult<Vec<Suppression>> {
    let mut stmt = conn.prepare(
        "SELECT id, rule_id, subject, reason, created_at FROM alert_suppressions ORDER BY id DESC",
    )?;
    let rows = stmt.query_map([], |r| {
        let rule: String = r.get(1)?;
        Ok(
            RuleId::parse(&rule).map(|rule| -> rusqlite::Result<Suppression> {
                Ok(Suppression {
                    id: r.get(0)?,
                    rule,
                    subject: r.get(2)?,
                    reason: r.get(3)?,
                    created_at_ms: r.get(4)?,
                })
            }),
        )
    })?;
    let mut out = Vec::new();
    for r in rows {
        if let Some(s) = r? {
            out.push(s?);
        }
    }
    Ok(out)
}

/// Removes a suppression; returns it so the engine can forget it too.
pub fn remove_suppression(conn: &Connection, id: i64) -> StorageResult<Option<Suppression>> {
    let found = list_suppressions(conn)?.into_iter().find(|s| s.id == id);
    if found.is_some() {
        conn.execute("DELETE FROM alert_suppressions WHERE id = ?1", [id])?;
    }
    Ok(found)
}

pub fn summary(conn: &Connection) -> StorageResult<SecuritySummary> {
    let mut s = SecuritySummary::default();
    let mut stmt = conn.prepare(
        "SELECT severity, COUNT(*) FROM security_events
          WHERE status IN ('open', 'acknowledged') GROUP BY severity",
    )?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
    for row in rows {
        let (sev, n) = row?;
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        s.active += n;
        match Severity::parse(&sev) {
            Some(Severity::Critical) => s.critical += n,
            Some(Severity::High) => s.high += n,
            Some(Severity::Medium) => s.medium += n,
            Some(Severity::Low) => s.low += n,
            _ => s.informational += n,
        }
    }
    s.last_alert_ms = conn.query_row(
        "SELECT MAX(COALESCE(last_seen_at, occurred_at)) FROM security_events",
        [],
        |r| r.get(0),
    )?;
    Ok(s)
}

/// (executable path, first seen, listened (protocol, port) pairs).
pub type ListenHistory = (String, i64, Vec<(Protocol, u16)>);

/// Listening history per executable path, for SEC-006: first time the executable was seen
/// and every (protocol, port) it listened on.
pub fn listen_profiles(conn: &Connection) -> StorageResult<Vec<ListenHistory>> {
    let mut first: HashMap<String, (String, i64)> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT executable_path, MIN(first_seen) FROM processes
              WHERE executable_path IS NOT NULL GROUP BY lower(executable_path)",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        for row in rows {
            let (path, t) = row?;
            first.insert(path.to_lowercase(), (path, t));
        }
    }
    let mut ports: HashMap<String, HashSet<(Protocol, u16)>> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT p.executable_path, c.protocol, c.local_port
               FROM connections c JOIN processes p ON p.id = c.process_id
              WHERE c.direction = 'listening' AND p.executable_path IS NOT NULL",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        for row in rows {
            let (path, proto, port) = row?;
            if let (Some(proto), Ok(port)) = (Protocol::parse(&proto), u16::try_from(port)) {
                ports
                    .entry(path.to_lowercase())
                    .or_default()
                    .insert((proto, port));
            }
        }
    }
    Ok(first
        .into_iter()
        .map(|(k, (path, t))| {
            let set = ports.remove(&k).unwrap_or_default();
            (path, t, set.into_iter().collect())
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;

    fn finding(rule: RuleId, subject: &str, score: u8, at: i64) -> Finding {
        Finding {
            rule,
            subject: subject.into(),
            title: "t".into(),
            explanation: "e".into(),
            suggested_action: "a".into(),
            signals: vec![RiskSignal::new("Executable is not signed", 15)],
            score,
            severity: Severity::from_score(score),
            evidence: vec![Evidence::new("Process", "x.exe (PID 1)")],
            pid: None,
            process_created_at_ms: None,
            occurred_at_ms: at,
        }
    }

    fn all(limit: u32) -> AlertQuery {
        AlertQuery {
            statuses: vec![],
            min_severity: None,
            limit,
        }
    }

    #[test]
    fn repeated_findings_add_occurrences_to_the_active_alert() {
        let db = Database::open_in_memory().unwrap();
        let r = db
            .with_conn(|c| {
                record_findings(c, &[finding(RuleId::UnsignedConnects, "c:\\x.exe", 40, 1)])
            })
            .unwrap();
        assert_eq!(r.created.len(), 1);
        let r = db
            .with_conn(|c| {
                record_findings(c, &[finding(RuleId::UnsignedConnects, "c:\\x.exe", 55, 9)])
            })
            .unwrap();
        assert_eq!(r.repeated, 1);
        let list = db.with_conn(|c| list_alerts(c, &all(10))).unwrap();
        assert_eq!(list.len(), 1);
        let a = &list[0];
        assert_eq!((a.occurrences, a.risk_score, a.last_seen_ms), (2, 55, 9));
        assert_eq!(a.severity, Severity::Medium);
        assert_eq!(a.signals.len(), 1);
        assert_eq!(a.evidence[0].value, "x.exe (PID 1)");
        let s = db.with_conn(|c| summary(c)).unwrap();
        assert_eq!((s.active, s.medium, s.last_alert_ms), (1, 1, Some(9)));
    }

    #[test]
    fn decisions_close_alerts_and_trust_suppresses_future_findings() {
        let db = Database::open_in_memory().unwrap();
        let id = db
            .with_conn(|c| record_findings(c, &[finding(RuleId::NewStartupItem, "fp", 40, 1)]))
            .unwrap()
            .created[0];
        let a = db
            .with_conn(|c| {
                decide(
                    c,
                    &AlertDecision {
                        id,
                        status: AlertStatus::Dismissed,
                        note: Some("my updater".into()),
                        trust_subject: true,
                    },
                    5,
                )
            })
            .unwrap()
            .unwrap();
        assert_eq!(a.status, AlertStatus::Dismissed);
        assert_eq!(a.resolved_at_ms, Some(5));
        assert_eq!(a.user_decision.as_deref(), Some("Trusted: my updater"));
        let r = db
            .with_conn(|c| record_findings(c, &[finding(RuleId::NewStartupItem, "fp", 40, 7)]))
            .unwrap();
        assert_eq!(r.suppressed, 1);
        let sup = db.with_conn(|c| list_suppressions(c)).unwrap();
        assert_eq!(sup.len(), 1);
        db.with_conn(|c| remove_suppression(c, sup[0].id)).unwrap();
        // After removing the trust, and with the old alert dismissed, a new alert is created.
        let r = db
            .with_conn(|c| record_findings(c, &[finding(RuleId::NewStartupItem, "fp", 40, 8)]))
            .unwrap();
        assert_eq!(r.created.len(), 1);
        let open = db
            .with_conn(|c| {
                list_alerts(
                    c,
                    &AlertQuery {
                        statuses: vec![AlertStatus::Open],
                        min_severity: Some(Severity::Medium),
                        limit: 10,
                    },
                )
            })
            .unwrap();
        assert_eq!(open.len(), 1);
        assert!(
            db.with_conn(|c| decide(
                c,
                &AlertDecision {
                    id: 999,
                    status: AlertStatus::Resolved,
                    note: None,
                    trust_subject: false
                },
                1
            ))
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn active_alerts_for_an_executable_match_path_subjects() {
        let db = Database::open_in_memory().unwrap();
        db.with_conn(|c| {
            record_findings(
                c,
                &[
                    finding(RuleId::UnsignedConnects, "c:\\a.exe", 40, 1),
                    finding(RuleId::NewProcessListens, "c:\\a.exe|tcp|80", 40, 1),
                    finding(RuleId::UnsignedConnects, "c:\\a.exe2", 40, 1),
                ],
            )
        })
        .unwrap();
        let v = db
            .with_conn(|c| active_for_executable(c, "C:\\A.exe"))
            .unwrap();
        assert_eq!(v.len(), 2);
    }
}
