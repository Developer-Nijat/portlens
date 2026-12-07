//! Rules PortLens created (`firewall_rules`) and the change log (`firewall_actions`).

use portlens_core::firewall::{
    ActionOutcome, FirewallActionRecord, FirewallOperation, FirewallRule, FwProfile, RuleSpec,
};
use rusqlite::{Connection, params};

use crate::error::StorageResult;

/// Records a rule PortLens created (after the helper reported success).
pub fn record_created(conn: &Connection, spec: &RuleSpec, now_ms: i64) -> StorageResult<()> {
    conn.execute(
        "INSERT INTO firewall_rules (windows_rule_name, display_name, executable_path, protocol,
                local_port, remote_address, direction, action, profile, enabled,
                created_at, updated_at)
         VALUES (?1, ?1, ?2, ?3, ?4, ?5, ?6, 'block', ?7, 1, ?8, ?8)
         ON CONFLICT(windows_rule_name) DO UPDATE SET
                enabled = 1, removed_at = NULL, updated_at = excluded.updated_at",
        params![
            spec.name,
            spec.application,
            spec.protocol.map(|p| p.label()),
            spec.local_port.map(|p| p.to_string()),
            spec.remote_address,
            spec.direction.as_db_str(),
            FwProfile::mask(&spec.profiles),
            now_ms,
        ],
    )?;
    Ok(())
}

/// Stores the state read back from Windows before a change (to support restoring it) and
/// the new enabled flag.
pub fn record_state(
    conn: &Connection,
    name: &str,
    previous: Option<&FirewallRule>,
    enabled: bool,
    now_ms: i64,
) -> StorageResult<()> {
    let previous = previous.and_then(|r| serde_json::to_string(r).ok());
    conn.execute(
        "UPDATE firewall_rules SET enabled = ?2, previous_state_json = COALESCE(?3, previous_state_json),
                updated_at = ?4
          WHERE windows_rule_name = ?1",
        params![name, enabled, previous, now_ms],
    )?;
    Ok(())
}

pub fn record_removed(
    conn: &Connection,
    name: &str,
    previous: Option<&FirewallRule>,
    now_ms: i64,
) -> StorageResult<()> {
    let previous = previous.and_then(|r| serde_json::to_string(r).ok());
    conn.execute(
        "UPDATE firewall_rules SET removed_at = ?2, updated_at = ?2,
                previous_state_json = COALESCE(?3, previous_state_json)
          WHERE windows_rule_name = ?1",
        params![name, now_ms, previous],
    )?;
    Ok(())
}

pub fn record_action(
    conn: &Connection,
    operation: FirewallOperation,
    rule_name: &str,
    outcome: ActionOutcome,
    message: &str,
    now_ms: i64,
) -> StorageResult<i64> {
    conn.execute(
        "INSERT INTO firewall_actions (operation, rule_name, outcome, message, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            operation.as_str(),
            rule_name,
            outcome.as_str(),
            message,
            now_ms
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Newest first.
pub fn list_actions(conn: &Connection, limit: u32) -> StorageResult<Vec<FirewallActionRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, operation, rule_name, outcome, message, created_at
           FROM firewall_actions ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map([limit], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, i64>(5)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (id, op, rule_name, outcome, message, at_ms) = row?;
        if let (Some(operation), Some(outcome)) = (
            FirewallOperation::parse(&op),
            ActionOutcome::parse(&outcome),
        ) {
            out.push(FirewallActionRecord {
                id,
                operation,
                rule_name,
                outcome,
                message,
                at_ms,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;
    use portlens_core::firewall::{FwDirection, PortProtocol, ResolvedTarget};

    fn spec() -> RuleSpec {
        RuleSpec::block(
            &ResolvedTarget::LocalPort {
                protocol: PortProtocol::Tcp,
                port: 8080,
            },
            FwDirection::Inbound,
            &[],
            1,
        )
    }

    #[test]
    fn rule_lifecycle_is_recorded() {
        let db = Database::open_in_memory().unwrap();
        let s = spec();
        db.with_conn(|c| record_created(c, &s, 10)).unwrap();
        db.with_conn(|c| record_state(c, &s.name, None, false, 20))
            .unwrap();
        db.with_conn(|c| record_removed(c, &s.name, None, 30))
            .unwrap();
        let (enabled, removed, port, profile, dir): (bool, Option<i64>, String, i64, String) = db
            .with_conn(|c| {
                Ok(c.query_row(
                    "SELECT enabled, removed_at, local_port, profile, direction FROM firewall_rules
                      WHERE windows_rule_name = ?1",
                    [&s.name],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )?)
            })
            .unwrap();
        assert!(!enabled);
        assert_eq!(removed, Some(30));
        assert_eq!(port, "8080");
        assert_eq!(profile, 7);
        assert_eq!(dir, "in");
    }

    #[test]
    fn actions_are_listed_newest_first() {
        let db = Database::open_in_memory().unwrap();
        db.with_conn(|c| {
            record_action(
                c,
                FirewallOperation::Create,
                "PortLens - a",
                ActionOutcome::Declined,
                "declined",
                1,
            )?;
            record_action(
                c,
                FirewallOperation::Remove,
                "PortLens - a",
                ActionOutcome::Verified,
                "removed",
                2,
            )
        })
        .unwrap();
        let list = db.with_conn(|c| list_actions(c, 10)).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].operation, FirewallOperation::Remove);
        assert_eq!(list[1].outcome, ActionOutcome::Declined);
    }
}
