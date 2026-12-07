//! Versioned, embedded, checksummed schema migrations.
//!
//! Rules:
//! - Migrations are append-only. Never edit an applied migration; add a new one.
//!   The runner refuses to start if an applied migration's checksum changed.
//! - Each migration runs in its own transaction together with its `schema_migrations` row.
//! - A migration marked `destructive` (drops/rewrites data) triggers a `VACUUM INTO`
//!   backup of the database file before it runs.

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::{StorageError, StorageResult};

#[derive(Debug, Clone, Copy)]
pub struct Migration {
    pub version: u32,
    pub name: &'static str,
    pub sql: &'static str,
    pub destructive: bool,
}

pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "initial",
        sql: include_str!("../migrations/0001_initial.sql"),
        destructive: false,
    },
    Migration {
        version: 2,
        name: "connection_owner",
        sql: include_str!("../migrations/0002_connection_owner.sql"),
        destructive: false,
    },
    Migration {
        version: 3,
        name: "activity",
        sql: include_str!("../migrations/0003_activity.sql"),
        destructive: false,
    },
    Migration {
        version: 4,
        name: "privacy",
        sql: include_str!("../migrations/0004_privacy.sql"),
        destructive: false,
    },
    Migration {
        version: 5,
        name: "security",
        sql: include_str!("../migrations/0005_security.sql"),
        destructive: false,
    },
    Migration {
        version: 6,
        name: "firewall",
        sql: include_str!("../migrations/0006_firewall.sql"),
        destructive: false,
    },
];

pub fn latest_version() -> u32 {
    MIGRATIONS.last().map_or(0, |m| m.version)
}

/// FNV-1a 64-bit over the SQL text (line endings normalized), used to detect edits to
/// applied migrations. Not a security control: it guards against accidental drift.
pub fn checksum(sql: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in sql.replace("\r\n", "\n").bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

const BOOTSTRAP: &str = "CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    name       TEXT    NOT NULL,
    checksum   TEXT    NOT NULL,
    applied_at INTEGER NOT NULL
);";

pub fn current_version(conn: &Connection) -> StorageResult<u32> {
    conn.execute_batch(BOOTSTRAP)?;
    let v: Option<u32> = conn
        .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
            r.get(0)
        })
        .optional()?
        .flatten();
    Ok(v.unwrap_or(0))
}

/// What `run` did, for logging and tests.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct MigrationReport {
    pub from_version: u32,
    pub to_version: u32,
    pub applied: Vec<u32>,
    pub backup_created: bool,
}

/// Applies pending migrations from `list`. `backup` is invoked once, before the first
/// pending destructive migration, if the database already contains a schema.
pub fn run_with(
    conn: &mut Connection,
    list: &[Migration],
    now_ms: i64,
    mut backup: impl FnMut(&Connection, u32) -> StorageResult<()>,
) -> StorageResult<MigrationReport> {
    let from = current_version(conn)?;
    let supported = list.last().map_or(0, |m| m.version);
    if from > supported {
        return Err(StorageError::SchemaTooNew {
            found: from,
            supported,
        });
    }
    verify_applied_checksums(conn, list)?;

    let pending: Vec<&Migration> = list.iter().filter(|m| m.version > from).collect();
    let mut report = MigrationReport {
        from_version: from,
        to_version: from,
        ..Default::default()
    };
    if from > 0 && pending.iter().any(|m| m.destructive) {
        backup(conn, from)?;
        report.backup_created = true;
    }

    for m in pending {
        let tx = conn.transaction()?;
        tx.execute_batch(m.sql)
            .map_err(|source| StorageError::Migration {
                version: m.version,
                name: m.name,
                source,
            })?;
        tx.execute(
            "INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?1, ?2, ?3, ?4)",
            params![m.version, m.name, checksum(m.sql), now_ms],
        )?;
        tx.commit()?;
        tracing::info!(target: "storage", version = m.version, name = m.name, "migration applied");
        report.applied.push(m.version);
        report.to_version = m.version;
    }
    Ok(report)
}

fn verify_applied_checksums(conn: &Connection, list: &[Migration]) -> StorageResult<()> {
    let mut stmt = conn.prepare("SELECT version, checksum FROM schema_migrations")?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, u32>(0)?, r.get::<_, String>(1)?)))?;
    for row in rows {
        let (version, stored) = row?;
        if let Some(m) = list.iter().find(|m| m.version == version)
            && checksum(m.sql) != stored
        {
            return Err(StorageError::MigrationChecksum { version });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.pragma_update(None, "foreign_keys", "ON").unwrap();
        c
    }

    fn no_backup(_: &Connection, _: u32) -> StorageResult<()> {
        panic!("backup must not run")
    }

    #[test]
    fn versions_are_strictly_increasing() {
        let mut prev = 0;
        for m in MIGRATIONS {
            assert!(m.version > prev, "migration {} out of order", m.version);
            prev = m.version;
        }
    }

    #[test]
    fn applies_all_and_is_idempotent() {
        let mut c = mem();
        let r = run_with(&mut c, MIGRATIONS, 1, no_backup).unwrap();
        assert_eq!(r.from_version, 0);
        assert_eq!(r.to_version, latest_version());
        assert_eq!(r.applied.len(), MIGRATIONS.len());

        let again = run_with(&mut c, MIGRATIONS, 2, no_backup).unwrap();
        assert!(again.applied.is_empty());
        assert_eq!(current_version(&c).unwrap(), latest_version());
    }

    #[test]
    fn creates_every_required_table() {
        let mut c = mem();
        run_with(&mut c, MIGRATIONS, 1, no_backup).unwrap();
        for t in [
            "processes",
            "connections",
            "process_events",
            "security_events",
            "startup_items",
            "firewall_rules",
            "signature_cache",
            "app_settings",
            "schema_migrations",
        ] {
            let n: i64 = c
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
                    [t],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 1, "missing table {t}");
        }
    }

    #[test]
    fn detects_modified_applied_migration() {
        let mut c = mem();
        run_with(&mut c, MIGRATIONS, 1, no_backup).unwrap();
        let tampered: Vec<Migration> = MIGRATIONS
            .iter()
            .map(|m| Migration {
                sql: if m.version == 1 {
                    "CREATE TABLE x (a INTEGER);"
                } else {
                    m.sql
                },
                ..*m
            })
            .collect();
        let err = run_with(&mut c, &tampered, 2, no_backup).unwrap_err();
        assert!(matches!(
            err,
            StorageError::MigrationChecksum { version: 1 }
        ));
    }

    #[test]
    fn refuses_schema_from_newer_build() {
        let mut c = mem();
        run_with(&mut c, MIGRATIONS, 1, no_backup).unwrap();
        c.execute(
            "INSERT INTO schema_migrations VALUES (999, 'future', 'x', 1)",
            [],
        )
        .unwrap();
        let err = run_with(&mut c, MIGRATIONS, 2, no_backup).unwrap_err();
        assert!(matches!(err, StorageError::SchemaTooNew { found: 999, .. }));
    }

    #[test]
    fn failed_migration_rolls_back_completely() {
        let mut c = mem();
        let list = [
            Migration {
                version: 1,
                name: "ok",
                sql: "CREATE TABLE a (x INTEGER);",
                destructive: false,
            },
            Migration {
                version: 2,
                name: "broken",
                sql: "CREATE TABLE b (x INTEGER); THIS IS NOT SQL;",
                destructive: false,
            },
        ];
        let err = run_with(&mut c, &list, 1, no_backup).unwrap_err();
        assert!(matches!(err, StorageError::Migration { version: 2, .. }));
        assert_eq!(current_version(&c).unwrap(), 1);
        let b_exists: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name='b'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(b_exists, 0, "partial migration must be rolled back");
    }

    #[test]
    fn destructive_migration_triggers_backup_only_for_existing_schema() {
        let base = Migration {
            version: 1,
            name: "base",
            sql: "CREATE TABLE a (x INTEGER);",
            destructive: false,
        };
        let drop = Migration {
            version: 2,
            name: "drop",
            sql: "DROP TABLE a;",
            destructive: true,
        };

        // Fresh database: nothing to back up.
        let mut fresh = mem();
        let r = run_with(&mut fresh, &[base, drop], 1, no_backup).unwrap();
        assert!(!r.backup_created);

        // Existing v1 database: backup runs before v2.
        let mut c = mem();
        run_with(&mut c, &[base], 1, no_backup).unwrap();
        let mut backed_up_at = None;
        let r = run_with(&mut c, &[base, drop], 2, |_, v| {
            backed_up_at = Some(v);
            Ok(())
        })
        .unwrap();
        assert!(r.backup_created);
        assert_eq!(backed_up_at, Some(1));
    }

    #[test]
    fn checksum_ignores_line_ending_style() {
        assert_eq!(checksum("a\r\nb"), checksum("a\nb"));
        assert_ne!(checksum("a"), checksum("b"));
    }

    #[test]
    fn schema_enforces_process_identity_and_open_connection_uniqueness() {
        let mut c = mem();
        run_with(&mut c, MIGRATIONS, 1, no_backup).unwrap();
        let insert_proc = "INSERT INTO processes (pid, created_at, name, first_seen, last_seen) VALUES (?1, ?2, 'p', 0, 0)";
        c.execute(insert_proc, params![100, 1_000]).unwrap();
        // Same PID, different creation time: PID reuse is a different process.
        c.execute(insert_proc, params![100, 2_000]).unwrap();
        assert!(c.execute(insert_proc, params![100, 1_000]).is_err());

        let insert_conn = "INSERT INTO connections (fingerprint, protocol, local_address, local_port, state, first_seen, last_seen, closed_at)
                           VALUES ('fp', 'tcp', '127.0.0.1', 80, 'ESTABLISHED', 0, 0, ?1)";
        c.execute(insert_conn, params![Option::<i64>::None])
            .unwrap();
        assert!(
            c.execute(insert_conn, params![Option::<i64>::None])
                .is_err(),
            "duplicate open fingerprint"
        );
        c.execute("UPDATE connections SET closed_at = 5", [])
            .unwrap();
        c.execute(insert_conn, params![Option::<i64>::None])
            .expect("reopened tuple is a new row");
    }

    #[test]
    fn foreign_keys_are_enforced() {
        let mut c = mem();
        run_with(&mut c, MIGRATIONS, 1, no_backup).unwrap();
        let r = c.execute(
            "INSERT INTO connections (fingerprint, process_id, protocol, local_address, local_port, state, first_seen, last_seen)
             VALUES ('fp', 12345, 'tcp', '::1', 1, 'LISTEN', 0, 0)",
            [],
        );
        assert!(r.is_err(), "dangling process_id must be rejected");
    }
}
