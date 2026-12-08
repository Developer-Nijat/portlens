//! Connection ownership, pragmas, integrity checking and migration on open.

use std::path::{Path, PathBuf};

use parking_lot::Mutex;
use portlens_core::status::DatabaseStatus;
use rusqlite::Connection;

use crate::error::{StorageError, StorageResult};
use crate::migrations::{self, MIGRATIONS, MigrationReport};

pub struct Database {
    conn: Mutex<Connection>,
    path: Option<PathBuf>,
}

impl Database {
    /// Opens (creating if needed) the database file, configures it, checks integrity and
    /// applies pending migrations.
    pub fn open(path: &Path, now_ms: i64) -> StorageResult<(Self, MigrationReport)> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .map_err(|e| StorageError::Pragma(format!("create data directory: {e}")))?;
        }
        let mut conn = Connection::open(path)?;
        configure(&conn, true)?;
        quick_check(&conn)?;
        let backup_path = path.to_path_buf();
        let report = migrations::run_with(&mut conn, MIGRATIONS, now_ms, |c, from| {
            backup(c, &backup_path, from, now_ms)
        })?;
        Ok((
            Self {
                conn: Mutex::new(conn),
                path: Some(path.to_path_buf()),
            },
            report,
        ))
    }

    /// In-memory database with the full schema, for tests.
    pub fn open_in_memory() -> StorageResult<Self> {
        let mut conn = Connection::open_in_memory()?;
        configure(&conn, false)?;
        migrations::run_with(&mut conn, MIGRATIONS, 0, |_, _| Ok(()))?;
        Ok(Self {
            conn: Mutex::new(conn),
            path: None,
        })
    }

    /// Runs `f` with exclusive access to the connection. Blocking: call off the UI thread.
    pub fn with_conn<T>(
        &self,
        f: impl FnOnce(&mut Connection) -> StorageResult<T>,
    ) -> StorageResult<T> {
        let mut guard = self.conn.lock();
        f(&mut guard)
    }

    pub fn status(&self) -> StorageResult<DatabaseStatus> {
        self.with_conn(|c| {
            let journal_mode: String = c.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
            let foreign_keys: i64 = c.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;
            let integrity_ok = quick_check(c).is_ok();
            let page_count: i64 = c.query_row("PRAGMA page_count", [], |r| r.get(0))?;
            let page_size: i64 = c.query_row("PRAGMA page_size", [], |r| r.get(0))?;
            Ok(DatabaseStatus {
                schema_version: migrations::current_version(c)?,
                latest_schema_version: migrations::latest_version(),
                journal_mode,
                foreign_keys: foreign_keys == 1,
                integrity_ok,
                size_bytes: u64::try_from(page_count.saturating_mul(page_size)).unwrap_or(0),
                location: self
                    .path
                    .as_ref()
                    .map_or_else(|| ":memory:".to_string(), |p| p.display().to_string()),
            })
        })
    }

    /// Moves WAL content into the main file and truncates the WAL. Called on shutdown.
    pub fn checkpoint(&self) -> StorageResult<()> {
        self.with_conn(|c| {
            c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
            Ok(())
        })
    }
}

/// Moves a damaged database file (and its `-wal` / `-shm` companions) aside as
/// `<stem>.damaged-<now_ms>.db` so that the next open creates a new database. Nothing is
/// deleted: the moved file stays in the same folder for manual recovery. Returns the new
/// path of the main file. Fails without changing anything if the main file cannot be moved
/// (for example while another program holds it open).
pub fn quarantine(path: &Path, now_ms: i64) -> StorageResult<PathBuf> {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("portlens");
    let target = path.with_file_name(format!("{stem}.damaged-{now_ms}.db"));
    if target.exists() {
        return Err(StorageError::File(format!(
            "{} already exists",
            target.display()
        )));
    }
    std::fs::rename(path, &target)
        .map_err(|e| StorageError::File(format!("move {}: {e}", path.display())))?;
    for suffix in ["-wal", "-shm"] {
        let mut from = path.as_os_str().to_owned();
        from.push(suffix);
        let from = PathBuf::from(from);
        if from.exists() {
            let mut to = target.as_os_str().to_owned();
            to.push(suffix);
            // A leftover WAL does not belong to the new file (SQLite rejects it by its
            // salt), so a failure here is logged by the caller, not fatal.
            std::fs::rename(&from, PathBuf::from(to))
                .map_err(|e| StorageError::File(format!("move {}: {e}", from.display())))?;
        }
    }
    Ok(target)
}

fn configure(conn: &Connection, file_backed: bool) -> StorageResult<()> {
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    if file_backed {
        let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(StorageError::Pragma(format!(
                "journal_mode is {mode}, expected wal"
            )));
        }
        // NORMAL is durable across application crashes in WAL mode; only an OS crash
        // can lose the last transactions, which is acceptable for monitoring history.
        conn.pragma_update(None, "synchronous", "NORMAL")?;
    }
    let fk: i64 = conn.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;
    if fk != 1 {
        return Err(StorageError::Pragma(
            "foreign_keys could not be enabled".into(),
        ));
    }
    Ok(())
}

fn quick_check(conn: &Connection) -> StorageResult<()> {
    let result: String = conn.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
    if result == "ok" {
        Ok(())
    } else {
        Err(StorageError::Integrity(result))
    }
}

fn backup(conn: &Connection, db_path: &Path, from_version: u32, now_ms: i64) -> StorageResult<()> {
    let stem = db_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("portlens");
    let target = db_path.with_file_name(format!("{stem}.v{from_version}-{now_ms}.bak.db"));
    conn.execute("VACUUM INTO ?1", [target.to_string_lossy().as_ref()])?;
    tracing::info!(target: "storage", from_version, "database backed up before destructive migration");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_database_uses_wal_and_foreign_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data").join("portlens.db");
        let (db, report) = Database::open(&path, 1).unwrap();
        assert_eq!(report.applied.len(), MIGRATIONS.len());
        assert!(path.exists(), "database file is created");

        let st = db.status().unwrap();
        assert_eq!(st.journal_mode, "wal");
        assert!(st.foreign_keys);
        assert!(st.integrity_ok);
        assert_eq!(st.schema_version, st.latest_schema_version);
        assert!(st.size_bytes > 0);
        db.checkpoint().unwrap();
    }

    #[test]
    fn reopening_applies_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("portlens.db");
        drop(Database::open(&path, 1).unwrap());
        let (_, report) = Database::open(&path, 2).unwrap();
        assert!(report.applied.is_empty());
        assert_eq!(report.from_version, migrations::latest_version());
    }

    #[test]
    fn corrupt_file_is_rejected_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("portlens.db");
        std::fs::write(
            &path,
            b"this is not a sqlite database at all, just garbage bytes....",
        )
        .unwrap();
        let before = std::fs::read(&path).unwrap();
        let err = Database::open(&path, 1).err().expect("garbage is rejected");
        assert!(err.is_corruption(), "reported as damage: {err}");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "corrupt file left untouched for recovery"
        );
    }

    #[test]
    fn quarantine_moves_files_aside_and_allows_a_fresh_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("portlens.db");
        std::fs::write(
            &path,
            b"garbage garbage garbage garbage garbage garbage garbage!",
        )
        .unwrap();
        std::fs::write(dir.path().join("portlens.db-wal"), b"wal").unwrap();
        let moved = quarantine(&path, 77).unwrap();
        assert_eq!(moved, dir.path().join("portlens.damaged-77.db"));
        assert!(moved.exists() && !path.exists());
        assert!(dir.path().join("portlens.damaged-77.db-wal").exists());
        assert!(!dir.path().join("portlens.db-wal").exists());
        let (db, report) = Database::open(&path, 78).unwrap();
        assert_eq!(report.applied.len(), MIGRATIONS.len());
        assert!(db.status().unwrap().integrity_ok);
        // Never overwrites an earlier quarantined file.
        drop(db);
        std::fs::write(dir.path().join("portlens.damaged-79.db"), b"x").unwrap();
        assert!(quarantine(&path, 79).is_err());
        assert!(path.exists());
    }

    #[test]
    fn healthy_or_locked_errors_are_not_corruption() {
        assert!(!StorageError::Pragma("x".into()).is_corruption());
        assert!(
            !StorageError::SchemaTooNew {
                found: 9,
                supported: 1
            }
            .is_corruption()
        );
        assert!(StorageError::Integrity("bad page".into()).is_corruption());
    }

    #[test]
    fn backup_writes_a_copy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("portlens.db");
        let (db, _) = Database::open(&path, 1).unwrap();
        db.with_conn(|c| backup(c, &path, 1, 42)).unwrap();
        assert!(dir.path().join("portlens.v1-42.bak.db").exists());
    }
}
