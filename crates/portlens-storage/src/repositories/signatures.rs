//! `signature_cache` repository.
//!
//! Rows are keyed by `(file_path, file_hash)`: a changed file gets a new row, and only the
//! newest row per path is loaded, so an old verdict is never applied to new content.
//! Results without a hash (unreadable file) are not stored.

use portlens_core::signature::{ExecutableInfo, SignatureInfo, SignatureKind, SignatureStatus};
use rusqlite::{Connection, params};

use crate::error::StorageResult;

fn kind_str(k: SignatureKind) -> &'static str {
    match k {
        SignatureKind::Embedded => "embedded",
        SignatureKind::Catalog => "catalog",
        SignatureKind::None => "none",
    }
}

fn kind_parse(s: &str) -> SignatureKind {
    match s {
        "embedded" => SignatureKind::Embedded,
        "catalog" => SignatureKind::Catalog,
        _ => SignatureKind::None,
    }
}

/// `status` column: `<status>` or `<status>:<kind>`.
fn encode(s: &SignatureInfo) -> String {
    format!("{}:{}", s.status.as_str(), kind_str(s.kind))
}

/// Stores computed results; also fills `processes.sha256` of running rows of that path.
pub fn upsert(conn: &mut Connection, entries: &[ExecutableInfo]) -> StorageResult<usize> {
    let tx = conn.transaction()?;
    let mut n = 0;
    for e in entries {
        let (Some(hash), Some(size), Some(mtime)) = (&e.sha256, e.size_bytes, e.modified_at_ms)
        else {
            continue;
        };
        tx.execute(
            "INSERT INTO signature_cache
                 (file_path, file_hash, file_size, file_modified_at, status, publisher, checked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(file_path, file_hash) DO UPDATE SET
                 file_size = excluded.file_size,
                 file_modified_at = excluded.file_modified_at,
                 status = excluded.status,
                 publisher = excluded.publisher,
                 checked_at = excluded.checked_at",
            params![
                e.path,
                hash,
                i64::try_from(size).unwrap_or(i64::MAX),
                mtime,
                encode(&e.signature),
                e.signature.publisher,
                e.checked_at_ms
            ],
        )?;
        tx.execute(
            "UPDATE processes SET sha256 = ?2
              WHERE executable_path = ?1 COLLATE NOCASE AND status = 'running'",
            params![e.path, hash],
        )?;
        n += 1;
    }
    tx.commit()?;
    Ok(n)
}

/// Newest entry per path.
pub fn load_latest(conn: &Connection) -> StorageResult<Vec<ExecutableInfo>> {
    let mut stmt = conn.prepare(
        "SELECT s.file_path, s.file_hash, s.file_size, s.file_modified_at, s.status, s.publisher,
                s.checked_at
           FROM signature_cache s
          WHERE s.id = (SELECT s2.id FROM signature_cache s2
                         WHERE s2.file_path = s.file_path COLLATE NOCASE
                         ORDER BY s2.checked_at DESC, s2.id DESC LIMIT 1)",
    )?;
    let rows = stmt.query_map([], |r| {
        let status: String = r.get(4)?;
        let (st, kind) = status.split_once(':').unwrap_or((status.as_str(), "none"));
        let size: i64 = r.get(2)?;
        Ok(ExecutableInfo {
            path: r.get(0)?,
            sha256: Some(r.get(1)?),
            size_bytes: u64::try_from(size).ok(),
            modified_at_ms: Some(r.get(3)?),
            signature: SignatureInfo {
                status: SignatureStatus::parse(st).unwrap_or(SignatureStatus::Error),
                kind: kind_parse(kind),
                publisher: r.get(5)?,
                detail: None,
            },
            checked_at_ms: r.get(6)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;

    fn info(path: &str, hash: char, status: SignatureStatus, at: i64) -> ExecutableInfo {
        ExecutableInfo {
            path: path.into(),
            sha256: Some(hash.to_string().repeat(64)),
            size_bytes: Some(10),
            modified_at_ms: Some(at),
            signature: SignatureInfo {
                status,
                kind: SignatureKind::Catalog,
                publisher: Some("Microsoft Windows".into()),
                detail: None,
            },
            checked_at_ms: at,
        }
    }

    #[test]
    fn stores_and_loads_the_newest_entry_per_path() {
        let db = Database::open_in_memory().unwrap();
        db.with_conn(|c| {
            upsert(c, &[info(r"C:\a.exe", 'a', SignatureStatus::Valid, 1)])?;
            upsert(c, &[info(r"C:\A.exe", 'b', SignatureStatus::Invalid, 2)])?;
            let mut unreadable = info(r"C:\x.exe", 'c', SignatureStatus::Unavailable, 3);
            unreadable.sha256 = None;
            assert_eq!(upsert(c, &[unreadable])?, 0);
            let all = load_latest(c)?;
            assert_eq!(all.len(), 1);
            assert_eq!(all[0].signature.status, SignatureStatus::Invalid);
            assert_eq!(all[0].signature.kind, SignatureKind::Catalog);
            assert_eq!(all[0].sha256.as_deref().unwrap().chars().next(), Some('b'));
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn fills_the_hash_of_running_process_rows() {
        let db = Database::open_in_memory().unwrap();
        db.with_conn(|c| {
            c.execute(
                "INSERT INTO processes (pid, created_at, parent_pid, name, executable_path, status, first_seen, last_seen)
                 VALUES (1, 1, 0, 'a.exe', 'C:\\a.exe', 'running', 1, 1)",
                [],
            )?;
            upsert(c, &[info(r"c:\A.EXE", 'd', SignatureStatus::Valid, 1)])?;
            let h: String = c.query_row("SELECT sha256 FROM processes", [], |r| r.get(0))?;
            assert_eq!(h, "d".repeat(64));
            Ok(())
        })
        .unwrap();
    }
}
