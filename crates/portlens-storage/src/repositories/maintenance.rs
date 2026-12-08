//! Storage statistics for the retention panel.

use portlens_core::events::TableCount;
use rusqlite::Connection;

use crate::error::StorageResult;

/// Tables shown in the storage panel, with whether history retention prunes them.
/// Fixed names only: nothing from IPC reaches these statements.
pub const COUNTED_TABLES: [(&str, bool); 12] = [
    ("processes", true),
    ("process_events", true),
    ("connections", true),
    ("security_events", true),
    ("startup_events", true),
    ("startup_items", true),
    ("device_usage", true),
    ("signature_cache", false),
    ("alert_suppressions", false),
    ("firewall_rules", false),
    ("firewall_actions", false),
    ("app_settings", false),
];

/// Row count of every table in [`COUNTED_TABLES`].
pub fn table_counts(conn: &Connection) -> StorageResult<Vec<TableCount>> {
    COUNTED_TABLES
        .iter()
        .map(|(table, pruned)| {
            let rows: i64 =
                conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))?;
            Ok(TableCount {
                table: (*table).to_string(),
                rows: u64::try_from(rows).unwrap_or(0),
                pruned_by_retention: *pruned,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;

    #[test]
    fn every_counted_table_exists_and_starts_empty() {
        let db = Database::open_in_memory().unwrap();
        let counts = db.with_conn(|c| table_counts(c)).unwrap();
        assert_eq!(counts.len(), COUNTED_TABLES.len());
        assert!(
            counts
                .iter()
                .filter(|c| c.table != "app_settings")
                .all(|c| c.rows == 0)
        );
    }
}
