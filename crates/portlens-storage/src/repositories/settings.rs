//! `app_settings` repository: one JSON value per key.

use portlens_core::settings::AppSettings;
use rusqlite::{Connection, params};

use crate::error::{StorageError, StorageResult};

/// Loads settings; missing or invalid rows fall back to defaults (and are logged).
pub fn load(conn: &Connection) -> StorageResult<AppSettings> {
    let mut stmt = conn.prepare("SELECT key, value_json FROM app_settings")?;
    let rows: Vec<(String, serde_json::Value)> = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .filter_map(|row| match row {
            Ok((k, v)) => match serde_json::from_str(&v) {
                Ok(json) => Some(Ok((k, json))),
                Err(_) => {
                    tracing::warn!(target: "storage", key = %k, "ignoring unparsable setting");
                    None
                }
            },
            Err(e) => Some(Err(e)),
        })
        .collect::<Result<_, _>>()?;
    let (settings, ignored) = AppSettings::from_entries(rows.iter().map(|(k, v)| (k.as_str(), v)));
    for key in ignored {
        tracing::warn!(target: "storage", key = %key, "ignoring out-of-range setting; using default");
    }
    Ok(settings)
}

/// Validates and stores all settings atomically.
pub fn save(conn: &mut Connection, settings: &AppSettings, now_ms: i64) -> StorageResult<()> {
    settings
        .validate()
        .map_err(|e| StorageError::InvalidValue(e.detail.unwrap_or(e.message)))?;
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO app_settings (key, value_json, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
             WHERE app_settings.value_json IS NOT excluded.value_json",
        )?;
        for (key, value) in settings.to_entries() {
            stmt.execute(params![key, value.to_string(), now_ms])?;
        }
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;
    use portlens_core::settings::keys;

    #[test]
    fn empty_table_yields_defaults() {
        let db = Database::open_in_memory().unwrap();
        let s = db.with_conn(|c| load(c)).unwrap();
        assert_eq!(s, AppSettings::default());
    }

    #[test]
    fn save_then_load_round_trips() {
        let db = Database::open_in_memory().unwrap();
        let s = AppSettings {
            network_refresh_secs: 4,
            retention_days: 90,
            notifications_enabled: false,
            ..AppSettings::default()
        };
        db.with_conn(|c| save(c, &s, 10)).unwrap();
        assert_eq!(db.with_conn(|c| load(c)).unwrap(), s);
    }

    #[test]
    fn save_rejects_invalid_settings_and_keeps_old_values() {
        let db = Database::open_in_memory().unwrap();
        db.with_conn(|c| save(c, &AppSettings::default(), 1))
            .unwrap();
        let bad = AppSettings {
            retention_days: 0,
            ..AppSettings::default()
        };
        assert!(db.with_conn(|c| save(c, &bad, 2)).is_err());
        assert_eq!(db.with_conn(|c| load(c)).unwrap(), AppSettings::default());
    }

    #[test]
    fn unchanged_values_keep_their_timestamp() {
        let db = Database::open_in_memory().unwrap();
        db.with_conn(|c| save(c, &AppSettings::default(), 1))
            .unwrap();
        db.with_conn(|c| save(c, &AppSettings::default(), 99))
            .unwrap();
        let ts: i64 = db
            .with_conn(|c| {
                Ok(c.query_row(
                    "SELECT updated_at FROM app_settings WHERE key = ?1",
                    [keys::RETENTION_DAYS],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        assert_eq!(ts, 1);
    }

    #[test]
    fn corrupt_row_falls_back_to_default() {
        let db = Database::open_in_memory().unwrap();
        db.with_conn(|c| {
            c.execute(
                "INSERT INTO app_settings VALUES (?1, '999', 1)",
                [keys::NETWORK_REFRESH_SECS],
            )?;
            Ok(())
        })
        .unwrap();
        let s = db.with_conn(|c| load(c)).unwrap();
        assert_eq!(
            s.network_refresh_secs,
            AppSettings::default().network_refresh_secs
        );
    }
}
