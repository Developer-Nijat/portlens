use portlens_core::error::{AppError, ErrorCode};

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("integrity check failed: {0}")]
    Integrity(String),
    #[error("migration {version} ({name}) failed: {source}")]
    Migration {
        version: u32,
        name: &'static str,
        source: rusqlite::Error,
    },
    #[error("migration {version} was modified after it was applied (checksum mismatch)")]
    MigrationChecksum { version: u32 },
    #[error("database schema v{found} is newer than this build supports (v{supported})")]
    SchemaTooNew { found: u32, supported: u32 },
    #[error("could not configure connection: {0}")]
    Pragma(String),
    #[error("stored value is invalid: {0}")]
    InvalidValue(String),
    #[error("database file operation failed: {0}")]
    File(String),
}

impl StorageError {
    /// True when the database file itself is damaged or is not a SQLite database. Only
    /// then is "keep the damaged file aside and start a new database" offered; a locked
    /// file, a failed migration or a newer schema is never treated as damage.
    pub fn is_corruption(&self) -> bool {
        match self {
            Self::Integrity(_) => true,
            Self::Sqlite(rusqlite::Error::SqliteFailure(e, _)) => matches!(
                e.code,
                rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase
            ),
            _ => false,
        }
    }
}

impl From<StorageError> for AppError {
    fn from(e: StorageError) -> Self {
        let code = match e {
            StorageError::Migration { .. }
            | StorageError::MigrationChecksum { .. }
            | StorageError::SchemaTooNew { .. } => ErrorCode::DatabaseMigrationFailed,
            _ => ErrorCode::DatabaseUnavailable,
        };
        // SQLite messages contain no user data beyond table/column names.
        AppError::new(code, "The local database is unavailable").with_detail(e.to_string())
    }
}

pub type StorageResult<T> = Result<T, StorageError>;
