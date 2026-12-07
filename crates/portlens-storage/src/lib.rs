//! SQLite persistence for PortLens.
//!
//! - [`Database`] owns the connection, applies connection pragmas (foreign keys, WAL),
//!   verifies integrity and runs versioned migrations on open.
//! - [`migrations`] holds the embedded, checksummed migration list.
//! - [`repositories`] contains one module per aggregate.
//!
//! All calls are blocking; callers must run them off the UI thread.

pub mod database;
pub mod error;
pub mod migrations;
pub mod repositories;

pub use database::Database;
pub use error::StorageError;
