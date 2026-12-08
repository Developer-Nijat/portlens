//! Application and module health, shown in the shell status bar, Dashboard and Settings.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::system::PrivilegeInfo;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum ModuleId {
    System,
    Storage,
    Network,
    Ports,
    Processes,
    Events,
    Privacy,
    Security,
    Firewall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum ModuleState {
    /// Working with full data.
    Active,
    /// Working, but some data is unavailable (e.g. permission limits).
    Degraded,
    /// Implemented but cannot run in this environment.
    Unavailable,
    /// Not implemented yet; scheduled for a later phase. No data is shown.
    Planned,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct ModuleStatus {
    pub id: ModuleId,
    pub name: String,
    pub state: ModuleState,
    /// Implementation phase the module belongs to (see docs/ROADMAP.md).
    pub phase: u8,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct DatabaseStatus {
    pub schema_version: u32,
    pub latest_schema_version: u32,
    pub journal_mode: String,
    pub foreign_keys: bool,
    pub integrity_ok: bool,
    #[ts(type = "number")]
    pub size_bytes: u64,
    /// Local file path of the database (stays on this machine).
    pub location: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct AppStatus {
    pub app_version: String,
    #[ts(type = "number")]
    pub started_at_ms: i64,
    /// `None` when the database could not be opened; the UI then shows PL-DB-001.
    pub database: Option<DatabaseStatus>,
    /// The database could not be opened because its file is damaged; the user may choose
    /// to keep it aside and start a new database (`recover_database`).
    pub database_recoverable: bool,
    pub privileges: Option<PrivilegeInfo>,
    pub modules: Vec<ModuleStatus>,
}
