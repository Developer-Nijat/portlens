//! PortLens core: the shared vocabulary of every layer.
//!
//! This crate has no operating-system dependencies. It defines:
//! - domain models and the DTOs that cross the Tauri IPC boundary (`system`, `process`,
//!   `settings`, `status`),
//! - the typed error model with stable `PL-*` codes (`error`),
//! - the "port" traits that platform adapters implement and engines consume (`ports`),
//! - time helpers shared by all layers (`time`).
//!
//! DTOs derive `ts_rs::TS`; `npm run bindings` regenerates `src/types/generated`.

pub mod error;
pub mod events;
pub mod export;
pub mod firewall;
pub mod network;
pub mod ports;
pub mod privacy;
pub mod process;
pub mod security;
pub mod settings;
pub mod signature;
pub mod status;
pub mod system;
pub mod time;

pub use error::{AppError, ErrorCode};
