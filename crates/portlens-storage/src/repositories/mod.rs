//! Repositories: one module per aggregate. Later phases add security
//! events, startup items and firewall rules.

pub mod activity;
pub mod connections;
pub mod firewall;
pub mod privacy;
pub mod processes;
pub mod security;
pub mod settings;
pub mod signatures;
