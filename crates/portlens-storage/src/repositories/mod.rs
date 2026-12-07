//! Repositories: one module per aggregate. Later phases add security
//! events, startup items, firewall rules and the signature cache.

pub mod connections;
pub mod processes;
pub mod settings;
