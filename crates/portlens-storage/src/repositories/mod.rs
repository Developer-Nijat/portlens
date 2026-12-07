//! Repositories: one module per aggregate. Later phases add connections, security
//! events, startup items, firewall rules and the signature cache.

pub mod processes;
pub mod settings;
