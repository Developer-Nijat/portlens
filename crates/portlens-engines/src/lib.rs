//! PortLens engines: business logic that sits between the IPC commands and the
//! platform adapters. Engines only see `portlens_core::ports` traits, so every engine
//! is unit-testable with fakes. Later phases add privacy, security, firewall and event
//! engines here.

pub mod explain;
pub mod firewall;
pub mod intel;
pub mod network;
pub mod privacy;
pub mod process;
pub mod security;
pub mod system;

#[cfg(test)]
pub(crate) mod testing;
