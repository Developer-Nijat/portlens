//! Windows implementations. Unsafe code is confined to small functions, each with a
//! `SAFETY` comment, and wrapped in safe types before leaving this module.

pub(crate) mod error;
pub(crate) mod etw;
pub(crate) mod file_intel;
pub(crate) mod handle;
pub(crate) mod network;
pub(crate) mod process;
pub(crate) mod registry;
pub(crate) mod system_info;
pub(crate) mod token;
