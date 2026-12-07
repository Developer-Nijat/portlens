//! Local file logging. Logs never leave the machine and must not contain secrets,
//! command lines or file contents (PRD section 10).

use std::path::Path;

use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::{Builder, Rotation};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::writer::MakeWriterExt;

/// Initialises logging to `<log_dir>/portlens.YYYY-MM-DD.log` (14 files kept).
/// Returns the writer guard, which must live until shutdown so buffered lines are flushed.
pub fn init(log_dir: &Path) -> Option<WorkerGuard> {
    // The appender scans the directory for old files to prune, so it must exist first.
    if let Err(e) = std::fs::create_dir_all(log_dir) {
        eprintln!("PortLens: file logging disabled: {e}");
        return None;
    }
    let appender = match Builder::new()
        .rotation(Rotation::DAILY)
        .filename_prefix("portlens")
        .filename_suffix("log")
        .max_log_files(14)
        .build(log_dir)
    {
        Ok(a) => a,
        Err(e) => {
            eprintln!("PortLens: file logging disabled: {e}");
            return None;
        }
    };
    let (writer, guard) = tracing_appender::non_blocking(appender);
    let filter = EnvFilter::try_from_env("PORTLENS_LOG").unwrap_or_else(|_| EnvFilter::new("info"));

    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_target(true);
    let result = if cfg!(debug_assertions) {
        builder.with_writer(writer.and(std::io::stderr)).try_init()
    } else {
        builder.with_writer(writer).try_init()
    };
    if let Err(e) = result {
        eprintln!("PortLens: logger already initialised: {e}");
    }
    Some(guard)
}
