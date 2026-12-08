//! CSV export of the table the user is looking at.

use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};

use portlens_core::error::{AppError, ErrorCode};
use portlens_core::export::{ExportRequest, ExportResult, file_name, to_csv};
use portlens_core::time::now_unix_ms;

use super::blocking;

/// Writes the rows as CSV to the Downloads folder. The folder and file name are chosen
/// here (`PortLens-<kind>-<UTC time>.csv`); an existing file is never overwritten.
#[tauri::command]
pub async fn export_csv(request: ExportRequest) -> Result<ExportResult, AppError> {
    request.validate()?;
    blocking(move || {
        let dir = portlens_platform::downloads_folder().ok_or_else(|| {
            AppError::new(
                ErrorCode::SystemQueryFailed,
                "Windows did not report a Downloads folder for this account.",
            )
        })?;
        let csv = to_csv(&request);
        let now = now_unix_ms();
        for attempt in 0..20 {
            let path = dir.join(file_name(request.kind, now, attempt));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut f) => {
                    f.write_all(csv.as_bytes()).map_err(|e| write_failed(&e))?;
                    tracing::info!(target: "export", kind = request.kind.slug(), rows = request.rows.len(), "CSV exported");
                    return Ok(ExportResult {
                        path: path.display().to_string(),
                        rows: u32::try_from(request.rows.len()).unwrap_or(u32::MAX),
                        bytes: csv.len() as u64,
                    });
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(write_failed(&e)),
            }
        }
        Err(AppError::new(
            ErrorCode::SystemQueryFailed,
            "Could not find a free file name in the Downloads folder.",
        ))
    })
    .await
}

fn write_failed(e: &std::io::Error) -> AppError {
    AppError::new(
        ErrorCode::SystemQueryFailed,
        format!("The export file could not be written: {e}"),
    )
}
