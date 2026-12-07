//! Conversion of Win32 failures into sanitized `AppError`s.

use portlens_core::error::{AppError, ErrorCode};
use windows::Win32::Foundation::WIN32_ERROR;

/// Builds an error naming the failing API and the Win32 error number. No user data is included.
pub(crate) fn win32_error(
    code: ErrorCode,
    api: &'static str,
    err: &windows::core::Error,
) -> AppError {
    // HRESULT_FROM_WIN32 keeps the Win32 code in the low 16 bits.
    let hresult = err.code().0;
    AppError::new(code, format!("{api} failed"))
        .with_detail(format!("{api}: HRESULT 0x{hresult:08X}"))
}

pub(crate) fn win32_status(code: ErrorCode, api: &'static str, status: WIN32_ERROR) -> AppError {
    AppError::new(code, format!("{api} failed"))
        .with_detail(format!("{api}: Win32 error {}", status.0))
}
