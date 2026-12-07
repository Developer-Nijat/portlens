//! Elevation state of the current process token.

use portlens_core::error::{AppResult, ErrorCode};
use portlens_core::system::{ElevationType, PrivilegeInfo};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_ELEVATION_TYPE, TOKEN_QUERY, TokenElevation,
    TokenElevationType, TokenElevationTypeDefault, TokenElevationTypeFull,
    TokenElevationTypeLimited,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::error::win32_error;
use super::handle::OwnedHandle;

pub(crate) fn current_privileges() -> AppResult<PrivilegeInfo> {
    let mut raw = HANDLE::default();
    // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no closing;
    // `raw` is a valid out pointer for the opened token handle.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) }
        .map_err(|e| win32_error(ErrorCode::SystemQueryFailed, "OpenProcessToken", &e))?;
    let token = OwnedHandle::new(raw);

    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    // SAFETY: the buffer is a TOKEN_ELEVATION and its exact size is passed.
    unsafe {
        GetTokenInformation(
            token.raw(),
            TokenElevation,
            Some((&raw mut elevation).cast()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    }
    .map_err(|e| {
        win32_error(
            ErrorCode::SystemQueryFailed,
            "GetTokenInformation(TokenElevation)",
            &e,
        )
    })?;

    let mut etype = TOKEN_ELEVATION_TYPE::default();
    // SAFETY: the buffer is a TOKEN_ELEVATION_TYPE and its exact size is passed.
    let etype_result = unsafe {
        GetTokenInformation(
            token.raw(),
            TokenElevationType,
            Some((&raw mut etype).cast()),
            std::mem::size_of::<TOKEN_ELEVATION_TYPE>() as u32,
            &mut returned,
        )
    };
    let elevation_type = match etype_result {
        Ok(()) => map_elevation_type(etype),
        Err(e) => {
            tracing::warn!(target: "platform", hresult = e.code().0, "TokenElevationType unavailable");
            ElevationType::Unknown
        }
    };

    Ok(PrivilegeInfo {
        is_elevated: elevation.TokenIsElevated != 0,
        elevation_type,
    })
}

fn map_elevation_type(t: TOKEN_ELEVATION_TYPE) -> ElevationType {
    if t == TokenElevationTypeDefault {
        ElevationType::Default
    } else if t == TokenElevationTypeFull {
        ElevationType::Full
    } else if t == TokenElevationTypeLimited {
        ElevationType::Limited
    } else {
        ElevationType::Unknown
    }
}
