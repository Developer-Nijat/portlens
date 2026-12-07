//! Token queries: elevation state and owning user.

use portlens_core::error::{AppResult, ErrorCode};
use portlens_core::system::{ElevationType, PrivilegeInfo};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, HANDLE};
use windows::Win32::Security::{
    GetTokenInformation, LookupAccountSidW, SID_NAME_USE, TOKEN_ELEVATION, TOKEN_ELEVATION_TYPE,
    TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenElevationType, TokenElevationTypeDefault,
    TokenElevationTypeFull, TokenElevationTypeLimited, TokenUser,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{PCWSTR, PWSTR};

use super::error::win32_error;
use super::handle::OwnedHandle;

/// Opens the token of `process` for querying.
pub(crate) fn open_token(process: HANDLE) -> windows::core::Result<OwnedHandle> {
    let mut raw = HANDLE::default();
    // SAFETY: `process` is a valid process handle (or the current-process pseudo-handle)
    // and `raw` is a valid out pointer.
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw) }?;
    Ok(OwnedHandle::new(raw))
}

pub(crate) fn is_elevated(token: &OwnedHandle) -> windows::core::Result<bool> {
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
    }?;
    Ok(elevation.TokenIsElevated != 0)
}

fn elevation_type(token: &OwnedHandle) -> windows::core::Result<ElevationType> {
    let mut etype = TOKEN_ELEVATION_TYPE::default();
    let mut returned = 0u32;
    // SAFETY: the buffer is a TOKEN_ELEVATION_TYPE and its exact size is passed.
    unsafe {
        GetTokenInformation(
            token.raw(),
            TokenElevationType,
            Some((&raw mut etype).cast()),
            std::mem::size_of::<TOKEN_ELEVATION_TYPE>() as u32,
            &mut returned,
        )
    }?;
    Ok(map_elevation_type(etype))
}

/// `DOMAIN\name` of the token's user.
pub(crate) fn token_user(token: &OwnedHandle) -> windows::core::Result<String> {
    let mut needed = 0u32;
    // SAFETY: size probe with no buffer; fails with ERROR_INSUFFICIENT_BUFFER and sets `needed`.
    let probe = unsafe { GetTokenInformation(token.raw(), TokenUser, None, 0, &mut needed) };
    if let Err(e) = probe
        && e.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult()
    {
        return Err(e);
    }
    // u64 storage keeps the buffer suitably aligned for TOKEN_USER.
    let mut buf = vec![0u64; (needed as usize).div_ceil(8).max(1)];
    // SAFETY: `buf` is writable for at least `needed` bytes and properly aligned.
    unsafe {
        GetTokenInformation(
            token.raw(),
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )
    }?;
    // SAFETY: on success the buffer starts with a TOKEN_USER whose SID points into `buf`,
    // which stays alive until the end of this function.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };

    let (mut name_len, mut domain_len) = (0u32, 0u32);
    let mut use_ = SID_NAME_USE::default();
    // SAFETY: size probe; both lengths are written on ERROR_INSUFFICIENT_BUFFER.
    let probe = unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            sid,
            None,
            &mut name_len,
            None,
            &mut domain_len,
            &mut use_,
        )
    };
    if let Err(e) = probe
        && e.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult()
    {
        return Err(e);
    }
    let mut name = vec![0u16; name_len.max(1) as usize];
    let mut domain = vec![0u16; domain_len.max(1) as usize];
    // SAFETY: both buffers have the lengths reported by the probe; `sid` is still valid.
    unsafe {
        LookupAccountSidW(
            PCWSTR::null(),
            sid,
            Some(PWSTR(name.as_mut_ptr())),
            &mut name_len,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_len,
            &mut use_,
        )
    }?;
    let name = String::from_utf16_lossy(&name[..name_len as usize]);
    let domain = String::from_utf16_lossy(&domain[..domain_len as usize]);
    Ok(if domain.is_empty() {
        name
    } else {
        format!("{domain}\\{name}")
    })
}

pub(crate) fn current_privileges() -> AppResult<PrivilegeInfo> {
    // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no closing.
    let token = open_token(unsafe { GetCurrentProcess() })
        .map_err(|e| win32_error(ErrorCode::SystemQueryFailed, "OpenProcessToken", &e))?;
    let is_elevated = is_elevated(&token).map_err(|e| {
        win32_error(
            ErrorCode::SystemQueryFailed,
            "GetTokenInformation(TokenElevation)",
            &e,
        )
    })?;
    let elevation_type = elevation_type(&token).unwrap_or_else(|e| {
        tracing::warn!(target: "platform", hresult = e.code().0, "TokenElevationType unavailable");
        ElevationType::Unknown
    });
    Ok(PrivilegeInfo {
        is_elevated,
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
