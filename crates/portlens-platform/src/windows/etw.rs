//! ETW availability probe.
//!
//! - `TdhEnumerateProviders` lists registered providers (works for every user).
//! - A real-time session is created with `StartTraceW` and stopped immediately with
//!   `ControlTraceW(EVENT_TRACE_CONTROL_STOP)`. No provider is enabled and no event is read:
//!   this only answers "may this user create a session?". Standard users normally get
//!   `ERROR_ACCESS_DENIED`.

use std::mem::{offset_of, size_of};

use portlens_core::error::{AppResult, ErrorCode};
use portlens_core::events::{ETW_PROVIDERS, EtwProviderStatus, EtwStatus, SessionAccess};
use portlens_core::ports::EtwProbe;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, NO_ERROR, WIN32_ERROR,
};
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, ControlTraceW, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, PROVIDER_ENUMERATION_INFO, StartTraceW, TRACE_PROVIDER_INFO,
    TdhEnumerateProviders, WNODE_FLAG_TRACED_GUID,
};
use windows::core::PCWSTR;

use super::error::win32_status;

pub struct WindowsEtw;

impl WindowsEtw {
    pub fn new() -> Self {
        Self
    }
}

fn registered_guids() -> AppResult<Vec<String>> {
    let mut size: u32 = 0;
    // SAFETY: size query with a null buffer.
    let status = unsafe { TdhEnumerateProviders(None, &mut size) };
    if status != ERROR_INSUFFICIENT_BUFFER.0 && status != NO_ERROR.0 {
        return Err(win32_status(
            ErrorCode::EtwProviderUnavailable,
            "TdhEnumerateProviders",
            WIN32_ERROR(status),
        ));
    }
    for _ in 0..4 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8) + 1];
        let mut len = u32::try_from(buf.len() * 8).unwrap_or(u32::MAX);
        // SAFETY: `buf` is 8-byte aligned and `len` bytes long.
        let status = unsafe { TdhEnumerateProviders(Some(buf.as_mut_ptr().cast()), &mut len) };
        if status == ERROR_INSUFFICIENT_BUFFER.0 {
            size = len;
            continue;
        }
        if status != NO_ERROR.0 {
            return Err(win32_status(
                ErrorCode::EtwProviderUnavailable,
                "TdhEnumerateProviders",
                WIN32_ERROR(status),
            ));
        }
        let total = buf.len() * 8;
        // SAFETY: the buffer starts with PROVIDER_ENUMERATION_INFO (aligned); the count is
        // clamped to the rows that fit in the buffer.
        let count = unsafe { (*buf.as_ptr().cast::<PROVIDER_ENUMERATION_INFO>()).NumberOfProviders }
            as usize;
        let off = offset_of!(PROVIDER_ENUMERATION_INFO, TraceProviderInfoArray);
        let fits = total.saturating_sub(off) / size_of::<TRACE_PROVIDER_INFO>();
        let base = buf.as_ptr().cast::<u8>();
        return Ok((0..count.min(fits))
            .map(|i| {
                // SAFETY: index bounded by `fits`; plain C struct read unaligned.
                let info = unsafe {
                    base.add(off + i * size_of::<TRACE_PROVIDER_INFO>())
                        .cast::<TRACE_PROVIDER_INFO>()
                        .read_unaligned()
                };
                format!("{:?}", info.ProviderGuid).to_lowercase()
            })
            .collect());
    }
    Err(win32_status(
        ErrorCode::EtwProviderUnavailable,
        "TdhEnumerateProviders",
        ERROR_INSUFFICIENT_BUFFER,
    ))
}

/// Tries to create (and immediately stops) an empty real-time session.
fn session_access() -> (SessionAccess, Option<String>) {
    let name: Vec<u16> = format!("PortLens-Probe-{}", std::process::id())
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // Properties are followed by space for the logger name (written by ETW).
    let total = size_of::<EVENT_TRACE_PROPERTIES>() + name.len() * 2 + 16;
    let mut buf = vec![0u64; total.div_ceil(8)];
    let props = buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
    // SAFETY: `buf` is zeroed, 8-byte aligned and large enough for the struct plus the name.
    unsafe {
        (*props).Wnode.BufferSize = u32::try_from(total).unwrap_or(u32::MAX);
        (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*props).Wnode.ClientContext = 1;
        (*props).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        (*props).LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    }
    let mut handle = CONTROLTRACE_HANDLE::default();
    // SAFETY: valid properties buffer and null-terminated name, both outliving the call.
    let status = unsafe { StartTraceW(&mut handle, PCWSTR(name.as_ptr()), props) };
    if status == NO_ERROR {
        // SAFETY: stopping the session just created, with the same buffer.
        let _ = unsafe {
            ControlTraceW(
                handle,
                PCWSTR(name.as_ptr()),
                props,
                EVENT_TRACE_CONTROL_STOP,
            )
        };
        return (SessionAccess::Allowed, None);
    }
    if status == ERROR_ACCESS_DENIED {
        return (
            SessionAccess::Denied,
            Some(
                "StartTraceW: access denied (administrator or Performance Log Users required)"
                    .into(),
            ),
        );
    }
    (
        SessionAccess::Failed,
        Some(format!("StartTraceW: Win32 error {}", status.0)),
    )
}

impl EtwProbe for WindowsEtw {
    fn probe(&self) -> AppResult<EtwStatus> {
        let registered = registered_guids()?;
        let providers = ETW_PROVIDERS
            .iter()
            .map(|(name, guid)| EtwProviderStatus {
                name: (*name).to_string(),
                guid: (*guid).to_string(),
                registered: registered.iter().any(|g| g == guid),
            })
            .collect();
        let (session_access, detail) = session_access();
        Ok(EtwStatus {
            providers,
            session_access,
            detail,
        })
    }
}
