//! Read-only registry helpers built on `RegGetValueW`.
//!
//! `RegGetValueW` with type restriction flags guarantees string results are
//! NUL-terminated and that the stored type matches, so malformed values are reported
//! as absent instead of being misread.

use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS};
use windows::Win32::System::Registry::{HKEY, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegGetValueW};
use windows::core::{HSTRING, PCWSTR};

/// Outcome of a registry read. `Missing` is a normal condition (value not present on
/// this Windows version); `Failed` carries the Win32 error number for diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RegRead<T> {
    Value(T),
    Missing,
    Failed(u32),
}

impl<T> RegRead<T> {
    pub(crate) fn ok(self) -> Option<T> {
        match self {
            Self::Value(v) => Some(v),
            Self::Missing | Self::Failed(_) => None,
        }
    }
}

const MAX_STRING_BYTES: u32 = 64 * 1024;

pub(crate) fn read_string(root: HKEY, subkey: &str, value: &str) -> RegRead<String> {
    let subkey = HSTRING::from(subkey);
    let value = HSTRING::from(value);
    let mut size_bytes: u32 = 0;

    // SAFETY: subkey/value are valid NUL-terminated wide strings that outlive the call;
    // passing no data buffer asks only for the required size in `size_bytes`.
    let status = unsafe {
        RegGetValueW(
            root,
            PCWSTR(subkey.as_ptr()),
            PCWSTR(value.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            None,
            Some(&mut size_bytes),
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return RegRead::Missing;
    }
    if status != ERROR_SUCCESS {
        return RegRead::Failed(status.0);
    }

    // The value may grow between the two calls; retry a few times on ERROR_MORE_DATA.
    for _ in 0..3 {
        if size_bytes == 0 || size_bytes > MAX_STRING_BYTES {
            return RegRead::Failed(ERROR_MORE_DATA.0);
        }
        let mut buf: Vec<u16> = vec![0; (size_bytes as usize).div_ceil(2)];
        let mut len = size_bytes;
        // SAFETY: `buf` is writable for `len` bytes; RegGetValueW writes at most `len`
        // bytes and updates `len` with the number written (including the NUL).
        let status = unsafe {
            RegGetValueW(
                root,
                PCWSTR(subkey.as_ptr()),
                PCWSTR(value.as_ptr()),
                RRF_RT_REG_SZ,
                None,
                Some(buf.as_mut_ptr().cast()),
                Some(&mut len),
            )
        };
        if status == ERROR_MORE_DATA {
            size_bytes = len;
            continue;
        }
        if status == ERROR_FILE_NOT_FOUND {
            return RegRead::Missing;
        }
        if status != ERROR_SUCCESS {
            return RegRead::Failed(status.0);
        }
        let chars = (len as usize / 2).min(buf.len());
        let s = &buf[..chars];
        let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
        return RegRead::Value(String::from_utf16_lossy(&s[..end]));
    }
    RegRead::Failed(ERROR_MORE_DATA.0)
}

pub(crate) fn read_dword(root: HKEY, subkey: &str, value: &str) -> RegRead<u32> {
    let subkey = HSTRING::from(subkey);
    let value = HSTRING::from(value);
    let mut data: u32 = 0;
    let mut len = std::mem::size_of::<u32>() as u32;
    // SAFETY: `data` is a writable u32 and `len` states its exact size.
    let status = unsafe {
        RegGetValueW(
            root,
            PCWSTR(subkey.as_ptr()),
            PCWSTR(value.as_ptr()),
            RRF_RT_REG_DWORD,
            None,
            Some((&raw mut data).cast()),
            Some(&mut len),
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        RegRead::Missing
    } else if status != ERROR_SUCCESS {
        RegRead::Failed(status.0)
    } else {
        RegRead::Value(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;

    const NT_CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

    #[test]
    fn reads_real_string_and_dword() {
        let build = read_string(HKEY_LOCAL_MACHINE, NT_CURRENT_VERSION, "CurrentBuildNumber");
        let build = build
            .ok()
            .expect("CurrentBuildNumber exists on every Windows 10/11");
        assert!(build.parse::<u32>().unwrap() >= 10_240);

        let major = read_dword(
            HKEY_LOCAL_MACHINE,
            NT_CURRENT_VERSION,
            "CurrentMajorVersionNumber",
        );
        assert_eq!(major, RegRead::Value(10));
    }

    #[test]
    fn missing_value_is_reported_as_missing() {
        let r = read_string(
            HKEY_LOCAL_MACHINE,
            NT_CURRENT_VERSION,
            "PortLensDoesNotExist_9f1c",
        );
        assert_eq!(r, RegRead::Missing);
    }

    #[test]
    fn type_mismatch_is_not_misread() {
        // CurrentMajorVersionNumber is a DWORD; reading it as a string must fail, not guess.
        let r = read_string(
            HKEY_LOCAL_MACHINE,
            NT_CURRENT_VERSION,
            "CurrentMajorVersionNumber",
        );
        assert!(matches!(r, RegRead::Failed(_)));
    }
}
