//! Read-only registry key access: open a key, enumerate values and subkeys.
//!
//! Keys are opened with `KEY_READ` only (plus an explicit 32/64-bit view when asked), and
//! closed on drop. Value data is bounded so a malformed or huge value cannot exhaust memory.

use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
    WIN32_ERROR,
};
use windows::Win32::System::Registry::{
    HKEY, KEY_READ, KEY_WOW64_64KEY, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_QWORD,
    REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegEnumKeyExW, RegEnumValueW,
    RegOpenKeyExW,
};
use windows::core::{HSTRING, PWSTR};

/// Registry view for keys that differ between 64-bit and 32-bit applications.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum View {
    Default,
    Wow64_64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RegValue {
    Sz(String),
    ExpandSz(String),
    Dword(u32),
    Qword(u64),
    Binary(Vec<u8>),
    Other,
}

impl RegValue {
    pub(crate) fn as_string(&self) -> Option<&str> {
        match self {
            Self::Sz(s) | Self::ExpandSz(s) => Some(s),
            _ => None,
        }
    }
    pub(crate) fn as_qword(&self) -> Option<u64> {
        match self {
            Self::Qword(v) => Some(*v),
            Self::Dword(v) => Some(u64::from(*v)),
            _ => None,
        }
    }
}

/// Why a key could not be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenError {
    NotFound,
    AccessDenied,
    Failed(u32),
}

impl OpenError {
    fn from_status(s: WIN32_ERROR) -> Self {
        if s == ERROR_FILE_NOT_FOUND {
            Self::NotFound
        } else if s == ERROR_ACCESS_DENIED {
            Self::AccessDenied
        } else {
            Self::Failed(s.0)
        }
    }
}

pub(crate) struct RegKey(HKEY);

const MAX_NAME_CHARS: u32 = 16_384;
const MAX_DATA_BYTES: u32 = 64 * 1024;

impl RegKey {
    pub(crate) fn open(root: HKEY, path: &str, view: View) -> Result<Self, OpenError> {
        let sam: REG_SAM_FLAGS = match view {
            View::Default => KEY_READ,
            View::Wow64_64 => KEY_READ | KEY_WOW64_64KEY,
        };
        let path = HSTRING::from(path);
        let mut key = HKEY::default();
        // SAFETY: `path` is a NUL-terminated wide string; `key` receives the handle.
        let status = unsafe { RegOpenKeyExW(root, &path, None, sam, &mut key) };
        if status != ERROR_SUCCESS {
            return Err(OpenError::from_status(status));
        }
        Ok(Self(key))
    }

    /// Opens a subkey of this key (same access rights).
    pub(crate) fn subkey(&self, name: &str) -> Result<Self, OpenError> {
        Self::open(self.0, name, View::Default)
    }

    /// All values (name, data). Values that cannot be read are skipped.
    pub(crate) fn values(&self) -> Vec<(String, RegValue)> {
        let mut out = Vec::new();
        let mut name = vec![0u16; MAX_NAME_CHARS as usize];
        let mut data = vec![0u8; MAX_DATA_BYTES as usize];
        for index in 0..10_000u32 {
            let mut name_len = MAX_NAME_CHARS;
            let mut data_len = MAX_DATA_BYTES;
            let mut kind = 0u32;
            // SAFETY: buffers are writable for the stated lengths; the API writes at most
            // `name_len` chars and `data_len` bytes and updates both.
            let status = unsafe {
                RegEnumValueW(
                    self.0,
                    index,
                    Some(PWSTR(name.as_mut_ptr())),
                    &mut name_len,
                    None,
                    Some(&mut kind),
                    Some(data.as_mut_ptr()),
                    Some(&mut data_len),
                )
            };
            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status == ERROR_MORE_DATA {
                continue; // oversized value: skipped by design
            }
            if status != ERROR_SUCCESS {
                break;
            }
            let n = (name_len as usize).min(name.len());
            let value_name = String::from_utf16_lossy(&name[..n]);
            let bytes = &data[..(data_len as usize).min(data.len())];
            out.push((value_name, decode(REG_VALUE_TYPE(kind), bytes)));
        }
        out
    }

    pub(crate) fn value(&self, name: &str) -> Option<RegValue> {
        self.values()
            .into_iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    pub(crate) fn subkey_names(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut name = vec![0u16; 512];
        for index in 0..10_000u32 {
            let mut len = name.len() as u32;
            // SAFETY: `name` is writable for `len` chars; the API updates `len`.
            let status = unsafe {
                RegEnumKeyExW(
                    self.0,
                    index,
                    Some(PWSTR(name.as_mut_ptr())),
                    &mut len,
                    None,
                    None,
                    None,
                    None,
                )
            };
            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status != ERROR_SUCCESS {
                break;
            }
            let n = (len as usize).min(name.len());
            out.push(String::from_utf16_lossy(&name[..n]));
        }
        out
    }
}

impl Drop for RegKey {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by `RegOpenKeyExW` and is closed exactly once.
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

fn utf16_string(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let end = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

fn decode(kind: REG_VALUE_TYPE, bytes: &[u8]) -> RegValue {
    match kind {
        k if k == REG_SZ => RegValue::Sz(utf16_string(bytes)),
        k if k == REG_EXPAND_SZ => RegValue::ExpandSz(utf16_string(bytes)),
        k if k == REG_DWORD && bytes.len() >= 4 => {
            RegValue::Dword(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        }
        k if k == REG_QWORD && bytes.len() >= 8 => {
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[..8]);
            RegValue::Qword(u64::from_le_bytes(b))
        }
        k if k == REG_BINARY => RegValue::Binary(bytes.to_vec()),
        _ => RegValue::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;

    #[test]
    fn reads_values_and_subkeys() {
        let key = RegKey::open(
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            View::Default,
        )
        .expect("CurrentVersion is readable");
        let name = key.value("ProductName").expect("ProductName exists");
        assert!(name.as_string().unwrap().contains("Windows"));
        assert!(key.value("CurrentMajorVersionNumber").unwrap().as_qword() == Some(10));
        let sub = RegKey::open(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft", View::Default).unwrap();
        assert!(sub.subkey_names().iter().any(|n| n == "Windows"));
    }

    #[test]
    fn missing_key_is_not_found() {
        assert_eq!(
            RegKey::open(
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\PortLens-Missing-Key",
                View::Default
            )
            .err(),
            Some(OpenError::NotFound)
        );
    }
}
