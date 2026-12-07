//! SHA-256 and Authenticode verification of executables.
//!
//! - Embedded signatures are checked with `WinVerifyTrust(WINTRUST_ACTION_GENERIC_VERIFY_V2)`.
//! - Files without one are looked up in the Windows catalogs (`CryptCATAdmin*`), which is how
//!   most built-in Windows binaries are signed, and verified with `WTD_CHOICE_CATALOG`.
//! - Revocation is not checked online (`WTD_REVOKE_NONE`, `WTD_CACHE_ONLY_URL_RETRIEVAL`):
//!   PortLens makes no network requests.
//! - No UI is shown (`WTD_UI_NONE`). Files are only read.

use std::fs::File;
use std::io::Read;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::AsRawHandle;

use portlens_core::error::{AppError, AppResult, ErrorCode};
use portlens_core::ports::FileIntelProvider;
use portlens_core::signature::{
    FileStamp, MAX_HASH_BYTES, SignatureInfo, SignatureKind, SignatureStatus, to_hex,
};
use portlens_core::time::filetime_to_unix_ms;
use sha2::{Digest, Sha256};
use windows::Win32::Foundation::{HANDLE, HWND};
use windows::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows::Win32::Security::Cryptography::{
    BCRYPT_SHA256_ALGORITHM, CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
};
use windows::Win32::Security::WinTrust::{
    DRIVER_ACTION_VERIFY, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG,
    WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows::core::PCWSTR;

pub struct WindowsFileIntel;

impl WindowsFileIntel {
    pub fn new() -> Self {
        Self
    }
}

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn io_error(api: &'static str, e: &std::io::Error) -> AppError {
    let code = if e.kind() == std::io::ErrorKind::PermissionDenied {
        ErrorCode::ProcessAccessDenied
    } else {
        ErrorCode::SystemQueryFailed
    };
    AppError::new(code, format!("{api} failed")).with_detail(format!(
        "{api}: OS error {}",
        e.raw_os_error().unwrap_or(-1)
    ))
}

/// Publisher of the first signer, read from the verified trust state.
fn publisher(state: HANDLE) -> Option<String> {
    // SAFETY: `state` is a live hWVTStateData from a WTD_STATEACTION_VERIFY call that has not
    // been closed yet; the returned structures are owned by WinTrust and only read here,
    // with every pointer checked for null and the chain count checked before indexing.
    unsafe {
        let data = WTHelperProvDataFromStateData(state);
        if data.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(data, 0, false, 0);
        if signer.is_null() || (*signer).csCertChain == 0 || (*signer).pasCertChain.is_null() {
            return None;
        }
        let cert = (*(*signer).pasCertChain).pCert;
        if cert.is_null() {
            return None;
        }
        let mut buf = [0u16; 512];
        let n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buf));
        // n includes the terminating null; 1 means an empty name.
        let len = (n as usize).saturating_sub(1).min(buf.len());
        (len > 0).then(|| String::from_utf16_lossy(&buf[..len]))
    }
}

/// Runs WinVerifyTrust for `data` (file or catalog choice already filled in), returns the
/// HRESULT and the publisher, and always closes the trust state.
fn verify_with(data: &mut WINTRUST_DATA) -> (i32, Option<String>) {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    // SAFETY: `data` is a fully initialised WINTRUST_DATA whose union pointer refers to a
    // struct that outlives this call; HWND(-1)-style UI is disabled via WTD_UI_NONE and a
    // null HWND.
    let hr = unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut action,
            (data as *mut WINTRUST_DATA).cast(),
        )
    };
    let name = if hr == 0 {
        publisher(data.hWVTStateData)
    } else {
        None
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: closing the state opened above with the same structure.
    unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut action,
            (data as *mut WINTRUST_DATA).cast(),
        );
    }
    (hr, name)
}

fn base_data() -> WINTRUST_DATA {
    WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    }
}

fn result(hr: i32, kind: SignatureKind, publisher: Option<String>) -> SignatureInfo {
    let status = SignatureStatus::from_win_verify_trust(hr).unwrap_or(SignatureStatus::Unsigned);
    SignatureInfo {
        status,
        kind: if status == SignatureStatus::Unsigned {
            SignatureKind::None
        } else {
            kind
        },
        publisher,
        detail: (hr != 0).then(|| format!("WinVerifyTrust: 0x{:08X}", hr as u32)),
    }
}

fn verify_embedded(path_w: &[u16]) -> (i32, Option<String>) {
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path_w.as_ptr()),
        ..Default::default()
    };
    let mut data = base_data();
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.Anonymous = WINTRUST_DATA_0 { pFile: &mut file };
    verify_with(&mut data)
}

/// Catalog lookup and verification. `Ok(None)` means no catalog contains the file.
fn verify_catalog(path: &str, path_w: &[u16]) -> AppResult<Option<(i32, Option<String>)>> {
    let file = File::open(path).map_err(|e| io_error("CreateFileW", &e))?;
    let handle = HANDLE(file.as_raw_handle());

    let mut admin: isize = 0;
    // SAFETY: out-pointer to a local; subsystem GUID and algorithm name are static.
    unsafe {
        CryptCATAdminAcquireContext2(
            &mut admin,
            Some(&DRIVER_ACTION_VERIFY),
            BCRYPT_SHA256_ALGORITHM,
            None,
            None,
        )
    }
    .map_err(|e| {
        super::error::win32_error(
            ErrorCode::SystemQueryFailed,
            "CryptCATAdminAcquireContext2",
            &e,
        )
    })?;

    let out = (|| {
        let mut len: u32 = 0;
        // SAFETY: size query with a valid admin context and an open file handle.
        let _ =
            unsafe { CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut len, None, None) };
        if len == 0 || len > 64 {
            return Ok(None);
        }
        let mut hash = vec![0u8; len as usize];
        // SAFETY: `hash` has room for `len` bytes as reported by the size query.
        unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                admin,
                handle,
                &mut len,
                Some(hash.as_mut_ptr()),
                None,
            )
        }
        .map_err(|e| {
            super::error::win32_error(
                ErrorCode::SystemQueryFailed,
                "CryptCATAdminCalcHashFromFileHandle2",
                &e,
            )
        })?;
        hash.truncate(len as usize);

        // SAFETY: valid admin context and hash buffer; no previous catalog.
        let cat = unsafe { CryptCATAdminEnumCatalogFromHash(admin, &hash, None, None) };
        if cat == 0 {
            return Ok(None);
        }
        let mut info = CATALOG_INFO {
            cbStruct: size_of::<CATALOG_INFO>() as u32,
            ..Default::default()
        };
        // SAFETY: `cat` is a live catalog context; `info` is a properly sized out struct.
        let got = unsafe { CryptCATCatalogInfoFromContext(cat, &mut info, 0) };
        let verified = got.ok().map(|()| {
            let tag: Vec<u16> = to_hex(&hash)
                .to_uppercase()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let mut catalog = WINTRUST_CATALOG_INFO {
                cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                pcwszCatalogFilePath: PCWSTR(info.wszCatalogFile.as_ptr()),
                pcwszMemberTag: PCWSTR(tag.as_ptr()),
                pcwszMemberFilePath: PCWSTR(path_w.as_ptr()),
                hMemberFile: handle,
                pbCalculatedFileHash: hash.as_mut_ptr(),
                cbCalculatedFileHash: len,
                hCatAdmin: admin,
                ..Default::default()
            };
            let mut data = base_data();
            data.dwUnionChoice = WTD_CHOICE_CATALOG;
            data.Anonymous = WINTRUST_DATA_0 {
                pCatalog: &mut catalog,
            };
            verify_with(&mut data)
        });
        // SAFETY: releasing the catalog context obtained above, exactly once.
        unsafe {
            let _ = CryptCATAdminReleaseCatalogContext(admin, cat, 0);
        }
        Ok(verified)
    })();
    // SAFETY: releasing the admin context acquired above, exactly once.
    unsafe {
        let _ = CryptCATAdminReleaseContext(admin, 0);
    }
    drop(file);
    out
}

impl FileIntelProvider for WindowsFileIntel {
    fn stamp(&self, path: &str) -> AppResult<FileStamp> {
        let meta = std::fs::metadata(path).map_err(|e| io_error("GetFileAttributesExW", &e))?;
        Ok(FileStamp {
            size: meta.len(),
            modified_ms: filetime_to_unix_ms(meta.last_write_time()).unwrap_or(0),
        })
    }

    fn sha256(&self, path: &str) -> AppResult<String> {
        let mut file = File::open(path).map_err(|e| io_error("CreateFileW", &e))?;
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        if len > MAX_HASH_BYTES {
            return Err(
                AppError::new(ErrorCode::SystemQueryFailed, "File too large to hash").with_detail(
                    format!("{len} bytes exceeds the {MAX_HASH_BYTES}-byte limit"),
                ),
            );
        }
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = file.read(&mut buf).map_err(|e| io_error("ReadFile", &e))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(to_hex(&hasher.finalize()))
    }

    fn verify(&self, path: &str) -> AppResult<SignatureInfo> {
        // Fail early (and with a clear reason) when the file cannot be opened at all.
        File::open(path).map_err(|e| io_error("CreateFileW", &e))?;
        let path_w = wide(path);
        let (hr, name) = verify_embedded(&path_w);
        if SignatureStatus::from_win_verify_trust(hr).is_some() {
            return Ok(result(hr, SignatureKind::Embedded, name));
        }
        match verify_catalog(path, &path_w)? {
            Some((hr, name)) => Ok(result(hr, SignatureKind::Catalog, name)),
            None => Ok(SignatureInfo {
                status: SignatureStatus::Unsigned,
                kind: SignatureKind::None,
                publisher: None,
                detail: None,
            }),
        }
    }
}
