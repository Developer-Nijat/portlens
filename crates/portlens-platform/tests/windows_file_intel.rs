//! Real SHA-256 and WinVerifyTrust checks against files on this machine.
#![cfg(windows)]

use std::path::PathBuf;

use portlens_core::signature::{SignatureKind, SignatureStatus};

fn intel() -> std::sync::Arc<dyn portlens_core::ports::FileIntelProvider> {
    portlens_platform::file_intel_provider()
}

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("portlens-intel-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

/// An embedded-signed Microsoft binary that ships with every WebView2 runtime.
fn embedded_signed() -> Option<PathBuf> {
    let root = PathBuf::from(r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application");
    std::fs::read_dir(root).ok()?.flatten().find_map(|e| {
        let p = e.path().join("msedgewebview2.exe");
        p.exists().then_some(p)
    })
}

#[test]
fn sha256_matches_a_known_vector_and_stamp_tracks_changes() {
    let p = tmp("abc.txt");
    std::fs::write(&p, b"abc").unwrap();
    let path = p.to_str().unwrap();
    assert_eq!(
        intel().sha256(path).unwrap(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let before = intel().stamp(path).unwrap();
    std::fs::write(&p, b"abcd").unwrap();
    let after = intel().stamp(path).unwrap();
    assert_eq!(before.size, 3);
    assert_ne!(before, after);
}

#[test]
fn catalog_signed_windows_binary_is_valid() {
    let s = intel().verify(r"C:\Windows\System32\notepad.exe").unwrap();
    assert_eq!(s.status, SignatureStatus::Valid, "{s:?}");
    assert!(
        s.publisher
            .as_deref()
            .is_some_and(|p| p.contains("Microsoft")),
        "{s:?}"
    );
}

#[test]
fn embedded_signature_is_valid_and_a_modified_copy_is_invalid() {
    let Some(signed) = embedded_signed() else {
        eprintln!("WebView2 runtime not found; skipped");
        return;
    };
    let s = intel().verify(signed.to_str().unwrap()).unwrap();
    assert_eq!(
        (s.status, s.kind),
        (SignatureStatus::Valid, SignatureKind::Embedded),
        "{s:?}"
    );
    assert!(s.publisher.is_some());

    let copy = tmp("tampered.exe");
    let mut bytes = std::fs::read(&signed).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xff;
    std::fs::write(&copy, &bytes).unwrap();
    let t = intel().verify(copy.to_str().unwrap()).unwrap();
    assert_eq!(t.status, SignatureStatus::Invalid, "{t:?}");
    assert!(
        t.publisher.is_none(),
        "no publisher is reported for a broken signature"
    );
}

#[test]
fn unsigned_build_output_is_unsigned_and_missing_file_errors() {
    let me = std::env::current_exe().unwrap();
    let s = intel().verify(me.to_str().unwrap()).unwrap();
    assert_eq!(
        (s.status, s.kind),
        (SignatureStatus::Unsigned, SignatureKind::None)
    );
    assert!(intel().verify(r"C:\definitely\missing\file.exe").is_err());
    assert!(intel().sha256(r"C:\definitely\missing\file.exe").is_err());
}
