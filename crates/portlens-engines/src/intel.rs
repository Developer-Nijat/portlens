//! Executable intelligence: SHA-256 + Authenticode per executable path, cached.
//!
//! - The cache key is the path; an entry is reused only while the file's size and
//!   last-write time are unchanged. Any change re-hashes and re-verifies the file, so a
//!   modified executable never keeps the old verdict (PRD phase 04 acceptance).
//! - Background scanning is budgeted (a few files per tick) so start-up stays light.
//! - Files that cannot be read are retried after [`RETRY_UNAVAILABLE_MS`], not every tick.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use parking_lot::Mutex;
use portlens_core::ports::FileIntelProvider;
use portlens_core::signature::{
    ExecutableInfo, SignatureInfo, SignatureKind, SignatureStatus, path_key,
};

pub const RETRY_UNAVAILABLE_MS: i64 = 10 * 60 * 1000;

pub struct IntelEngine {
    files: Arc<dyn FileIntelProvider>,
    cache: Mutex<HashMap<String, ExecutableInfo>>,
}

/// One inspection result. `computed` is true when the file was hashed/verified now (the
/// caller persists it); false when the cached entry was still valid.
#[derive(Debug, Clone)]
pub struct Inspection {
    pub info: ExecutableInfo,
    pub computed: bool,
}

fn unavailable(path: &str, detail: String, now_ms: i64) -> ExecutableInfo {
    ExecutableInfo {
        path: path.to_string(),
        sha256: None,
        size_bytes: None,
        modified_at_ms: None,
        signature: SignatureInfo {
            status: SignatureStatus::Unavailable,
            kind: SignatureKind::None,
            publisher: None,
            detail: Some(detail),
        },
        checked_at_ms: now_ms,
    }
}

impl IntelEngine {
    pub fn new(files: Arc<dyn FileIntelProvider>) -> Self {
        Self {
            files,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Loads persisted results (validated against the file on next use).
    pub fn seed(&self, entries: Vec<ExecutableInfo>) {
        let mut cache = self.cache.lock();
        for e in entries {
            cache.entry(path_key(&e.path)).or_insert(e);
        }
    }

    pub fn all(&self) -> Vec<ExecutableInfo> {
        let mut v: Vec<_> = self.cache.lock().values().cloned().collect();
        v.sort_by(|a, b| a.path.cmp(&b.path));
        v
    }

    pub fn cached(&self, path: &str) -> Option<ExecutableInfo> {
        self.cache.lock().get(&path_key(path)).cloned()
    }

    /// Returns the current facts for `path`, recomputing them if the file changed.
    pub fn inspect(&self, path: &str, now_ms: i64) -> Inspection {
        let key = path_key(path);
        let stamp = match self.files.stamp(path) {
            Ok(s) => s,
            Err(e) => {
                let info = unavailable(path, e.detail.unwrap_or(e.message), now_ms);
                self.cache.lock().insert(key, info.clone());
                return Inspection {
                    info,
                    computed: false,
                };
            }
        };
        if let Some(c) = self.cache.lock().get(&key)
            && c.stamp() == Some(stamp)
            && c.signature.status != SignatureStatus::Unavailable
        {
            return Inspection {
                info: c.clone(),
                computed: false,
            };
        }
        let sha256 = self.files.sha256(path);
        let signature = self.files.verify(path).unwrap_or_else(|e| SignatureInfo {
            status: SignatureStatus::Unavailable,
            kind: SignatureKind::None,
            publisher: None,
            detail: Some(e.detail.unwrap_or(e.message)),
        });
        let info = ExecutableInfo {
            path: path.to_string(),
            sha256: sha256.ok(),
            size_bytes: Some(stamp.size),
            modified_at_ms: Some(stamp.modified_ms),
            signature,
            checked_at_ms: now_ms,
        };
        self.cache.lock().insert(key, info.clone());
        Inspection {
            info,
            computed: true,
        }
    }

    /// Inspects paths that are unknown, changed, or unavailable for a while, up to
    /// `budget` files that need hashing. Returns the newly computed entries.
    pub fn scan<'a>(
        &self,
        paths: impl IntoIterator<Item = &'a str>,
        now_ms: i64,
        budget: usize,
    ) -> Vec<ExecutableInfo> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let mut spent = 0;
        for path in paths {
            if spent >= budget {
                break;
            }
            if !seen.insert(path_key(path)) {
                continue;
            }
            let cached = self.cached(path);
            if let Some(c) = &cached
                && c.signature.status == SignatureStatus::Unavailable
                && now_ms - c.checked_at_ms < RETRY_UNAVAILABLE_MS
            {
                continue;
            }
            // A cheap stamp check decides whether hashing is needed.
            if let Some(c) = &cached
                && c.signature.status != SignatureStatus::Unavailable
                && self.files.stamp(path).ok() == c.stamp()
            {
                continue;
            }
            spent += 1;
            let r = self.inspect(path, now_ms);
            if r.computed {
                out.push(r.info);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeFiles;

    fn engine() -> (Arc<FakeFiles>, IntelEngine) {
        let f = Arc::new(FakeFiles::default());
        (f.clone(), IntelEngine::new(f))
    }

    #[test]
    fn cache_is_reused_until_the_file_changes() {
        let (files, e) = engine();
        files.put(r"C:\a.exe", b"one", SignatureStatus::Valid, 10);
        let first = e.inspect(r"C:\a.exe", 1);
        assert!(first.computed);
        assert_eq!(first.info.signature.status, SignatureStatus::Valid);
        assert!(
            !e.inspect(r"C:\A.EXE", 2).computed,
            "case-insensitive cache hit"
        );
        assert_eq!(files.hash_calls(), 1);

        // Same path, new content and signature state: the old verdict must not be used.
        files.put(r"C:\a.exe", b"two!", SignatureStatus::Unsigned, 20);
        let again = e.inspect(r"C:\a.exe", 3);
        assert!(again.computed);
        assert_eq!(again.info.signature.status, SignatureStatus::Unsigned);
        assert_ne!(again.info.sha256, first.info.sha256);
    }

    #[test]
    fn seeded_entries_are_validated_against_the_file() {
        let (files, e) = engine();
        files.put(r"C:\b.exe", b"bbb", SignatureStatus::Valid, 10);
        let fresh = e.inspect(r"C:\b.exe", 1).info;
        let (files2, e2) = engine();
        files2.put(r"C:\b.exe", b"bbb", SignatureStatus::Valid, 10);
        e2.seed(vec![fresh.clone()]);
        assert!(!e2.inspect(r"C:\b.exe", 2).computed);
        files2.put(r"C:\b.exe", b"bbb", SignatureStatus::Valid, 11);
        assert!(
            e2.inspect(r"C:\b.exe", 3).computed,
            "mtime change invalidates"
        );
        drop(files);
    }

    #[test]
    fn unreadable_files_are_unavailable_and_not_retried_every_tick() {
        let (files, e) = engine();
        let r = e.inspect(r"C:\missing.exe", 1);
        assert_eq!(r.info.signature.status, SignatureStatus::Unavailable);
        assert!(!r.computed);
        assert!(e.scan([r"C:\missing.exe"], 2, 5).is_empty());
        files.put(r"C:\missing.exe", b"x", SignatureStatus::Valid, 1);
        assert!(
            e.scan([r"C:\missing.exe"], 3, 5).is_empty(),
            "within retry window"
        );
        assert_eq!(
            e.scan([r"C:\missing.exe"], RETRY_UNAVAILABLE_MS + 2, 5)
                .len(),
            1
        );
    }

    #[test]
    fn scan_respects_the_budget_and_skips_known_files() {
        let (files, e) = engine();
        for i in 0..5 {
            files.put(&format!(r"C:\p{i}.exe"), b"z", SignatureStatus::Valid, 1);
        }
        let paths: Vec<String> = (0..5).map(|i| format!(r"C:\p{i}.exe")).collect();
        let first = e.scan(paths.iter().map(String::as_str), 1, 2);
        assert_eq!(first.len(), 2);
        let second = e.scan(paths.iter().map(String::as_str), 2, 10);
        assert_eq!(second.len(), 3);
        assert!(e.scan(paths.iter().map(String::as_str), 3, 10).is_empty());
        assert_eq!(e.all().len(), 5);
    }
}
