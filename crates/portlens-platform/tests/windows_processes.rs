//! Integration tests for process enumeration against the real Windows APIs.
#![cfg(windows)]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use portlens_core::error::ErrorCode;
use portlens_core::process::{ProcessStatus, RawProcess};
use portlens_core::system::CpuArchitecture;
use portlens_core::time::now_unix_ms;
use portlens_platform::process_provider;

fn find(list: &[RawProcess], pid: u32) -> Option<&RawProcess> {
    list.iter().find(|p| p.pid == pid)
}

#[test]
fn snapshot_contains_this_process_with_full_metadata() {
    let list = process_provider().snapshot().expect("snapshot");
    assert!(list.len() > 10, "a Windows system runs many processes");

    let me = find(&list, std::process::id()).expect("current process listed");
    assert_eq!(me.status, ProcessStatus::Running);
    let exe = std::env::current_exe().unwrap();
    assert_eq!(
        me.executable_path.as_deref().map(str::to_lowercase),
        Some(exe.display().to_string().to_lowercase())
    );
    let created = me.created_at_ms.expect("creation time of own process");
    assert!(created <= now_unix_ms() && created > now_unix_ms() - 3_600_000);
    assert!(me.thread_count >= 1);
    assert!(me.working_set_bytes.unwrap_or(0) > 0);
    assert!(me.private_bytes.unwrap_or(0) > 0);
    assert!(me.handle_count.unwrap_or(0) > 0);
    assert!(me.cpu_time_100ns.is_some());
}

#[test]
fn pseudo_and_system_processes_are_listed_not_dropped() {
    let list = process_provider().snapshot().expect("snapshot");
    let idle = find(&list, 0).expect("Idle listed");
    assert_eq!(idle.status, ProcessStatus::MetadataUnavailable);
    assert!(idle.created_at_ms.is_none(), "no fabricated creation time");
    assert!(find(&list, 4).is_some(), "System (PID 4) listed");
    // PIDs are unique within one snapshot.
    let mut pids: Vec<u32> = list.iter().map(|p| p.pid).collect();
    pids.sort_unstable();
    pids.dedup();
    assert_eq!(pids.len(), list.len());
}

#[test]
fn detects_child_start_and_exit_with_parent_link() {
    let provider = process_provider();
    let mut child = Command::new("ping")
        .args(["-n", "30", "127.0.0.1"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn ping");
    let pid = child.id();

    let list = provider.snapshot().expect("snapshot");
    let p = find(&list, pid).expect("child listed").clone();
    assert_eq!(p.parent_pid, std::process::id());
    assert!(p.name.eq_ignore_ascii_case("PING.EXE"), "{}", p.name);
    let me = find(&list, std::process::id()).unwrap();
    assert!(p.created_at_ms.unwrap() >= me.created_at_ms.unwrap());

    // Details are bound to the instance (pid + creation time).
    let d = provider.details(pid, p.created_at_ms).expect("details");
    assert!(
        d.user.is_some(),
        "own child's user is readable: {:?}",
        d.unavailable
    );
    assert_ne!(d.architecture, Some(CpuArchitecture::Unknown));
    let wrong = provider.details(pid, p.created_at_ms.map(|t| t - 1));
    assert_eq!(wrong.unwrap_err().code, ErrorCode::ProcessExited);

    child.kill().expect("kill child");
    child.wait().expect("reap child");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let list = provider.snapshot().expect("snapshot");
        if find(&list, pid).is_none_or(|q| q.created_at_ms != p.created_at_ms) {
            break;
        }
        assert!(Instant::now() < deadline, "exited child still listed");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        provider.details(pid, p.created_at_ms).unwrap_err().code,
        ErrorCode::ProcessExited
    );
}

#[test]
fn snapshot_is_fast_enough_for_the_refresh_interval() {
    let provider = process_provider();
    let _ = provider.snapshot();
    let start = Instant::now();
    provider.snapshot().expect("snapshot");
    let elapsed = start.elapsed();
    // The minimum process refresh interval is 2 s; a snapshot must take a small fraction.
    assert!(
        elapsed < Duration::from_millis(1_000),
        "snapshot took {elapsed:?}"
    );
}
