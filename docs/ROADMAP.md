# Roadmap and implementation checklist

Each phase: inspect the repo and docs, write a short plan, implement only that phase, then run
`npm run verify` and a Windows build, and update this checklist.

## Phase 1: Bootstrap, architecture, design system, SQLite (done)

- [x] Git repository, workspace layout, pinned dependencies (npm exact, Cargo `=`)
- [x] Layered Rust crates: core, platform, storage, engines, app
- [x] Typed error model with stable `PL-*` codes
- [x] DTOs generated to TypeScript (ts-rs)
- [x] SQLite: WAL, foreign keys, integrity check, versioned checksummed migrations, backup hook
- [x] Initial schema: all 9 tables, identity/fingerprint/dedup constraints, indexes
- [x] Settings repository with validation
- [x] System information module (OS, hardware, memory, CPU deltas, uptime, elevation) on real Windows APIs
- [x] Background scheduler + `portlens://system-metrics` events
- [x] Tauri capabilities allow-list, CSP, no plugins
- [x] Design system tokens and components; app shell with sidebar, top bar, status bar
- [x] Dashboard and Settings with real data; other views show honest planned states
- [x] Unit + real-API integration tests; lint, format, typecheck; Windows debug build verified

## Phase 2: Process engine (done)

- [x] Toolhelp enumeration, PID + parent PID, executable path, creation time
- [x] Process identity `(PID, creation time)`; parent resolution detects PID reuse
- [x] Access-denied / exited / metadata-unavailable states, reported per process
- [x] Per-process CPU (delta against system time) and memory, threads, handles, session
      (moved here from phase 4, as PRD phase 02 lists process CPU/RAM)
- [x] On-demand details: token user, elevation, architecture (`IsWow64Process2`)
- [x] Lifecycle diffing (start/exit) against a silent baseline; `processes` and
      `process_events` persistence with dedup keys; no command lines stored
- [x] Per-task scheduler workers (metrics, processes) with failure-streak error events
- [x] Processes view: filterable/sortable table, access filter, pause, detail panel with
      children, recent starts/exits; Dashboard process KPI; module status reports limits
- [x] Unit tests (identity, parent resolution, diffing, CPU, repository) and real-API
      integration tests (own process, System/Idle, child start/exit, snapshot < 1 s)

## Phase 3: Network engine (done)

- [x] `GetExtendedTcpTable` / `GetExtendedUdpTable`, IPv4 + IPv6, owner PID; a failed table
      is reported, the others still shown
- [x] Connection fingerprint (protocol, endpoints, owner PID, ordinal for duplicate tuples);
      TIME_WAIT with PID 0 continues the same connection
- [x] Snapshot comparison with a silent baseline; opened/closed events; `connections`
      persistence (open, state change, close; continued across restarts)
- [x] Direction (inbound / outbound / listening) when determinable; address scope
- [x] Listening ports and UDP endpoints, port-to-process mapping, port history
      (migration 0002 keeps owner PID and name on each row)
- [x] `listening_opened` / `listening_closed` process events
- [x] Network Monitor (filters, detail, recent events), Port Manager (history, process link),
      process detail network section, dashboard KPIs, module status

## Phase 4: Process intelligence (done)

- [x] SHA-256 of executables (streamed, 512 MiB limit)
- [x] Authenticode: embedded signature, then Windows catalog; no online revocation check
- [x] Publisher from the signer certificate
- [x] Signature cache (memory + `signature_cache`), invalidated by size/mtime change,
      keyed by path + hash so a modified file never reuses the old verdict
- [x] Budgeted background scan of running executables; `processes.sha256` filled in
- [x] On-demand check by process instance (IPC never takes a file path)
- [x] Signature column, executable details, publisher in Port Manager
- [x] Process resource metrics and associated connections (delivered in phases 2 and 3)

## Phase 5: Event engine (done)

- [x] Event sources: snapshot comparison (primary) for process starts/exits, listening port
      changes and TCP connections opened/closed; events are de-duplicated by `dedup_key`
- [x] ETW discovery: provider registration (`TdhEnumerateProviders`) and real-time session
      permission probe (`StartTraceW`, stopped at once); denied for standard users and shown
      as PL-ETW-001 with the snapshot fallback. Consuming ETW events is not implemented
- [x] Activity timeline over the history tables: type filters, time range, search, paging,
      exact vs detection time marked
- [x] Hourly activity statistics (24 h dashboard chart, FR-008)
- [x] Retention cleanup in batches of 2000 rows at start-up and hourly; open alerts are kept
- [x] Migration 0003: `connections.baseline` so connections already open at start-up are not
      reported as new; owner backfill for sockets opened before the process snapshot saw
      their process

## Phase 6: Privacy engine (done)

- [x] Startup adapters: Run/RunOnce (HKCU, HKLM 64-bit and WOW6432Node), Startup folders
      (shortcut targets resolved), Task Scheduler tasks with a logon or boot trigger
- [x] Enabled state from `StartupApproved` (registry, folders) and the task flag
- [x] Each source reports its availability (read, not present, access denied, failed); an
      unreadable source never makes its items look removed
- [x] Change detection (added, removed, changed command), including changes made while
      PortLens was not running; history in `startup_items` / `startup_events`
- [x] Publisher and signature of startup executables (background hashing/verification)
- [x] Camera/microphone ConsentStore metadata: per-app last session, user and device
      setting, "in use"; sessions whose program is no longer running are marked stale;
      sessions kept in `device_usage`
- [x] Privacy Monitor view, dashboard KPIs, timeline kinds for startup changes and device use

## Phase 7: Security engine (done)

- [x] Rule engine SEC-001 to SEC-006 on observations pushed by the workers: new outbound TCP
      connections, new TCP listeners (both after the baseline) and startup changes
- [x] Deterministic risk score: rule base weight plus weighted signals (signature, writable
      location, loopback-only, verified publisher), clamped to 0-100; severity bands
- [x] Observations wait up to 5 minutes for the executable's signature (hashed first), so
      an unsigned program is not missed because hashing was still queued
- [x] One alert per rule and subject while active; repeats raise its occurrence count; the
      same finding is raised at most once per 10 minutes
- [x] User decisions (acknowledge, resolve, dismiss, reopen) with a note; "trust" silences a
      rule for one subject (program, program + port, or startup entry) until removed
- [x] Migration 0005 (alert subject, occurrences, signals; `alert_suppressions`)
- [x] Security Center view, dashboard alerts card, timeline tone by severity
- [x] "Explain this connection" in the Network Monitor: local facts only (no DNS, WHOIS or
      geolocation), related alerts and explicit visibility limits

## Phase 8: Firewall engine (done)

- [x] Profile state (in use, on/off, default actions, block-all-inbound) and every rule
      through `INetFwPolicy2`, read-only as a standard user, refreshed every minute
- [x] Elevated helper `portlens-fw-helper.exe` started through the Windows administrator
      prompt; it performs one validated operation: create a PortLens block rule, or
      enable, disable or remove a rule in the PortLens group. Anything else is refused
- [x] Block a program (from a running process instance), a remote address or an inbound
      local port; the exact rule is previewed and must be confirmed within 5 minutes
- [x] Every change is read back from Windows and reported as verified or not; the change
      log keeps declined and failed attempts (migration 0006)
- [x] Firewall Manager view; block actions in Processes, Port Manager and Network Monitor

## Phase 9: Full integration (done)

- [x] Command palette (Ctrl+K or Ctrl+P, or "Search" in the top bar): views, actions, running
      processes and listening ports; every table keeps its own filter
- [x] CSV export of every table (visible rows, filtered and sorted) and of the loaded
      timeline, written to the Downloads folder with a backend-chosen name
- [x] In-app notifications for new security alerts (setting "Notifications") plus a taskbar
      flash when PortLens is in the background; export and cleanup results as notifications
- [x] Notification-area icon (Cargo feature `tray`, on by default): show, Security Center,
      quit
- [x] Firewall changes (including declined and failed ones) in the activity timeline
- [x] Intervals from Settings apply to the metrics, process and network workers at once;
      retention panel in Settings with rows per table, last run and "Apply now"
- [x] Fixes found while verifying: connections of a process that the process worker has not
      listed yet are held up to 30 s so the security rules see their owner; Windows
      camera/microphone sessions older than the retention window are no longer stored only to
      be deleted again

## Phase 10: Release

- [ ] Windows 10 compatibility run (postponed: no Windows 10 machine available yet)
- [x] Performance profile of the release build against the PRD targets (see TESTING.md);
      WebView2 GPU acceleration turned off (`--disable-gpu`), which saved about 100 MB
      with no measurable CPU cost at idle
- [x] Database recovery: a damaged file is detected (`quick_check`, `SQLITE_CORRUPT`,
      `SQLITE_NOTADB`), and after confirmation kept aside as `portlens.damaged-<ms>.db`
      while PortLens restarts with a new database
- [x] Installers (NSIS `-setup.exe` and MSI), per-machine, with the firewall helper as a
      sidecar next to `portlens.exe` (`npm run release`)
- [x] Code signing prepared and documented (RELEASE.md); no certificate configured
- [x] CI (GitHub Actions on Windows): verify, bindings check, `npm audit`, `cargo audit`;
      release workflow builds the installers as artifacts; actions pinned to commit SHAs,
      Rust pinned in `rust-toolchain.toml`
- [x] User guide, release process, changelog, LICENSE
