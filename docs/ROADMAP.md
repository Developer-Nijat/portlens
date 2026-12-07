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

## Phase 2: Process engine

- [ ] Toolhelp enumeration, PID + parent PID, executable path, creation time
- [ ] Process identity (PID, creation time) and PID reuse handling
- [ ] Access-denied / exited / metadata-unavailable states
- [ ] Process lifecycle diffing (start/exit) and `processes` persistence
- [ ] Processes view: dense table, detail panel

## Phase 3: Network engine

- [ ] `GetExtendedTcpTable` / `GetExtendedUdpTable`, IPv4 + IPv6
- [ ] Connection fingerprint, snapshot comparison, open/closed tracking
- [ ] Listening ports, port-to-process mapping
- [ ] Network Monitor and Port Manager views, dashboard KPIs

## Phase 4: Process intelligence

- [ ] Per-process CPU (delta) and memory
- [ ] SHA-256 and `WinVerifyTrust`, publisher, signature cache with invalidation
- [ ] Associated connections in the process detail panel

## Phase 5: Event engine

- [ ] Event deduplication, activity timeline, retention cleanup in batches
- [ ] ETW discovery behind the `etw` feature, snapshot fallback

## Phase 6: Privacy engine

- [ ] Startup adapters (Run, RunOnce, Startup folders, Scheduled Tasks metadata)
- [ ] Camera/microphone ConsentStore metadata with availability states

## Phase 7: Security engine

- [ ] Rule engine (SEC-001 to SEC-006), evidence, deterministic risk score, explanations
- [ ] Security Center, alert history, user decisions

## Phase 8: Firewall engine

- [ ] Firewall status and rule enumeration (read-only, standard user)
- [ ] Elevated helper with whitelisted operations on PortLens-owned rules only
- [ ] Confirmation dialogs, verification by reading back from Windows

## Phase 9: Full integration

- [ ] Search/filters everywhere, CSV export, notifications, system tray, command palette
- [ ] Configurable intervals wired to all engines; retention management UI

## Phase 10: Release

- [ ] Windows 10 compatibility run, performance profiling, DB recovery
- [ ] Installer (NSIS/MSI), code signing preparation, CI, `cargo audit`/`npm audit`
- [ ] User documentation, release notes, LICENSE
