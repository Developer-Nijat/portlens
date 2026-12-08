# Architecture

## Layers

```
React UI (src/)                       presentation: views, components, Zustand stores
   |  typed commands + events         src/lib/ipc.ts is the only module allowed to call Tauri
   v
src-tauri (crate `portlens`)          application: commands, validation, state, scheduler, logging
   |
   v
crates/portlens-engines               engines: business logic, depends only on port traits
   |                    \
   v                     v
crates/portlens-platform  crates/portlens-storage
Windows adapters          SQLite: connection, migrations, repositories
(windows-rs, all unsafe)
   \                     /
    v                   v
crates/portlens-core                  domain models, DTOs, error codes, port traits, time
```

Dependency rules:

- `portlens-core` depends on nothing OS-specific. It defines the **port traits**
  (`ports::SystemInfoProvider`, later `NetworkTableProvider`, `ProcessProvider`, ...).
- `portlens-platform` implements the ports for Windows. On other targets it compiles and
  every call returns `PL-SYS-001` (unsupported), so nothing is fabricated.
- `portlens-engines` contains logic (deltas, diffing, scoring) over the traits and is tested
  with fakes (`engines/src/testing.rs`).
- `portlens-storage` owns SQL. No other crate writes SQL.
- `src-tauri` wires the pieces together and is the only crate that knows about Tauri.
- The frontend never touches Windows APIs; ESLint blocks `@tauri-apps/api/core|event`
  imports outside `src/lib/ipc.ts`.

## Runtime model

- **Commands** are `async` and move blocking Win32/SQLite work to the blocking thread pool
  (`commands::blocking`), so the UI thread never waits on a system call.
- **Scheduler** (`src-tauri/src/scheduler.rs`): one thread per monitoring task (metrics,
  processes, network, intel, startup, devices, security, firewall, maintenance), each with its own interval from settings, so a slow task cannot delay another.
  Each pushes an update event and reports errors once per failure streak. Interval changes wake
  the workers through their control channels; shutdown joins them.
- **Network pipeline**: `NetworkEngine::refresh` reads the TCP/UDP tables, names owners from
  the process engine's latest snapshot (no extra process queries), diffs against the
  previous snapshot and the worker persists opened/closed/state changes.
- **Process pipeline**: `ProcessEngine::refresh` diffs the new Toolhelp snapshot against the
  previous one (the first is a silent baseline), then the worker persists the baseline or the
  changes and emits a summary. The UI fetches the full list only while the Processes view is
  open.
- **Event pipeline**: lifecycle and connection changes are already persisted by the process
  and network workers; the timeline and statistics are queries over that history
  (`repositories::activity`). The maintenance worker probes ETW once and applies retention
  at start-up and hourly.
- **Privacy pipeline**: the startup worker (every 60 s) diffs the inventory against the
  previous scan (seeded from the database at start-up) and persists items and changes; the
  devices worker (every 5 s) reads ConsentStore metadata, marks stale sessions using the
  process snapshot, and pushes an update only when something changed. Startup executables
  are added to the intel worker's hashing queue.
- **Security pipeline**: the network worker queues new outbound TCP connections and new TCP
  listeners (never the baseline) with the executable resolved from the process snapshot
  (only if the PID still belongs to the same instance); the startup worker queues added and
  changed items. The security worker (every 5 s) evaluates the queue against the signature
  cache, hashes executables that observations wait for (up to 5 per tick, at most 5 minutes
  of waiting), stores findings and emits `security-updated`. The network table is read more
  often than the process list, so a connection of a brand-new process can arrive before its
  process is listed; such observations are held (at most 2000, up to 30 s) and completed
  from the next process snapshot, accepting only a process created before the connection
  was seen. Rule logic and the connection
  explanation are pure functions in `portlens-engines` (`security`, `explain`).
- **Firewall pipeline**: the firewall worker reads profiles and rules every minute
  (`FirewallEngine::refresh`). A change is `preview` (exact rule kept for 5 minutes) then
  `create` / `set_enabled` / `remove`: the engine hands one `HelperOp` to the platform,
  which starts `portlens-fw-helper.exe` elevated and waits for its exit code, then reads
  the rule back and returns a verified or unverified result. The helper is its own crate
  (`crates/portlens-fw-helper`) depending only on core and platform; `npm run build:dev`
  builds it next to the app; `npm run release` bundles it as a sidecar so the installers
  put it next to `portlens.exe` (see [RELEASE.md](RELEASE.md)).
- **Engines are the single source of truth**: UI requests read the engine's latest sample
  instead of sampling again, keeping CPU deltas on a regular interval (PRD FR-01).
- **Failure isolation**: if the database cannot be opened, `AppState.db` holds the error,
  monitoring continues and the UI shows `PL-DB-001`.
- **Shutdown** (`RunEvent::Exit`): stop the scheduler, `wal_checkpoint(TRUNCATE)`.

## Frontend structure

```
src/app/            App root, navigation model (views, phases, shortcuts)
src/components/     layout (Sidebar, TopBar, StatusBar, CommandPalette) and shared components
                    (DataTable with CSV export, Dialog, Toaster, ...)
src/features/       one folder per view (dashboard, settings, planned, ...)
src/lib/            ipc.ts (typed backend access), format.ts, privileges.ts
src/stores/         Zustand stores for shared state only
src/styles/         tokens.css (design tokens), base, layout, components
src/types/generated DTOs generated from Rust (do not edit)
```

## Design system

Dark-first tokens in `src/styles/tokens.css` (PRD 8.1 colors). Fonts are local Windows fonts
(Segoe UI Variable, Cascadia Mono): no remote assets. Core components: `Card`, `KpiCard`,
`Badge`/`StatusDot`, `DataTable` (dense, sortable, filterable, `aria-sort`), `StatePanel`
(planned / error / warning states that always say why and what to do).

Rule: a value that is not available renders as `-` with a reason, never as `0`.

## Feature flags

Version-dependent Windows APIs are selected at runtime with fallbacks (for example
`GetActiveProcessorCount(ALL_PROCESSOR_GROUPS)` falling back to `SYSTEM_INFO`). Cargo feature
flags gate optional subsystems:

| Crate      | Feature | Default | Gates                                                                                 |
| ---------- | ------- | ------- | ------------------------------------------------------------------------------------- |
| `portlens` | `tray`  | on      | Notification-area icon (`tauri/tray-icon`); `--no-default-features` builds without it |

User-facing switches are settings, not build flags: `notificationsEnabled` (alert
notifications) and `recordCommandLines` (reserved; this version never reads command lines,
so it has no effect). The ETW probe is always built (it only checks permissions); consuming
ETW events, if added, will sit behind an `etw` feature.
