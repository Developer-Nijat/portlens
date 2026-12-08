# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

PortLens is a local-first Windows 10/11 x64 system, network and privacy monitor (Tauri 2,
React 19, TypeScript, Rust 2024, SQLite). It is not an antivirus or packet sniffer: no kernel
driver, no packet interception, no TLS decryption, no shell execution, never blocks anything
automatically, sends no data off the machine. Progress is tracked per phase in
`docs/ROADMAP.md`; read the relevant phase and `docs/ARCHITECTURE.md` before changing things.

## Commands

```powershell
npm run verify       # full gate: prettier, eslint, tsc, vitest, cargo fmt, clippy -D warnings, cargo test
npm run build:dev    # builds portlens-fw-helper, then target\debug\portlens.exe (no installer)
npm run tauri dev    # app with hot reload
npm run release      # release build + NSIS/MSI installers, firewall helper bundled as sidecar (docs/RELEASE.md)
npm run bindings     # regenerate src/types/generated from Rust DTOs (ts-rs); never hand-edit those files
```

Single tests:

```powershell
npx vitest run src/stores/stores.test.ts -t "out-of-range"
cargo test -p portlens-storage firewall_changes_appear_with_outcome
cargo test -p portlens-engines security::
```

- `cargo test --workspace` includes tests that call real Windows APIs.
- `build:dev` fails if `portlens.exe` is running (the file is locked); stop it first.
- Rust is pinned in `rust-toolchain.toml`; CI (`.github/workflows/`) runs on Windows with
  actions pinned to commit SHAs.
- Debug builds read `PORTLENS_DATA_DIR` to use a throwaway data folder instead of the real
  database (release builds ignore it).
- In Git Bash, cargo may not be on PATH: `export PATH="$USERPROFILE/.cargo/bin:$PATH"`.
- To inspect the running UI, launch with
  `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS="--remote-debugging-port=9333"` and use the
  WebView2 DevTools protocol. Do not take desktop screenshots.

## Architecture

Layered Cargo workspace; the layer rules are enforced by convention and review:

- `crates/portlens-core`: domain types, DTOs (with ts-rs exports), `PL-*` error codes, port
  traits. Nothing OS-specific.
- `crates/portlens-platform`: the only place with Win32 calls (windows-rs, all `unsafe`
  lives here, each block with `// SAFETY:`). Implements the port traits; on non-Windows every
  call returns `PL-SYS-001`.
- `crates/portlens-storage`: the only place with SQL. Migrations in `migrations.rs` are
  append-only; never edit an applied one. Repositories per domain in `repositories/`.
- `crates/portlens-engines`: logic (diffing, rules, scoring, explanations) over port traits,
  tested with fakes from `testing.rs`.
- `crates/portlens-fw-helper`: a separate exe started elevated (UAC) only after the user
  confirms a firewall change. Takes exactly `--op <hex>` encoding one `HelperOp`, touches
  only rules in the PortLens group, and the app reads the rule back to verify.
- `src-tauri` (crate `portlens`): the only crate that knows Tauri. `state.rs` (AppState),
  `scheduler.rs` (one worker thread per monitor with its own interval from settings; workers
  persist diffs and emit `portlens://*` events), `commands/` (async, blocking work moved to
  the blocking pool), `tray.rs` (Cargo feature `tray`, default on).

Engines are the single source of truth: commands read the latest engine snapshot rather than
sampling again. The first process/network snapshot is a silent baseline, not "new" events.
If the database fails to open, monitoring continues and the UI shows `PL-DB-001`.

### Adding an IPC command

All of these must change together, otherwise the command is denied at runtime:

1. Function in `src-tauri/src/commands/<area>.rs`.
2. Name in the `COMMANDS` list in `src-tauri/build.rs` (generates `allow-<command>`).
3. `allow-<command>` in `src-tauri/capabilities/default.json` (the IPC allow-list).
4. Register in `generate_handler!` in `src-tauri/src/lib.rs`.
5. `npm run bindings` if DTOs changed, then a typed wrapper in `src/lib/ipc.ts`.
6. Document it in `docs/API.md`.

Commands never accept arbitrary file paths (e.g. CSV export takes rows and writes to the
Downloads folder with a backend-chosen name).

### Frontend

`src/lib/ipc.ts` is the only module allowed to import `@tauri-apps/api/core|event` (ESLint
enforces it). One folder per view in `src/features/`, shared state in Zustand stores in
`src/stores/`, shared components in `src/components/`, design tokens in
`src/styles/tokens.css`. Navigation and the current phase live in `src/app/`.

## Rules

- Never fabricate data. An unavailable value renders as `-` with a reason (or a `PL-*`
  error / explicit unavailable state), never as `0` or sample data.
- No automatic blocking, no changes to other programs' firewall rules or startup items, and
  every privileged operation needs explicit user confirmation.
- Pin every dependency exactly (`=x.y.z` in Cargo, save-exact in npm).
- Never use U+2013 or U+2014 dashes anywhere (code, UI text, docs, commits); use "-".
- App identifier is `dev.aliyev.portlens`; data and logs are under
  `%LOCALAPPDATA%\dev.aliyev.portlens\` (`PORTLENS_LOG=debug` for verbose logs).
- When a phase changes behavior, update the matching docs (`ROADMAP`, `API`, `DATABASE`,
  `SECURITY`, `WINDOWS_APIS`, `TESTING`, `ARCHITECTURE`) in the same change.
