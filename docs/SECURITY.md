# Security model

## Principles

1. Runs as a standard user by default (`asInvoker`; no admin manifest).
2. Elevated operations (firewall changes) run in a separate, short-lived helper
   (`portlens-fw-helper.exe`) that accepts only a whitelist of typed operations on
   PortLens-owned rules.
3. No arbitrary command execution: no shell plugin, no process spawning from IPC input.
4. No automatic blocking. Every privileged or disruptive action needs explicit confirmation.
5. All data stays local. No telemetry, no cloud calls, no remote content in the WebView.
6. Never fabricate data: unavailable values are reported with a reason and an error code.

## IPC surface (enforced)

- Tauri app manifest (`src-tauri/build.rs`) declares every command, which makes commands
  deny-by-default. `capabilities/default.json` grants only:
  `core:event:allow-listen`, `core:event:allow-unlisten`,
  `core:window:allow-request-user-attention` (taskbar flash on new alerts) and the PortLens
  commands listed in [API.md](API.md).
- No Tauri plugins are enabled (no shell, fs, http, dialog, opener).
- Command input is validated in Rust: DTOs use `deny_unknown_fields`, settings ranges are
  checked by `AppSettings::validate` before persisting.
- `get_process_details` takes a PID plus the creation time the UI saw, so a reused PID can
  never return another process' token data. It only reads (query-limited access, `TOKEN_QUERY`).
- `get_process_executable` takes a process instance, not a path: the path comes from the
  process snapshot, so the UI cannot make PortLens read arbitrary files.
- Signature checks run with `WTD_UI_NONE` and make no network requests.
- `get_timeline` takes a typed query (unknown fields rejected, bounded limit and search);
  values are bound as SQL parameters and LIKE wildcards are escaped.
- The privacy engine only reads: registry keys are opened with `KEY_READ`, tasks are
  enumerated, shortcut targets are read without launching them. PortLens never enables,
  disables or deletes startup items; the UI points to Windows' own tools for that.
- The security engine only advises. Alerts never block, kill, quarantine or delete
  anything; `update_alert` records a decision in the database and nothing else.
- `explain_connection` takes a connection id from the latest snapshot, not an address or
  path, and makes no network request (no DNS, WHOIS or geolocation); the remote owner is
  never claimed.
- Alert and decision input is validated in Rust (`deny_unknown_fields`, bounded limit and
  note length, `trustSubject` only together with `dismissed`).
- **CSV export** (`export_csv`) takes rows, not a path: the folder is the user's Downloads
  folder (`SHGetKnownFolderPath(FOLDERID_Downloads)`), the name is built from the table kind
  and the UTC time, and an existing file is never overwritten (`create_new`). Cells are
  quoted per RFC 4180, cut at 8192 characters, and a cell starting with `=`, `+`, `-`, `@`,
  tab or carriage return gets a leading apostrophe so a spreadsheet does not run it as a
  formula (process names and rule names come from other programs).
- `run_retention_now` only applies the user's own retention setting early; it deletes nothing
  the hourly run would keep.
- The notification-area icon only shows the window, opens the Security Center or quits.
  Closing the window still quits PortLens; it does not keep running hidden.
- **Firewall changes**: the app never changes the firewall itself. After the user confirms
  a previewed rule, it starts the helper with `ShellExecuteExW` and the `runas` verb, so
  Windows shows its administrator prompt; declining it changes nothing. The helper path is
  fixed (next to the app executable, never from IPC input) and its only argument is one
  hex-encoded JSON operation. The helper validates it again and refuses everything except:
  creating a block rule in the `PortLens` group whose name starts with `PortLens - `, and
  enabling, disabling or removing a rule that has both. Program rules need an absolute
  `.exe` path without wildcards or `..`; address rules one canonical IP that is not
  loopback, multicast or unspecified; port rules TCP or UDP 1-65535, inbound. It runs no
  other program and reads no file. Rules made by Windows or other software are read-only.
- `apply_block_rule` takes the name of a rule previewed in the last 5 minutes, not a rule
  definition: what is created is exactly what the confirmation dialog showed. A program is
  named by its process instance (PID plus creation time); the path comes from the process
  snapshot.
- After every change the rule is read back; a change that does not read back as requested
  is reported as "not verified", never as success. Every attempt, including declined and
  failed ones, is kept in `firewall_actions`.
- The ETW probe enables no provider and reads no event; its session is stopped at once.
- Verified on a running build (phase 1): `plugin:shell|execute`, `plugin:fs|read_text_file`
  and `plugin:window|close` are rejected; `update_settings` with an extra field or an
  out-of-range value is rejected with nothing written.

## WebView hardening

- CSP (production), set in `tauri.conf.json`:

  ```text
  default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline';
  img-src 'self' data:; font-src 'self'; connect-src ipc: http://ipc.localhost;
  object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
  ```

  `style-src` allows `'unsafe-inline'` because React and Recharts set inline style
  attributes; scripts stay strictly same-origin.

- `withGlobalTauri: false`: the Tauri API is not exposed as a global.
- `freezePrototype` is **off**. With it on, the bundled `decimal.js-light` (a Recharts
  dependency) throws at load time (`Cannot assign to read only property 'valueOf'`) and the
  window renders blank. The CSP, no remote content and the command allow-list remain the
  primary defenses. Revisit if the dependency changes.
- Context menu suppressed except on inputs and technical values.

## Logging

Local files only (`%LOCALAPPDATA%\dev.aliyev.portlens\logs`, 14 daily files). Errors carry the
API name and Win32/HRESULT code; no command lines, file contents or secrets.

## Privacy defaults

- Process command lines are not recorded unless the user enables it in Settings.
- The computer name is shown locally and never transmitted.

## Supply chain

- npm versions are exact (`save-exact`), `package-lock.json` committed; `npm audit` clean at
  bootstrap.
- Rust versions pinned with `=` in the workspace; `Cargo.lock` committed.
- Rust toolchain pinned in `rust-toolchain.toml`; GitHub Actions pinned to commit SHAs.
- CI runs `npm audit --audit-level=moderate` and `cargo audit` on every push and pull
  request (`.github/workflows/ci.yml`).
- Code signing is prepared but not configured (no certificate yet); see
  [RELEASE.md](RELEASE.md). Unsigned builds show "Unknown publisher" in the elevation
  prompt of the firewall helper.

## Installation

- The installers are per-machine (`Program Files`). The firewall helper is started
  elevated after the user's approval; installed in a per-user folder, any program running
  as that user could replace it and receive the next approval.
- `recover_database` only renames the app's own database file (no path from the UI) and
  only when the open failed because the file is damaged.
