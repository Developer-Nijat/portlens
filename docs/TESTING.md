# Testing

Run everything: `npm run verify`.

## Rust (`cargo test --workspace`)

| Crate               | What is covered                                                                                                                                                                                                                                                                                                                                  |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `portlens-core`     | Error code stability and serialization, FILETIME conversion, CPU delta math (incl. backwards counters), Windows 11 name normalization, OS support boundaries, settings validation / round trip / corrupt values / unknown fields. Also generates the TS bindings.                                                                                |
| `portlens-storage`  | Migrations: all tables created, idempotent, checksum tamper detection, newer-schema refusal, atomic rollback of a failed migration, backup before destructive migration; schema rules: PID reuse, open-connection fingerprint uniqueness, foreign keys; file DB uses WAL + FK; corrupt file is rejected and left untouched; settings repository. |
| `portlens-engines`  | System engine with a fake provider: first sample has no CPU %, delta on the second, boot time, errors propagate and nothing is fabricated.                                                                                                                                                                                                       |
| `portlens-platform` | **Integration tests against the real Windows APIs** (`tests/windows_system_info.rs`): OS info, hardware, memory, CPU times advance, uptime, elevation, computer name; registry reads incl. missing value and type mismatch.                                                                                                                      |
| `portlens` (app)    | Module status derivation: planned modules never report active, failures carry codes, elevation note.                                                                                                                                                                                                                                             |

## Frontend (`npm test`, Vitest + jsdom)

Formatters, IPC error normalization and the explicit "not in desktop runtime" state,
`DataTable` sorting (nulls last), filtering and header interaction, store history bounds and
de-duplication, settings validation, privilege descriptions, process access filters, parent
description and child matching by instance, security model (score arithmetic, ordering,
trust scope), and the Processes view (limited-access notice,
filter, details with identity and children, exited selection, pause).

## Phase 10 verification (performed, Windows 11 26H2, 20 logical processors, 16 GB)

1. Unit tests: damaged files are reported as corruption (garbage file), errors that are not
   damage (newer schema, pragma failure) are not; `quarantine` moves the file and its
   `-wal` aside, never overwrites an earlier quarantined file, and the next open creates a
   healthy database.
2. Database recovery in the running debug app with `PORTLENS_DATA_DIR` pointing to a
   scratch folder holding 8 KB of random bytes as `portlens.db` (the real database was not
   touched): Settings showed "Database unavailable (PL-DB-001) ... The database file is
   damaged" with "Start with a new database"; confirming renamed the file to
   `portlens.damaged-<ms>.db`, PortLens restarted by itself and showed schema v6, WAL,
   integrity OK. Calling `recover_database` on the healthy database returned
   `PL-VAL-001`.
3. `npm run release` built both installers (2.4 MB `-setup.exe`, 3.3 MB `.msi`). An
   administrative extract of the MSI (`msiexec /a`, installs nothing) contains
   `PFiles\PortLens\portlens.exe` and `portlens-fw-helper.exe`; the generated NSIS script
   installs `portlens-fw-helper.exe` into `$INSTDIR`, removes it on uninstall, and uses
   `perMachine` / `RequestExecutionLevel admin`. The owner then installed the
   `-setup.exe` on Windows 11: `C:\Program Files\PortLens` holds `portlens.exe`,
   `portlens-fw-helper.exe` and `uninstall.exe`. The MSI, upgrade and uninstall were not
   run.
4. Release build profile (Dashboard open, measured after 20 s of start-up scans, then 120 s
   idle; memory is private bytes):

   | Measure                        | Target (PRD 4.1) | GPU on | `--disable-gpu` (shipped) |
   | ------------------------------ | ---------------- | ------ | ------------------------- |
   | Start to rendered Dashboard    | under 3 s        | 1.8 s  | 1.3 s                     |
   | CPU, portlens.exe              |                  | 0.05 % | 0.04 %                    |
   | CPU, whole tree incl. WebView2 | under 2 %        | 0.45 % | 0.47 %                    |
   | Memory, portlens.exe           |                  | 20 MB  | 18-20 MB                  |
   | Memory, WebView2 GPU process   |                  | 148 MB | 24 MB                     |
   | Memory, whole tree (7 procs)   | under 150 MB     | 318 MB | 190-210 MB                |

   The backend is far below the targets; the whole tree is not, because the WebView2
   runtime itself (browser, renderer, utility processes) takes about 170 MB. The JS heap was
   14 MB with 768 DOM nodes. Turning off WebView2 GPU acceleration in
   `tauri.conf.json` (`additionalBrowserArgs`, keeping Tauri's default
   `--disable-features`) removed about 100 MB with no measurable idle CPU cost; the
   Dashboard (charts included) renders correctly with it, and the browser process command
   line was checked to contain `--disable-gpu` without any environment override.

5. `npm audit`: 0 vulnerabilities. `cargo audit` (0.23.0, 441 crates): no
   vulnerabilities; one warning, RUSTSEC-2026-0543 (chrono unmaintained), which is only an
   optional dependency of `serde_with` in `Cargo.lock` and is not compiled
   (`cargo tree -i chrono --target all` prints nothing).
6. Not performed: Windows 10 run (no machine), MSI install, upgrade and uninstall, code
   signing (no certificate). CI on GitHub passes (the first run failed only because a test expected a
   Windows 11 product name on Windows Server 2025; fixed).

## Phase 9 manual verification (performed)

1. Unit tests: CSV cells (quoting, formula neutralization, length cap), whole file (BOM,
   header, CRLF), request validation, UTC file names; storage counts for every listed
   table; firewall changes in the timeline; camera/microphone sessions older than the cutoff
   are not stored; command palette items and ranking; alert notification baseline;
   exported columns of a table.
2. Running app (WebView2 debug port): Ctrl+K opened the palette, "svchost" listed running
   svchost.exe instances, a nonsense query showed "No matches", "firewall man" + Enter
   opened Firewall Manager.
3. "Export CSV" in Processes wrote 317 rows to
   `Downloads\PortLens-processes-<UTC time>.csv` (UTF-8 BOM, quoted
   `"Signed Anthropic, PBC"`, ISO times); the test file was deleted afterwards.
4. Settings, "History retention": rows per table and the last run were shown; "Apply now"
   reported the deleted rows. This exposed old Windows camera/microphone sessions being
   re-stored after every start (fixed, see roadmap). After the fix a restart kept the
   device row count unchanged.
5. A Python listener opened on 127.0.0.1 after start-up raised SEC-002 and an in-app
   notification appeared about 6 s later ("python3.12.exe started listening on port
   8773"). This exposed two bugs, both fixed: notifications never started when the first
   load had no open alerts, and connections seen before their process was listed reached
   the rules without an owner. The test alerts were dismissed afterwards.
6. The Timeline type filter lists "Firewall change". The notification-area icon was
   created without a logged error; it was not inspected visually (no desktop capture).

## Phase 8 manual verification (performed)

1. Integration tests `tests/windows_firewall.rs` (standard user): three profiles with one
   in use, 828 rules read, lookup by name, and the helper logic refusing a Windows rule
   name (`Invalid`) and reporting a missing PortLens rule (`NotFound`) without creating it.
2. Unit tests: rule building and validation (prefix, absolute `.exe`, wildcards, `..`,
   one target, loopback and ranges refused), operation encoding, outcome codes, read-back
   matching; engine with a fake firewall: only a previewed rule can be created, once and
   within 5 minutes; a declined prompt changes nothing; success without read-back is
   "not verified"; Windows rules are never sent to the helper; change log storage.
3. The helper run directly without elevation with a real "create" operation exited with
   `AccessDenied` (4) and no rule was created (checked with `Get-NetFirewallRule`);
   malformed or missing arguments exit with `Invalid` (2).
4. Running app: migration 0006 applied (schema v6); Firewall Manager shows the three
   profiles (Public in use, all on, inbound block / outbound allow) and 828 rules; the
   module status reads "828 rules read (0 by PortLens)". Confirmation dialogs for an
   inbound port, for `svchost.exe` from Processes (with the Windows component warning)
   and the refusal of `127.0.0.1` (`PL-VAL-001`) were shown and cancelled.
5. Not performed in this session: approving the administrator prompt to create, disable
   and remove a rule end to end (it needs an interactive approval on the desktop). The
   steps after the helper exits (read-back, verification, history) are covered by the
   engine tests above.

## Phase 7 manual verification (performed)

1. Unit tests: core risk score, severity bands, writable locations, query and decision
   validation; engine rules SEC-001 to SEC-006 (signature wait, baseline profile age, burst
   window, trust, raise interval); storage dedup into occurrences, decisions, trust entries,
   listening history; connection explanation (direction, scope, ports, ownerless sockets);
   frontend score arithmetic and alert ordering.
2. Running app (standard user): migration 0005 applied (schema v5). A listener started on
   127.0.0.1:8766 after PortLens raised SEC-002 within one network interval, scored
   25 + 15 (new port) - 10 (loopback) - 10 (verified publisher "Python Software
   Foundation") = 20, Low; a listener that already existed at the first snapshot raised
   nothing (baseline).
3. Security Center: the alert with score breakdown and evidence; Acknowledge, then Dismiss
   with trust stored `dismissed` / "Trusted" and a suppression row; removing the trust entry
   deleted it. Dashboard card and the Security engine module status showed the active alert;
   the timeline entry carried the severity tone.
4. Network Monitor, "Explain this connection" on a live HTTPS connection: outbound, public
   address not looked up, port 443 described as commonly HTTPS, publisher verified, other
   sockets of the process counted, and the visibility limits listed.

## Phase 6 manual verification (performed)

1. Integration tests `tests/windows_privacy.rs`: every startup source reports a status,
   HKCU Run is readable, counts match entries, all tasks carry a logon/boot trigger; both
   devices are reported and only apps with usage data are listed. `regkey` unit tests read
   real values and subkeys and report a missing key as not found.
2. Engine tests: first scan is a silent baseline; added/removed/modified detection;
   seeded state reports changes made while not running; an unreadable source never
   produces removals. Core tests: command splitting, stale in-use reconciliation.
3. Running app (standard user): 72 startup items (17 registry, 2 folder, 53 tasks), every
   source "Read", enabled/disabled states match Task Manager, publishers resolved (e.g.
   "Adobe Inc."); camera 7 apps, microphone 14 apps with dated last use; a session Windows
   left without a stop (program not running) is shown as "No stop", not "in use";
   migration 0004 applied (schema v4), 21 device sessions stored.

## Phase 5 manual verification (performed)

1. Integration test `tests/windows_etw.rs`: the three providers are registered; as a
   standard user the session probe returns `denied`.
2. Storage tests: timeline merges sources newest first and excludes baseline connections;
   kind, time, search (LIKE wildcards escaped) and limit filters; hourly buckets; retention
   deletes only old history and keeps open connections; owner backfill.
3. Running app: migration 0003 applied (schema v3); Event engine module shows "Snapshot
   comparison; ETW real-time sessions need administrator rights (PL-ETW-001)"; the
   timeline lists real process starts/exits and connections with detection times marked;
   the dashboard 24 h chart shows hourly counts from the database.

## Phase 4 manual verification (performed)

1. Integration tests: SHA-256 known vector; catalog-signed `notepad.exe` is valid with a
   Microsoft publisher; embedded-signed `msedgewebview2.exe` is valid; a copy with one byte
   flipped is `invalid` with no publisher; the unsigned test binary is `unsigned`.
2. Engine tests: cache reused until size/mtime changes, then recomputed with the new verdict;
   seeded entries are validated; unreadable files retried after 10 minutes; scan budget.
3. Running app: within about a minute 69 executables were cached (44 embedded, 12 catalog,
   13 unsigned) and 155 process rows got their SHA-256; `explorer.exe` shows
   "Signed, Microsoft Windows".

## Phase 3 manual verification (performed)

1. Network Monitor lists ~130 real TCP/UDP rows with owners; loopback pairs (e.g. `epmd` /
   `erl`) show one inbound and one outbound side.
2. Port Manager lists 40 TCP listeners and 42 UDP endpoints; selecting port 445 shows
   `System (PID 4)` and its history; links open the owning process.
3. Dashboard TCP / listening / UDP KPIs match the views; migration 0002 applied to the
   existing database and the baseline continued 126 open rows.
4. Integration tests: own loopback listener, client and server sides, UDP endpoint, IPv6
   loopback, closed listener disappearing, table read < 500 ms.

## Phase 2 manual verification (performed)

1. Processes view lists ~310 real processes; sorting, filtering and the access filter work.
2. As a standard user ~190 processes are "Access denied" and are shown as such with "-" for
   unreadable fields; the module status is "Degraded" with the count.
3. Detail panel: own-user process shows `DOMAIN\user`, elevation and x64; `lsass.exe` shows
   access denied with no invented values.
4. Starts/exits appear in "Recent starts and exits"; `processes` and `process_events` rows are
   written (only instances with a known creation time get a `processes` row).

## Phase 1 manual verification (performed)

1. `npm run build:dev` builds `target\debug\portlens.exe`.
2. The app starts, creates `portlens.db` with all 9 tables, WAL mode and migration v1; a second
   start applies no migrations.
3. Dashboard shows real OS/hardware data and a live CPU/RAM chart; privilege badge shows
   "Standard user".
4. Settings change is persisted to `app_settings` through IPC and reverted.
5. IPC allow-list: shell/fs/window plugin commands are denied; invalid settings are rejected.

UI checks were done through the WebView2 DevTools protocol (`WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=<port>`),
which only sees the PortLens page.

## Planned

- Phase 2 (later): elevated run comparison of access-denied counts.
- Phase 8: approve the administrator prompt to create, disable, enable and remove a rule
  end to end on a test port, and confirm the read-back.
- Phase 10: Windows 10 VM run; MSI install, upgrade and uninstall with the real installers.
