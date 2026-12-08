# IPC API

All DTOs are defined in Rust (`crates/portlens-core`) and exported to TypeScript in
`src/types/generated` with `npm run bindings`. Field names are camelCase on the wire.
Timestamps are UTC Unix milliseconds.

Every command returns `Result<T, AppError>`:

```ts
type AppError = { code: ErrorCode; message: string; detail?: string };
```

## Commands

Each command is declared in `src-tauri/build.rs` and granted in
`src-tauri/capabilities/default.json`. Anything else is denied by Tauri.

| Command                     | Args                          | Returns                                       | Notes                                                                                                                                                                                                       |
| --------------------------- | ----------------------------- | --------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `get_app_status`            | none                          | `AppStatus`                                   | Version, DB status, privileges, module states                                                                                                                                                               |
| `get_system_info`           | none                          | `SystemInfo`                                  | OS, hardware, computer name, boot time, elevation                                                                                                                                                           |
| `get_system_metrics`        | none                          | `SystemMetrics`                               | Latest scheduler sample (samples once if none)                                                                                                                                                              |
| `get_settings`              | none                          | `AppSettings`                                 |                                                                                                                                                                                                             |
| `update_settings`           | `{ settings: AppSettings }`   | `AppSettings`                                 | Unknown fields rejected; ranges validated in Rust                                                                                                                                                           |
| `get_process_snapshot`      | none                          | `ProcessSnapshot \| null`                     | Latest scheduler snapshot; `null` before the first one                                                                                                                                                      |
| `get_network_snapshot`      | none                          | `NetworkSnapshot` or `null`                   | Latest scheduler snapshot of the TCP/UDP tables                                                                                                                                                             |
| `get_port_history`          | `{ protocol, port }`          | `PortHistoryEntry[]`                          | Stored listeners/endpoints of a local port, newest first (max 200); `protocol` is `tcp`, `tcp6`, `udp` or `udp6`                                                                                            |
| `get_executable_infos`      | none                          | `ExecutableInfo[]`                            | Cached hash/signature results (no file access)                                                                                                                                                              |
| `get_process_executable`    | `{ pid, createdAtMs }`        | `ExecutableInfo`                              | Hash + signature of a running instance's executable, checked now if the file changed. Takes a process, never a path                                                                                         |
| `get_timeline`              | `{ query: TimelineQuery }`    | `TimelineEntry[]`                             | Newest first; `limit` 1 to 1000, `search` at most 200 chars, `sinceMs <= beforeMs`, unknown fields rejected. Search is a literal LIKE match (wildcards escaped)                                             |
| `get_activity_stats`        | `{ hours }`                   | `ActivityBucket[]`                            | Hourly counts, oldest first; `hours` 1 to 168                                                                                                                                                               |
| `get_startup_inventory`     | none                          | `StartupInventory` or `null`                  | Startup items with history, source availability, recent changes                                                                                                                                             |
| `refresh_startup_inventory` | none                          | `StartupInventory`                            | Scans the startup locations now (read-only) and persists changes                                                                                                                                            |
| `get_device_usage`          | none                          | `DeviceSnapshot` or `null`                    | Camera/microphone ConsentStore metadata                                                                                                                                                                     |
| `get_security_summary`      | none                          | `SecuritySummary`                             | Active (open or acknowledged) alerts by severity, time of the newest alert                                                                                                                                  |
| `list_alerts`               | `{ query: AlertQuery }`       | `SecurityAlert[]`                             | `statuses` (empty = all), `minSeverity`, `limit` 1 to 1000; unknown fields rejected                                                                                                                         |
| `update_alert`              | `{ decision: AlertDecision }` | `SecurityAlert`                               | Status plus optional note (max 200 chars); `trustSubject` only with `dismissed`. Records the decision only, changes nothing on the system                                                                   |
| `list_suppressions`         | none                          | `Suppression[]`                               | Trusted rule + subject pairs                                                                                                                                                                                |
| `remove_suppression`        | `{ id }`                      | `null`                                        | The rule may raise alerts about the subject again                                                                                                                                                           |
| `explain_connection`        | `{ uid }`                     | `ConnectionExplanation`                       | Facts about an open connection of the latest snapshot, by uid (max 512 chars); `PL-NET-002` if it closed. No lookups leave the PC                                                                           |
| `get_firewall_snapshot`     | none                          | `FirewallSnapshot` or `null`                  | Profiles and every rule from the last read (every 60 s)                                                                                                                                                     |
| `refresh_firewall`          | none                          | `FirewallSnapshot`                            | Reads the firewall now (no privileges needed)                                                                                                                                                               |
| `preview_block_rule`        | `{ request: BlockRequest }`   | `RulePreview`                                 | Builds the exact rule (program by PID + creation time, remote IP, or inbound TCP/UDP port); valid 5 minutes; changes nothing                                                                                |
| `apply_block_rule`          | `{ name }`                    | `FirewallChangeResult`                        | Creates a previewed rule through the elevated helper (administrator prompt), then reads it back. `PL-FW-001` if declined or denied                                                                          |
| `set_firewall_rule_enabled` | `{ name, enabled }`           | `FirewallChangeResult`                        | PortLens rules only; verified by read-back                                                                                                                                                                  |
| `remove_firewall_rule`      | `{ name }`                    | `FirewallChangeResult`                        | PortLens rules only; verified by read-back                                                                                                                                                                  |
| `get_storage_info`          | none                          | `StorageInfo`                                 | Rows per table (fixed list), retention days, last retention run                                                                                                                                             |
| `run_retention_now`         | none                          | `StorageInfo`                                 | Applies the retention setting now (same rules as the hourly run)                                                                                                                                            |
| `recover_database`          | none                          | `string` (path the damaged file was moved to) | Only when `AppStatus.databaseRecoverable`: renames the damaged database (and `-wal`/`-shm`) to `portlens.damaged-<ms>.db` in the same folder, then restarts PortLens; otherwise `PL-VAL-001`. Takes no path |
| `export_csv`                | `{ request: ExportRequest }`  | `ExportResult`                                | Writes the given columns and rows (max 64 columns, 100000 rows) as CSV to the Downloads folder; the file name is `PortLens-<kind>-<UTC time>.csv`, never overwrites, takes no path                          |
| `list_firewall_actions`     | none                          | `FirewallActionRecord[]`                      | Change log, newest first (max 200)                                                                                                                                                                          |
| `get_event_sources`         | none                          | `EventSources`                                | Source in use (`snapshot`), ETW probe result, intervals, retention state                                                                                                                                    |
| `get_process_details`       | `{ pid, createdAtMs }`        | `ProcessDetails`                              | Token user, elevation, architecture. `createdAtMs` must match the live instance, else `PL-PROC-002`; access denied returns `Ok` with reasons in `unavailable`                                               |

## Events (Rust to UI)

| Event                             | Payload            | When                                                                             |
| --------------------------------- | ------------------ | -------------------------------------------------------------------------------- |
| `portlens://system-metrics`       | `SystemMetrics`    | Every `metricsRefreshSecs`                                                       |
| `portlens://system-metrics-error` | `AppError`         | First failure of a failure streak                                                |
| `portlens://processes-updated`    | `ProcessSummary`   | Every `processRefreshSecs`; the Processes view then fetches the snapshot         |
| `portlens://processes-error`      | `AppError`         | First failure of a failure streak                                                |
| `portlens://network-updated`      | `NetworkSummary`   | Every `networkRefreshSecs`                                                       |
| `portlens://network-error`        | `AppError`         | First failure of a failure streak                                                |
| `portlens://startup-updated`      | `number`           | After every startup scan (every 60 s); number of changes                         |
| `portlens://devices-updated`      | `DeviceSnapshot`   | When camera/microphone metadata changed (read every 5 s)                         |
| `portlens://intel-updated`        | `number`           | After new executables were hashed/verified                                       |
| `portlens://security-updated`     | `number`           | After an evaluation stored findings (number of new alerts), and after a decision |
| `portlens://navigate`             | `string` (view id) | The notification-area menu asks to open a view                                   |
| `portlens://firewall-updated`     | `number`           | After every firewall read and after a change                                     |
| `portlens://settings-changed`     | `AppSettings`      | After `update_settings` succeeds                                                 |

## Error codes

| Code        | Meaning                          |
| ----------- | -------------------------------- |
| PL-NET-001  | Network table unavailable        |
| PL-NET-002  | Connection metadata incomplete   |
| PL-PROC-001 | Process access denied            |
| PL-PROC-002 | Process exited during inspection |
| PL-PRIV-001 | Privacy metadata unavailable     |
| PL-FW-001   | Firewall access denied           |
| PL-FW-002   | Firewall rule creation failed    |
| PL-DB-001   | Database unavailable             |
| PL-DB-002   | Database migration failed        |
| PL-ETW-001  | ETW provider unavailable         |
| PL-SYS-001  | Unsupported Windows environment  |
| PL-SYS-002  | A system query failed            |
| PL-VAL-001  | Invalid input                    |
| PL-APP-001  | Internal error                   |

Codes are stable: never renumber, only add.

## Adding a command

1. Define request/response DTOs in `portlens-core` with `#[derive(TS)] #[ts(export)]`.
2. Implement logic in an engine; platform calls go behind a port trait.
3. Add an `async` command in `src-tauri/src/commands/`, using `blocking(...)` for system/DB work.
4. Register it in `generate_handler!`, list it in `build.rs`, grant `allow-<name>` in the capability.
5. `npm run bindings`, then add a typed wrapper in `src/lib/ipc.ts`.
