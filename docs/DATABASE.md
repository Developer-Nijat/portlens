# Database

SQLite, file `%LOCALAPPDATA%\dev.aliyev.portlens\portlens.db`, accessed only through
`crates/portlens-storage`.

## Connection setup (every open)

| Setting        | Value      | Why                                                       |
| -------------- | ---------- | --------------------------------------------------------- |
| `foreign_keys` | ON         | Verified after setting; open fails if it is not on        |
| `journal_mode` | WAL        | Verified; concurrent reads while writing                  |
| `synchronous`  | NORMAL     | Safe against app crashes in WAL mode                      |
| `busy_timeout` | 5 s        |                                                           |
| `quick_check`  | must be ok | A corrupt file is reported (PL-DB-001), never overwritten |

## Recovery from a damaged file

If the file fails `quick_check` or SQLite reports `SQLITE_CORRUPT` / `SQLITE_NOTADB`
(`StorageError::is_corruption`), the app runs without a database and `AppStatus`
sets `databaseRecoverable`. Settings then offers "Start with a new database": after a
confirmation, `recover_database` renames `portlens.db` (and its `-wal` / `-shm` files) to
`portlens.damaged-<ms>.db` in the same folder and restarts; the next start creates a new
database. Nothing is deleted and nothing happens automatically. A locked file (another
program holds it), a failed migration or a newer schema (PL-DB-002) is never treated as
damage. Debug builds accept `PORTLENS_DATA_DIR` to test this on a copy instead of the real
database; release builds ignore it.

WAL is checkpointed with `wal_checkpoint(TRUNCATE)` on shutdown; SQLite's automatic
checkpoint (1000 pages) runs in between.

## Migrations

- Embedded SQL files in `crates/portlens-storage/migrations/`, listed in `migrations.rs`.
- Append-only. Each migration runs in one transaction together with its
  `schema_migrations` row, so a failing migration leaves no partial schema.
- `schema_migrations(version, name, checksum, applied_at)`. The checksum (FNV-1a over the SQL
  with normalized line endings) detects edits to already-applied migrations; the app then
  refuses to start the database (PL-DB-002) instead of drifting.
- A database created by a newer build (higher version) is refused, not downgraded.
- A migration marked `destructive: true` triggers `VACUUM INTO portlens.v<from>-<ts>.bak.db`
  before it runs (only when a schema already exists).

## Schema v1 (`0001_initial.sql`)

Conventions: `*_at` and `first_seen`/`last_seen` columns are UTC Unix milliseconds; IPs are
canonical text; enumerations are enforced with `CHECK`.

| Table               | Purpose and identity rules                                                                                                                                                                                             |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `processes`         | One row per process instance. Identity is `UNIQUE(pid, created_at)`: PID reuse creates a new row                                                                                                                       |
| `connections`       | One row per connection instance. `fingerprint` is unique **among open rows** (partial index `WHERE closed_at IS NULL`); refreshes update `last_seen`, closing sets `closed_at`, and a reappearing tuple gets a new row |
| `process_events`    | Lifecycle history; `dedup_key` UNIQUE so snapshot and ETW observations are stored once                                                                                                                                 |
| `security_events`   | Alerts with rule id, severity, 0-100 risk score, evidence JSON, decision, status; `dedup_key` UNIQUE                                                                                                                   |
| `startup_items`     | Startup entries; `fingerprint` (source + location + name) UNIQUE; `is_present`/`removed_at` keep history                                                                                                               |
| `firewall_rules`    | Only PortLens-created rules; `previous_state_json` supports restore                                                                                                                                                    |
| `signature_cache`   | `UNIQUE(file_path, file_hash)`; `file_size`/`file_modified_at` invalidate cheaply before re-hashing                                                                                                                    |
| `app_settings`      | One JSON value per key (`json_valid` enforced)                                                                                                                                                                         |
| `schema_migrations` | Applied migrations with checksums                                                                                                                                                                                      |

### Process rows (phase 2)

- A `processes` row is written only when the creation time is known, because
  `(pid, created_at)` is the identity. Access-denied processes are not given an invented
  identity; their lifecycle events are stored with `process_id = NULL`, and their dedup key
  includes the detection time.
- On start-up the baseline upserts every live process and marks rows that are no longer alive
  as `exited` with `exited_at = NULL` (they exited while PortLens was not running; the time is
  unknown, so none is recorded).
- Command lines are never stored (`recordCommandLines` is off and not yet collected).

### Connection rows (phase 3, migration 0002)

- Inserted when first seen, `state` updated on change, `closed_at` set when gone.
  `last_seen` of open rows is refreshed every 30 s in one statement, not per snapshot.
- On start-up, rows still open continue; rows gone are closed with `closed_at = last_seen`
  (the last time PortLens saw them, so the real close was at or after it).
- Migration 0002 adds `pid` and `process_name`, so port history can name the owner even
  when `process_id` is NULL (creation time hidden from a standard user).
- TCP listeners opening/closing are also written to `process_events`.

### Activity (phase 5, migration 0003)

- `connections.baseline` is 1 for rows inserted by the start-up baseline (already open when
  PortLens started) and 0 for rows opened while running. Only the latter are "connection
  opened" timeline events. Rows written before migration 0003 have 0.
- Indexes `idx_connections_closed_at` and `idx_process_events_type_time` serve the timeline
  and retention queries.
- When a new process is recorded, connections and listener events stored with its PID but
  no owner (the socket appeared before the process snapshot listed the process) are linked
  to it.
- The timeline is read from `process_events`, `connections` (TCP only; UDP is
  connectionless) and `security_events`, each with the same filters and limit, merged
  newest first. No separate event copy is stored.

### Privacy (phase 6, migration 0004)

- `startup_items` gains `command`, `enabled`, `detail` and `added_since_baseline`. One
  row per fingerprint (source + location + name, case-insensitive); a removed item keeps
  its row with `is_present = 0` and `removed_at`, and becomes present again if it returns.
- `startup_events`: one row per detected change (`added`, `removed`, `modified` with the
  previous command), detection time.
- `device_usage`: one row per camera/microphone session Windows reported, unique on
  (device, app, start time); `stopped_at` is filled when Windows records the stop.
- The items present at shutdown seed the privacy engine at the next start, so changes made
  while PortLens was closed are detected.

### Security (phase 7, migration 0005)

- `security_events` gains `subject` (what the alert is about: lower-cased executable path,
  path + `|protocol|port` for listener rules, or the startup fingerprint), `occurrences`,
  `last_seen_at` and `signals_json` (`[{"label", "weight"}]`, the score breakdown).
  A finding for a rule and subject that already has an open or acknowledged alert adds an
  occurrence to it instead of creating a new row.
- `alert_suppressions`: rule + subject pairs the user trusted (unique). They are loaded into
  the security engine at start-up and never raise an alert until removed.
- At start-up the engine also loads each executable's listening history (first seen, ports
  listened on) from `processes` and `connections` for SEC-006.

### Firewall (phase 8, migration 0006)

- `firewall_rules` (from schema v1) records each rule PortLens created: name, program,
  protocol, port, address, direction, profiles, enabled; `previous_state_json` holds the
  rule as Windows reported it before the last change, `removed_at` is set on removal.
- `firewall_actions`: one row per requested change (`create`, `enable`, `disable`,
  `remove`) with the outcome (`verified`, `unverified`, `failed`, `declined`) and the
  message shown. Not subject to history retention.

### Signature cache (phase 4)

- One row per `(file_path, file_hash)`; only the newest row per path is loaded at start-up
  and reused only while size and mtime still match the file. Results without a hash
  (unreadable files) are not stored. `status` holds `<status>:<embedded|catalog|none>`.
- Writing a result also fills `processes.sha256` for running rows of that path.

Foreign keys from history tables use `ON DELETE SET NULL`, so retention cleanup of old
processes never cascades into deleting security history.

## Retention

`retentionDays` (1 to 365, default 30). The maintenance worker deletes, at start-up and then
every hour, in batches of 2000 rows per table (short write locks, 50 ms pause between
batches):

- `process_events` older than the cutoff,
- closed `connections` with `closed_at` before the cutoff (open ones are kept),
- `security_events` before the cutoff that are `resolved` or `dismissed` (open alerts stay
  until the user decides),
- exited `processes` last seen before the cutoff (references become NULL),
- `startup_events` before the cutoff, finished `device_usage` sessions, and removed
  `startup_items` whose `removed_at` is before the cutoff (present items are kept).

Camera/microphone sessions that Windows reports with a start before the cutoff are not
stored in the first place. Signature cache, trusted items, PortLens firewall rules, the
firewall change log and settings are kept. Settings shows the rows per table, the last run
and an "Apply now" button (`run_retention_now`).

The activity timeline reads `firewall_actions` as a sixth source (`firewallChange` events,
severity informational when verified, low when declined, medium otherwise).
