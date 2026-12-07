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

### Signature cache (phase 4)

- One row per `(file_path, file_hash)`; only the newest row per path is loaded at start-up
  and reused only while size and mtime still match the file. Results without a hash
  (unreadable files) are not stored. `status` holds `<status>:<embedded|catalog|none>`.
- Writing a result also fills `processes.sha256` for running rows of that path.

Foreign keys from history tables use `ON DELETE SET NULL`, so retention cleanup of old
processes never cascades into deleting security history.

## Retention

`retentionDays` (1 to 365, default 30) is stored now; batched cleanup arrives with the event
engine (phase 5). Closed connections are kept until retention removes them.
