-- PortLens schema v1.
-- Conventions (see docs/DATABASE.md):
--   * every *_at column is UTC Unix milliseconds (INTEGER);
--   * a process is identified by (pid, created_at) because Windows reuses PIDs;
--   * IP addresses are stored in canonical text form (Rust std::net formatting);
--   * fingerprints are deterministic hashes computed by the engines, used for deduplication.
-- PRAGMA foreign_keys / journal_mode are connection settings and are applied by the
-- connection setup code, not here (journal_mode cannot change inside a transaction).

CREATE TABLE processes (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    pid              INTEGER NOT NULL CHECK (pid >= 0),
    -- Process creation time (GetProcessTimes), the second half of the identity.
    created_at       INTEGER NOT NULL,
    parent_pid       INTEGER,
    parent_created_at INTEGER,
    name             TEXT    NOT NULL,
    executable_path  TEXT,
    sha256           TEXT CHECK (sha256 IS NULL OR length(sha256) = 64),
    signature_status TEXT,
    publisher        TEXT,
    -- running | exited | access_denied | metadata_unavailable
    status           TEXT    NOT NULL DEFAULT 'running',
    first_seen       INTEGER NOT NULL,
    last_seen        INTEGER NOT NULL,
    exited_at        INTEGER,
    UNIQUE (pid, created_at)
);
CREATE INDEX idx_processes_pid       ON processes (pid);
CREATE INDEX idx_processes_last_seen ON processes (last_seen);
CREATE INDEX idx_processes_exe       ON processes (executable_path);

CREATE TABLE connections (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    -- Stable identity of one connection instance: protocol, endpoints and owning process identity.
    fingerprint    TEXT    NOT NULL,
    process_id     INTEGER REFERENCES processes (id) ON DELETE SET NULL,
    protocol       TEXT    NOT NULL CHECK (protocol IN ('tcp', 'tcp6', 'udp', 'udp6')),
    local_address  TEXT    NOT NULL,
    local_port     INTEGER NOT NULL CHECK (local_port BETWEEN 0 AND 65535),
    remote_address TEXT,
    remote_port    INTEGER CHECK (remote_port IS NULL OR remote_port BETWEEN 0 AND 65535),
    -- TCP state name, or 'endpoint' for UDP (UDP is connectionless).
    state          TEXT    NOT NULL,
    -- inbound | outbound | listening | unknown
    direction      TEXT    NOT NULL DEFAULT 'unknown',
    first_seen     INTEGER NOT NULL,
    last_seen      INTEGER NOT NULL,
    closed_at      INTEGER
);
-- An open connection appears exactly once; the same tuple may reappear later as a new row.
CREATE UNIQUE INDEX uq_connections_open_fingerprint ON connections (fingerprint) WHERE closed_at IS NULL;
CREATE INDEX idx_connections_process    ON connections (process_id);
CREATE INDEX idx_connections_first_seen ON connections (first_seen);
CREATE INDEX idx_connections_remote     ON connections (remote_address);
CREATE INDEX idx_connections_local_port ON connections (local_port);

CREATE TABLE process_events (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    process_id         INTEGER REFERENCES processes (id) ON DELETE SET NULL,
    pid                INTEGER NOT NULL,
    process_created_at INTEGER,
    -- started | exited | listening_opened | listening_closed | ...
    event_type         TEXT    NOT NULL,
    -- snapshot | etw
    source             TEXT    NOT NULL DEFAULT 'snapshot',
    details_json       TEXT CHECK (details_json IS NULL OR json_valid(details_json)),
    -- Deterministic key so the same observation (e.g. from ETW and a snapshot) is stored once.
    dedup_key          TEXT    NOT NULL UNIQUE,
    occurred_at        INTEGER NOT NULL
);
CREATE INDEX idx_process_events_time    ON process_events (occurred_at);
CREATE INDEX idx_process_events_process ON process_events (process_id);

CREATE TABLE security_events (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    process_id       INTEGER REFERENCES processes (id) ON DELETE SET NULL,
    connection_id    INTEGER REFERENCES connections (id) ON DELETE SET NULL,
    rule_id          TEXT    NOT NULL,
    severity         TEXT    NOT NULL CHECK (severity IN ('informational', 'low', 'medium', 'high', 'critical')),
    risk_score       INTEGER NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
    title            TEXT    NOT NULL,
    explanation      TEXT,
    evidence_json    TEXT CHECK (evidence_json IS NULL OR json_valid(evidence_json)),
    suggested_action TEXT,
    status           TEXT    NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved', 'dismissed')),
    user_decision    TEXT,
    dedup_key        TEXT    NOT NULL UNIQUE,
    occurred_at      INTEGER NOT NULL,
    resolved_at      INTEGER
);
CREATE INDEX idx_security_events_time     ON security_events (occurred_at);
CREATE INDEX idx_security_events_severity ON security_events (severity);
CREATE INDEX idx_security_events_status   ON security_events (status);
CREATE INDEX idx_security_events_process  ON security_events (process_id);

CREATE TABLE startup_items (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    -- Stable identity: source + location + entry name.
    fingerprint      TEXT    NOT NULL UNIQUE,
    -- registry_run | registry_run_once | startup_folder | scheduled_task
    source           TEXT    NOT NULL,
    -- Registry key path, folder path or task path the entry was read from.
    location         TEXT    NOT NULL,
    scope            TEXT    NOT NULL CHECK (scope IN ('user', 'machine')),
    name             TEXT    NOT NULL,
    executable_path  TEXT,
    arguments        TEXT,
    publisher        TEXT,
    signature_status TEXT,
    first_seen       INTEGER NOT NULL,
    last_seen        INTEGER NOT NULL,
    removed_at       INTEGER,
    is_present       INTEGER NOT NULL DEFAULT 1 CHECK (is_present IN (0, 1))
);
CREATE INDEX idx_startup_items_present ON startup_items (is_present);

-- Only rules created by PortLens are recorded here; PortLens never edits other rules.
CREATE TABLE firewall_rules (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    windows_rule_name   TEXT    NOT NULL UNIQUE,
    display_name        TEXT    NOT NULL,
    executable_path     TEXT,
    protocol            TEXT,
    local_port          TEXT,
    remote_address      TEXT,
    direction           TEXT    NOT NULL CHECK (direction IN ('in', 'out')),
    action              TEXT    NOT NULL CHECK (action IN ('block', 'allow')),
    -- NET_FW_PROFILE_TYPE2 bitmask (domain=1, private=2, public=4).
    profile             INTEGER NOT NULL,
    enabled             INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    -- State read back from Windows before a change, to support "restore previous state".
    previous_state_json TEXT CHECK (previous_state_json IS NULL OR json_valid(previous_state_json)),
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL,
    removed_at          INTEGER
);

CREATE TABLE signature_cache (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    file_path        TEXT    NOT NULL,
    file_hash        TEXT    NOT NULL CHECK (length(file_hash) = 64),
    -- Cheap pre-check before re-hashing: a size/mtime change invalidates the entry.
    file_size        INTEGER NOT NULL,
    file_modified_at INTEGER NOT NULL,
    status           TEXT    NOT NULL,
    publisher        TEXT,
    checked_at       INTEGER NOT NULL,
    UNIQUE (file_path, file_hash)
);
CREATE INDEX idx_signature_cache_path ON signature_cache (file_path);

CREATE TABLE app_settings (
    key        TEXT PRIMARY KEY,
    value_json TEXT    NOT NULL CHECK (json_valid(value_json)),
    updated_at INTEGER NOT NULL
);
