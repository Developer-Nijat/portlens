-- Phase 6: privacy engine.

-- Startup items: the raw command, enabled state and extra facts, and whether the item
-- appeared after PortLens' first inventory.
ALTER TABLE startup_items ADD COLUMN command TEXT;
ALTER TABLE startup_items ADD COLUMN enabled INTEGER CHECK (enabled IS NULL OR enabled IN (0, 1));
ALTER TABLE startup_items ADD COLUMN detail TEXT;
ALTER TABLE startup_items ADD COLUMN added_since_baseline INTEGER NOT NULL DEFAULT 0
    CHECK (added_since_baseline IN (0, 1));

-- Detected startup configuration changes (detection time; Windows keeps no change time).
CREATE TABLE startup_events (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    startup_item_id  INTEGER REFERENCES startup_items (id) ON DELETE SET NULL,
    event_type       TEXT    NOT NULL CHECK (event_type IN ('added', 'removed', 'modified')),
    source           TEXT    NOT NULL,
    scope            TEXT    NOT NULL CHECK (scope IN ('user', 'machine')),
    location         TEXT    NOT NULL,
    name             TEXT    NOT NULL,
    executable_path  TEXT,
    command          TEXT,
    previous_command TEXT,
    occurred_at      INTEGER NOT NULL
);
CREATE INDEX idx_startup_events_time ON startup_events (occurred_at);

-- Camera/microphone sessions as recorded by Windows (ConsentStore LastUsedTimeStart/Stop).
-- Windows keeps only the last session per app; PortLens keeps each one it observed.
CREATE TABLE device_usage (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    device       TEXT    NOT NULL CHECK (device IN ('camera', 'microphone')),
    app_id       TEXT    NOT NULL,
    display_name TEXT    NOT NULL,
    packaged     INTEGER NOT NULL CHECK (packaged IN (0, 1)),
    started_at   INTEGER NOT NULL,
    stopped_at   INTEGER,
    UNIQUE (device, app_id, started_at)
);
CREATE INDEX idx_device_usage_started ON device_usage (started_at);
