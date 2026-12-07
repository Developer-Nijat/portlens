-- Phase 7: security engine.

-- What an alert is about (executable path, path + port, startup fingerprint). Further
-- occurrences for the same rule and subject are added to the active alert.
ALTER TABLE security_events ADD COLUMN subject TEXT;
ALTER TABLE security_events ADD COLUMN occurrences INTEGER NOT NULL DEFAULT 1 CHECK (occurrences >= 1);
ALTER TABLE security_events ADD COLUMN last_seen_at INTEGER;
-- The weighted signals behind risk_score: [{"label": ..., "weight": ...}].
ALTER TABLE security_events ADD COLUMN signals_json TEXT CHECK (signals_json IS NULL OR json_valid(signals_json));
CREATE INDEX idx_security_events_rule_subject ON security_events (rule_id, subject);

-- Rule + subject pairs the user marked as trusted: never raised again until removed.
CREATE TABLE alert_suppressions (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id    TEXT    NOT NULL,
    subject    TEXT    NOT NULL,
    reason     TEXT,
    created_at INTEGER NOT NULL,
    UNIQUE (rule_id, subject)
);
