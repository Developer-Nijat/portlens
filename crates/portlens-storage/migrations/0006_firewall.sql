-- Phase 8: firewall engine.

-- Every requested firewall change, including declined and failed ones (audit trail).
-- Kept regardless of the history retention setting.
CREATE TABLE firewall_actions (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    operation  TEXT    NOT NULL CHECK (operation IN ('create', 'enable', 'disable', 'remove')),
    rule_name  TEXT    NOT NULL,
    outcome    TEXT    NOT NULL CHECK (outcome IN ('verified', 'unverified', 'failed', 'declined')),
    message    TEXT    NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX idx_firewall_actions_created ON firewall_actions (created_at);
