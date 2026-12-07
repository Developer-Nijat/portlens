-- Phase 5: connections that were already open when PortLens started are marked, so the
-- timeline does not show them as "opened" at start-up time.
ALTER TABLE connections ADD COLUMN baseline INTEGER NOT NULL DEFAULT 0 CHECK (baseline IN (0, 1));
CREATE INDEX idx_connections_closed_at ON connections (closed_at);
CREATE INDEX idx_process_events_type_time ON process_events (event_type, occurred_at);
