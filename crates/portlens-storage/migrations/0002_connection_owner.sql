-- Phase 3: keep the owner PID and name on each connection row. `process_id` stays NULL
-- for processes whose creation time Windows does not reveal (e.g. services to a standard
-- user), but port history can still say which program held the port.
ALTER TABLE connections ADD COLUMN pid INTEGER CHECK (pid IS NULL OR pid >= 0);
ALTER TABLE connections ADD COLUMN process_name TEXT;
CREATE INDEX idx_connections_pid ON connections (pid);
