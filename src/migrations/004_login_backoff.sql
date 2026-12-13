-- Wrong passwords per email address, for the per-account login backoff.
-- Keyed by the address as typed (lowercased), not the user id, so unknown
-- addresses are slowed down the same way and the answer reveals nothing.
CREATE TABLE login_failures (
    email TEXT PRIMARY KEY,
    failures INTEGER NOT NULL,
    last_failure_at INTEGER NOT NULL,
    locked_until INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX login_failures_last_failure_at ON login_failures (last_failure_at);
