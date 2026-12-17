-- Forgot-password links. One link per user; a new request replaces the old
-- one. Only the SHA-256 of the token is stored, like refresh tokens
-- and verification links, so a copy of the database can't reset passwords.
CREATE TABLE password_resets (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at INTEGER NOT NULL,
    -- When the latest link was sent, for the per-account cooldown.
    created_at INTEGER NOT NULL,
    -- Emails since window_started_at, to cap them per day: the row stays
    -- after a reset for that reason, with an expired token.
    sends INTEGER NOT NULL DEFAULT 1,
    window_started_at INTEGER NOT NULL
);
