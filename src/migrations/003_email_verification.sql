-- Email verification at sign-up: no sign-in until the address is confirmed.

ALTER TABLE users ADD COLUMN email_verified_at INTEGER;
-- Accounts from before verification existed keep working.
UPDATE users SET email_verified_at = created_at;

-- One pending link per user; a new one replaces the old. Only the SHA-256
-- of the token is stored, like refresh tokens.
CREATE TABLE email_verifications (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at INTEGER NOT NULL,
    -- When the latest link was sent.
    created_at INTEGER NOT NULL,
    -- Emails sent for this sign-up, to cap resends.
    sends INTEGER NOT NULL DEFAULT 1
);
