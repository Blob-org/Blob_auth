import { Database } from "bun:sqlite";
import { migrate } from "./migrate";

export type User = {
    id: string;
    email: string;
    password_hash: string;
    // Encrypted (see mfa.ts). Set but not enabled while setup is unconfirmed.
    totp_secret: string | null;
    totp_enabled_at: number | null;
    // The last 30-second TOTP step accepted, so a code can't be used twice.
    totp_last_step: number | null;
    // Null until the user follows the link in the verification email.
    email_verified_at: number | null;
    // Milliseconds since the epoch.
    created_at: number;
};

export type RefreshToken = {
    id: string;
    user_id: string;
    expires_at: number;
    revoked_at: number | null;
    // 1 when the session was opened with a second factor.
    mfa: number;
};

const USER_COLUMNS =
    "id, email, password_hash, totp_secret, totp_enabled_at, totp_last_step, email_verified_at, created_at";

export function openDb(path: string) {
    const db = new Database(path, { create: true, strict: true });
    db.run("PRAGMA journal_mode = WAL");
    db.run("PRAGMA foreign_keys = ON");
    // Creates or upgrades the schema (src/migrations/*.sql).
    const migrated = migrate(db);

    return {
        // Schema versions before and after opening, for the startup log.
        migrated,

        createUser(email: string, passwordHash: string): User {
            const user = {
                id: crypto.randomUUID(),
                email,
                password_hash: passwordHash,
                created_at: Date.now(),
            };
            db.query(
                "INSERT INTO users (id, email, password_hash, created_at) VALUES ($id, $email, $password_hash, $created_at)",
            ).run(user);
            return {
                ...user,
                totp_secret: null,
                totp_enabled_at: null,
                totp_last_step: null,
                email_verified_at: null,
            };
        },

        findUserByEmail(email: string) {
            return db
                .query<User, [string]>(
                    `SELECT ${USER_COLUMNS} FROM users WHERE email = ?`,
                )
                .get(email);
        },

        findUserById(id: string) {
            return db
                .query<User, [string]>(
                    `SELECT ${USER_COLUMNS} FROM users WHERE id = ?`,
                )
                .get(id);
        },

        insertRefreshToken(
            userId: string,
            tokenHash: string,
            expiresAt: number,
            mfa: boolean,
        ) {
            db.query(
                "INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, mfa) VALUES (?, ?, ?, ?, ?)",
            ).run(
                crypto.randomUUID(),
                userId,
                tokenHash,
                expiresAt,
                mfa ? 1 : 0,
            );
        },

        findRefreshToken(tokenHash: string) {
            return db
                .query<RefreshToken, [string]>(
                    "SELECT id, user_id, expires_at, revoked_at, mfa FROM refresh_tokens WHERE token_hash = ?",
                )
                .get(tokenHash);
        },

        revokeRefreshToken(id: string) {
            db.query(
                "UPDATE refresh_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
            ).run(Date.now(), id);
        },

        revokeAllForUser(userId: string) {
            db.query(
                "UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            ).run(Date.now(), userId);
        },

        // Starts (or restarts) setup. MFA stays off until enableTotp.
        setTotpSecret(userId: string, encryptedSecret: string) {
            db.query(
                "UPDATE users SET totp_secret = ?, totp_enabled_at = NULL, totp_last_step = NULL WHERE id = ?",
            ).run(encryptedSecret, userId);
        },

        enableTotp(userId: string, step: number) {
            db.query(
                "UPDATE users SET totp_enabled_at = ?, totp_last_step = ? WHERE id = ?",
            ).run(Date.now(), step, userId);
        },

        disableTotp: db.transaction((userId: string) => {
            db.query(
                "UPDATE users SET totp_secret = NULL, totp_enabled_at = NULL, totp_last_step = NULL WHERE id = ?",
            ).run(userId);
            db.query("DELETE FROM recovery_codes WHERE user_id = ?").run(
                userId,
            );
        }),

        // False when that step (or a later one) was already used, including
        // by a request racing this one.
        claimTotpStep(userId: string, step: number): boolean {
            const { changes } = db
                .query(
                    "UPDATE users SET totp_last_step = ? WHERE id = ? AND (totp_last_step IS NULL OR totp_last_step < ?)",
                )
                .run(step, userId, step);
            return changes === 1;
        },

        replaceRecoveryCodes: db.transaction(
            (userId: string, codeHashes: string[]) => {
                db.query("DELETE FROM recovery_codes WHERE user_id = ?").run(
                    userId,
                );
                const insert = db.query(
                    "INSERT INTO recovery_codes (id, user_id, code_hash) VALUES (?, ?, ?)",
                );
                for (const hash of codeHashes) {
                    insert.run(crypto.randomUUID(), userId, hash);
                }
            },
        ),

        countUnusedRecoveryCodes(userId: string): number {
            return (
                db
                    .query<{ n: number }, [string]>(
                        "SELECT COUNT(*) AS n FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
                    )
                    .get(userId)?.n ?? 0
            );
        },

        // Marks the code used. False when it's wrong, someone else's, or
        // already used (including by a request racing this one).
        useRecoveryCode(userId: string, codeHash: string): boolean {
            const { changes } = db
                .query(
                    "UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
                )
                .run(Date.now(), userId, codeHash);
            return changes === 1;
        },

        // Starts a sign-in attempt for this address, for the per-account
        // backoff. Locked: returns when it may try again and counts nothing.
        // Otherwise counts the attempt as a wrong password up front, so
        // parallel requests can't all get past the check before any of them
        // is counted; clearLoginFailures undoes it when the password is
        // right. A streak older than `resetMs` starts over. From the
        // `threshold`th attempt on, sign-in locks for `baseMs`, doubling each
        // time, up to `maxMs`.
        beginLoginAttempt: db.transaction(
            (
                email: string,
                now: number,
                p: {
                    threshold: number;
                    baseMs: number;
                    maxMs: number;
                    resetMs: number;
                },
            ):
                | { locked: true; lockedUntil: number }
                | { locked: false; failures: number; lockedUntil: number } => {
                // Old streaks, of any address, are forgotten.
                db.query(
                    "DELETE FROM login_failures WHERE last_failure_at < ? AND locked_until < ?",
                ).run(now - p.resetMs, now);
                const row = db
                    .query<
                        { failures: number; locked_until: number },
                        [string]
                    >(
                        "SELECT failures, locked_until FROM login_failures WHERE email = ?",
                    )
                    .get(email);
                if (row && row.locked_until > now) {
                    return { locked: true, lockedUntil: row.locked_until };
                }
                const failures = (row?.failures ?? 0) + 1;
                const lockedUntil =
                    failures >= p.threshold
                        ? now +
                          Math.min(
                              p.baseMs * 2 ** (failures - p.threshold),
                              p.maxMs,
                          )
                        : 0;
                db.query(
                    `INSERT INTO login_failures (email, failures, last_failure_at, locked_until)
                     VALUES (?, ?, ?, ?)
                     ON CONFLICT (email) DO UPDATE SET
                        failures = excluded.failures,
                        last_failure_at = excluded.last_failure_at,
                        locked_until = excluded.locked_until`,
                ).run(email, failures, now, lockedUntil);
                return { locked: false, failures, lockedUntil };
            },
        ),

        clearLoginFailures(email: string) {
            db.query("DELETE FROM login_failures WHERE email = ?").run(email);
        },

        // Deletes the account for `email` if it was never confirmed and was
        // created before `createdBefore`. True if one was deleted.
        deleteUnverifiedUser(email: string, createdBefore: number): boolean {
            const { changes } = db
                .query(
                    "DELETE FROM users WHERE email = ? AND email_verified_at IS NULL AND created_at <= ?",
                )
                .run(email, createdBefore);
            return changes === 1;
        },

        // Stores a new pending link for the user, replacing any earlier one,
        // so only the latest email works.
        setEmailVerification(
            userId: string,
            tokenHash: string,
            expiresAt: number,
        ) {
            db.query(
                `INSERT INTO email_verifications (user_id, token_hash, expires_at, created_at)
                 VALUES (?, ?, ?, ?)
                 ON CONFLICT (user_id) DO UPDATE SET
                    token_hash = excluded.token_hash,
                    expires_at = excluded.expires_at,
                    created_at = excluded.created_at,
                    sends = sends + 1`,
            ).run(userId, tokenHash, expiresAt, Date.now());
        },

        // When the user's pending link was sent and how many emails this
        // sign-up has had, or null if none.
        emailVerificationSent(
            userId: string,
        ): { sentAt: number; sends: number } | null {
            return (
                db
                    .query<{ sentAt: number; sends: number }, [string]>(
                        "SELECT created_at AS sentAt, sends FROM email_verifications WHERE user_id = ?",
                    )
                    .get(userId) ?? null
            );
        },

        // The account a still-valid link belongs to, with its password hash,
        // so /verify-email can check the password before confirming.
        pendingEmailVerification(
            tokenHash: string,
        ): { userId: string; passwordHash: string } | null {
            return (
                db
                    .query<
                        { userId: string; passwordHash: string },
                        [string, number]
                    >(
                        `SELECT u.id AS userId, u.password_hash AS passwordHash
                         FROM email_verifications v JOIN users u ON u.id = v.user_id
                         WHERE v.token_hash = ? AND v.expires_at > ?`,
                    )
                    .get(tokenHash, Date.now()) ?? null
            );
        },

        // Marks the email verified and uses the link up. The user's id, or
        // null when the token is unknown, already used or expired.
        verifyEmail: db.transaction((tokenHash: string): string | null => {
            const row = db
                .query<{ user_id: string }, [string, number]>(
                    "SELECT user_id FROM email_verifications WHERE token_hash = ? AND expires_at > ?",
                )
                .get(tokenHash, Date.now());
            if (!row) return null;
            db.query(
                "UPDATE users SET email_verified_at = ? WHERE id = ? AND email_verified_at IS NULL",
            ).run(Date.now(), row.user_id);
            db.query("DELETE FROM email_verifications WHERE user_id = ?").run(
                row.user_id,
            );
            return row.user_id;
        }),

        // Stores a new reset link for the user, replacing any earlier one,
        // so only the latest email works. Emails are counted per
        // `windowMs`, starting over once a window has passed.
        setPasswordReset(
            userId: string,
            tokenHash: string,
            expiresAt: number,
            windowMs: number,
        ) {
            const now = Date.now();
            db.query(
                `INSERT INTO password_resets (user_id, token_hash, expires_at, created_at, sends, window_started_at)
                 VALUES ($userId, $tokenHash, $expiresAt, $now, 1, $now)
                 ON CONFLICT (user_id) DO UPDATE SET
                    token_hash = excluded.token_hash,
                    expires_at = excluded.expires_at,
                    created_at = excluded.created_at,
                    sends = CASE WHEN window_started_at <= $windowStart THEN 1 ELSE sends + 1 END,
                    window_started_at = CASE WHEN window_started_at <= $windowStart THEN $now ELSE window_started_at END`,
            ).run({
                userId,
                tokenHash,
                expiresAt,
                now,
                windowStart: now - windowMs,
            });
        },

        // When the user's latest reset email was sent, and how many were
        // sent in the window that started at windowStartedAt; null if none.
        passwordResetSent(userId: string): {
            sentAt: number;
            sends: number;
            windowStartedAt: number;
        } | null {
            return (
                db
                    .query<
                        {
                            sentAt: number;
                            sends: number;
                            windowStartedAt: number;
                        },
                        [string]
                    >(
                        "SELECT created_at AS sentAt, sends, window_started_at AS windowStartedAt FROM password_resets WHERE user_id = ?",
                    )
                    .get(userId) ?? null
            );
        },

        // The user a reset link belongs to, while it is unused and unexpired.
        findPasswordReset(tokenHash: string): string | null {
            return (
                db
                    .query<{ user_id: string }, [string, number]>(
                        "SELECT user_id FROM password_resets WHERE token_hash = ? AND expires_at > ?",
                    )
                    .get(tokenHash, Date.now())?.user_id ?? null
            );
        },

        // Uses the link up and sets the new password, all at once: the link
        // is deleted, every session is revoked, the login backoff streak is
        // cleared, and the address counts as confirmed (only its owner could
        // open the email). The user's id, or null when the link is unknown,
        // used (also by a request racing this one) or expired.
        resetPassword: db.transaction(
            (tokenHash: string, passwordHash: string): string | null => {
                const now = Date.now();
                const row = db
                    .query<
                        { user_id: string; email: string },
                        [string, number]
                    >(
                        `SELECT r.user_id, u.email FROM password_resets r
                         JOIN users u ON u.id = r.user_id
                         WHERE r.token_hash = ? AND r.expires_at > ?`,
                    )
                    .get(tokenHash, now);
                if (!row) return null;
                // Expired rather than deleted, so the daily email count
                // survives the reset.
                db.query(
                    "UPDATE password_resets SET expires_at = 0 WHERE user_id = ?",
                ).run(row.user_id);
                db.query(
                    "UPDATE users SET password_hash = ?, email_verified_at = COALESCE(email_verified_at, ?) WHERE id = ?",
                ).run(passwordHash, now, row.user_id);
                // A pending sign-up link would otherwise still work.
                db.query(
                    "DELETE FROM email_verifications WHERE user_id = ?",
                ).run(row.user_id);
                db.query(
                    "UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                ).run(now, row.user_id);
                db.query("DELETE FROM login_failures WHERE email = ?").run(
                    row.email,
                );
                return row.user_id;
            },
        ),

        // refresh_tokens and recovery_codes rows go with it (ON DELETE CASCADE).
        deleteUser(id: string) {
            db.query("DELETE FROM users WHERE id = ?").run(id);
        },

        close() {
            db.close();
        },
    };
}

export type Db = ReturnType<typeof openDb>;
