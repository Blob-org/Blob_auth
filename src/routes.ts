import { errors, jwtVerify, SignJWT } from "jose";
import type { Db, User } from "./db";
import { docsRoutes } from "./docs";
import { ALG, type SigningKey } from "./keys";
import type { LogFields, Logger } from "./log";
import type { Mailer } from "./mail";
import {
    generateRecoveryCodes,
    looksLikeRecoveryCode,
    matchTotp,
    newTotpSecret,
    otpauthUrl,
    type SecretBox,
} from "./mfa";
import type { PasswordCheck } from "./pwned";
import { createRateLimiter } from "./rateLimit";
import {
    createProxyCheck,
    lastForwardedIp,
    type TrustProxy,
} from "./trustedProxy";

export type AuthConfig = {
    db: Db;
    key: SigningKey;
    issuer: string;
    audience: string[];
    corsOrigin: string;
    accessTtlSeconds: number;
    refreshTtlSeconds: number;
    cookieSecure: boolean;
    rateLimit: { limit: number; windowMs: number };
    // Connecting addresses whose X-Forwarded-For is believed, such as
    // api_gateway. See trustedProxy.ts.
    trustProxy: TrustProxy;
    // Called with DELETE and the user's own access token before an account
    // is deleted, so other services erase that user's data (GDPR).
    eraseUrls: string[];
    logger: Logger;
    emailVerification: {
        mailer: Mailer;
        // The frontend's address; links go to <appUrl>/verify-email.
        appUrl: string;
        // How long a link works.
        ttlSeconds: number;
        // Minimum time between two emails to the same user.
        resendCooldownSeconds: number;
    };
    // Forgot-password links, sent with emailVerification's mailer to
    // <appUrl>/reset-password.
    passwordReset: {
        // How long a link works.
        ttlSeconds: number;
        // Minimum time between two reset emails to the same user.
        cooldownSeconds: number;
        // At most this many reset emails per user per day.
        maxPerDay: number;
    };
    // Per-account slowdown after wrong passwords, on top of the per-IP
    // limit, so many IPs can't take turns guessing one account's password.
    loginBackoff: {
        // Wrong passwords in a row before sign-in is locked.
        threshold: number;
        // The first lock; each further wrong password doubles it.
        baseSeconds: number;
        maxSeconds: number;
        // A streak with no wrong password for this long starts over.
        resetSeconds: number;
    };
    // Rejects passwords known from data breaches at sign-up; null turns it
    // off. See pwned.ts.
    passwordCheck: PasswordCheck | null;
    mfa: {
        box: SecretBox;
        // Shown as the account's name in authenticator apps.
        issuer: string;
        // How long the user has to enter a code after the password step.
        tokenTtlSeconds: number;
        // Wrong codes allowed per password step before starting over.
        maxAttempts: number;
    };
};

// Per-request state: a logger that adds the request id to every line, and the
// user id once the request is authenticated (it goes on the access log line).
export type RequestContext = {
    log: Logger;
    requestId: string;
    userId?: string;
};

type Handler<R extends Request> = (
    request: R,
    server: Bun.Server<unknown>,
    ctx: RequestContext,
) => Response | Promise<Response>;

const REFRESH_COOKIE = "refresh_token";
// Audience of the short-lived token between the password and code steps.
// Only /login/mfa accepts it: authenticate() and the other services check
// for their own audience.
const MFA_AUDIENCE = "mfa";
// Verification emails per sign-up, the first one included, so resend can't
// be used to flood someone's inbox.
const MAX_VERIFICATION_EMAILS = 5;
const DAY_MS = 24 * 60 * 60 * 1000;
// A plain address (RFC 5322 addr-spec, ASCII): no display names, angle
// brackets, quotes or lists, which a mail provider could deliver to another
// mailbox than the one stored.
const emailPattern =
    /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$/;
const requestIdPattern = /^[A-Za-z0-9._-]{1,128}$/;

// Compared against when the email is unknown, so a failed login takes the same
// time whether or not the account exists.
const dummyHash = await Bun.password.hash("timing-equalizer");

const sha256 = (value: string) =>
    new Bun.CryptoHasher("sha256").update(value).digest("hex");

// 32 random bytes, base64url: refresh tokens and emailed links.
const newToken = () =>
    Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString(
        "base64url",
    );

// Changes whenever the password does (each hash has its own salt), so a
// step-two token from before a password reset stops working.
const passwordFingerprint = (passwordHash: string) =>
    sha256(passwordHash).slice(0, 16);

// "alice@example.com" -> "a***@example.com", so logs can be correlated without
// holding the address.
export function maskEmail(email: string) {
    const at = email.lastIndexOf("@");
    return at > 0 ? `${email[0]}***${email.slice(at)}` : "***";
}

// Every error this service answers with. `code` is stable and clients key
// on it (blob_frontend translates it); `error` is English text for people
// reading responses and logs, and may be reworded.
const ERRORS = {
    rate_limited: "Too many requests",
    login_backoff: "Too many wrong passwords for this account. Try again later",
    password_breached:
        "This password has appeared in a data breach. Choose another one",
    invalid_email: "Invalid email",
    invalid_password_length: "Password must be 8-256 characters",
    email_taken: "Email already registered",
    invalid_credentials: "Invalid email or password",
    mfa_token_expired: "Your sign-in expired. Sign in again.",
    invalid_code: "Invalid code",
    wrong_password: "Wrong password",
    mfa_already_on: "MFA is already on",
    mfa_not_on: "MFA is not on",
    mfa_setup_required: "Start with /mfa/setup",
    unauthorized: "Unauthorized",
    not_logged_in: "Not logged in",
    session_expired: "Session expired",
    email_not_verified: "Confirm your email address first",
    verification_expired:
        "This sign-up wasn't confirmed in time. Sign up again with the same address",
    invalid_verification_link: "This link is invalid or has expired",
    invalid_reset_link:
        "This password reset link is invalid, used or expired. Ask for a new one",
    erase_failed: "Could not erase your data, try again",
    internal_error: "Internal server error",
    not_found: "Not found",
} as const;

export type ErrorCode = keyof typeof ERRORS;

export const ERROR_CODES = Object.keys(ERRORS) as ErrorCode[];

export const errorBody = (code: ErrorCode) => ({ error: ERRORS[code], code });

function withFields(log: Logger, base: LogFields): Logger {
    return {
        debug: (message, fields) => log.debug(message, { ...base, ...fields }),
        info: (message, fields) => log.info(message, { ...base, ...fields }),
        warn: (message, fields) => log.warn(message, { ...base, ...fields }),
        error: (message, fields) => log.error(message, { ...base, ...fields }),
    };
}

// Wraps a handler with the request id (taken from the gateway's X-Request-Id
// or generated), echoes it on the response, and writes one access log line.
// `route` is the pattern, never the raw URL, so query strings stay out of logs.
export function instrument<R extends Request>(
    logger: Logger,
    route: string,
    handler: Handler<R>,
) {
    return async (request: R, server: Bun.Server<unknown>) => {
        const start = performance.now();
        const incoming = request.headers.get("x-request-id") ?? "";
        const requestId = requestIdPattern.test(incoming)
            ? incoming
            : crypto.randomUUID();
        const ctx: RequestContext = {
            requestId,
            log: withFields(logger, { requestId }),
        };

        let response: Response;
        try {
            response = await handler(request, server, ctx);
        } catch (err) {
            ctx.log.error("unhandled error", { route, error: String(err) });
            response = Response.json(errorBody("internal_error"), {
                status: 500,
            });
        }
        response.headers.set("X-Request-Id", requestId);
        ctx.log.info("request", {
            method: request.method,
            route,
            status: response.status,
            ms: Math.round(performance.now() - start),
            ...(ctx.userId ? { userId: ctx.userId } : {}),
        });
        return response;
    };
}

type RouteTable = Record<string, Record<string, Handler<Bun.BunRequest>>>;

function instrumentAll<T extends RouteTable>(logger: Logger, table: T) {
    return Object.fromEntries(
        Object.entries(table).map(([route, methods]) => [
            route,
            Object.fromEntries(
                Object.entries(methods).map(([method, handler]) => [
                    method,
                    instrument(logger, route, handler),
                ]),
            ),
        ]),
    ) as {
        [P in keyof T]: {
            [M in keyof T[P]]: (
                request: Bun.BunRequest,
                server: Bun.Server<unknown>,
            ) => Promise<Response>;
        };
    };
}

export function createRoutes(config: AuthConfig) {
    const { db, key } = config;
    const allow = createRateLimiter(config.rateLimit);

    const corsHeaders = {
        "Access-Control-Allow-Origin": config.corsOrigin,
        "Access-Control-Allow-Credentials": "true",
        "Access-Control-Allow-Headers": "Content-Type, Authorization",
        "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
        "Access-Control-Expose-Headers": "X-Request-Id, Retry-After",
        Vary: "Origin",
    };

    const json = (body: unknown, status = 200) =>
        Response.json(body, { status, headers: corsHeaders });

    // An error response: English `error` text plus a stable `code` that
    // clients map to text in the user's language.
    const fail = (
        code: ErrorCode,
        status: number,
        extra: Record<string, unknown> = {},
    ) => json({ ...errorBody(code), ...extra }, status);

    const preflight = () =>
        new Response(null, { status: 204, headers: corsHeaders });

    async function readBody(request: Request) {
        const body = await request.json().catch(() => null);
        return (body && typeof body === "object" ? body : {}) as Record<
            string,
            unknown
        >;
    }

    const field = (body: Record<string, unknown>, name: string) => {
        const value = body[name];
        return typeof value === "string" ? value : "";
    };

    async function readCredentials(request: Request) {
        const body = await readBody(request);
        return {
            email: field(body, "email").trim().toLowerCase(),
            password: field(body, "password"),
        };
    }

    // `amr` says how the user signed in (RFC 8176), so a service can require
    // a second factor for sensitive actions without asking auth_service.
    function signAccessToken(userId: string, mfa: boolean) {
        return new SignJWT({ amr: mfa ? ["pwd", "otp"] : ["pwd"] })
            .setProtectedHeader({ alg: ALG, kid: key.kid })
            .setSubject(userId)
            .setIssuer(config.issuer)
            .setAudience(config.audience)
            .setIssuedAt()
            .setExpirationTime(`${config.accessTtlSeconds}s`)
            .sign(key.privateKey);
    }

    // The user behind a valid `Authorization: Bearer` access token, if any.
    async function authenticate(request: Request) {
        const header = request.headers.get("authorization") ?? "";
        const token = header.startsWith("Bearer ") ? header.slice(7) : "";
        const payload = await jwtVerify(token, key.publicKey, {
            issuer: config.issuer,
            // Without this, any token signed by this key would pass,
            // including the step-two token issued before the MFA code.
            audience: config.audience,
            algorithms: [ALG],
        })
            .then((result) => result.payload)
            .catch(() => null);
        return payload?.sub ? db.findUserById(payload.sub) : null;
    }

    function issueRefreshToken(
        request: Bun.BunRequest,
        userId: string,
        mfa: boolean,
    ) {
        const token = newToken();
        db.insertRefreshToken(
            userId,
            sha256(token),
            Date.now() + config.refreshTtlSeconds * 1000,
            mfa,
        );
        request.cookies.set(REFRESH_COOKIE, token, {
            httpOnly: true,
            secure: config.cookieSecure,
            sameSite: "strict",
            path: "/",
            maxAge: config.refreshTtlSeconds,
        });
    }

    function clearRefreshCookie(request: Bun.BunRequest) {
        request.cookies.delete({ name: REFRESH_COOKIE, path: "/" });
    }

    function signMfaToken(user: User) {
        return new SignJWT({ pwd: passwordFingerprint(user.password_hash) })
            .setProtectedHeader({ alg: ALG, kid: key.kid })
            .setSubject(user.id)
            .setIssuer(config.issuer)
            .setAudience(MFA_AUDIENCE)
            .setJti(crypto.randomUUID())
            .setIssuedAt()
            .setExpirationTime(`${config.mfa.tokenTtlSeconds}s`)
            .sign(key.privateKey);
    }

    async function readMfaToken(
        token: string,
    ): Promise<
        | { userId: string; jti: string; expiresAt: number; pwd: unknown }
        | { error: "expired_token" | "invalid_token" }
    > {
        try {
            const { payload } = await jwtVerify(token, key.publicKey, {
                issuer: config.issuer,
                audience: MFA_AUDIENCE,
                algorithms: [ALG],
            });
            if (!payload.sub || !payload.jti || !payload.exp) {
                return { error: "invalid_token" };
            }
            return {
                userId: payload.sub,
                jti: payload.jti,
                pwd: payload.pwd,
                expiresAt: payload.exp * 1000,
            };
        } catch (error) {
            return {
                error:
                    error instanceof errors.JWTExpired
                        ? "expired_token"
                        : "invalid_token",
            };
        }
    }

    // Wrong codes per step-two token, in memory like the rate limiter. A
    // token that reached the limit, or was already used to sign in, is
    // refused until it expires.
    const mfaAttempts = new Map<string, { count: number; expiresAt: number }>();
    function mfaAttemptsLeft(jti: string) {
        const now = Date.now();
        for (const [id, entry] of mfaAttempts) {
            if (entry.expiresAt <= now) mfaAttempts.delete(id);
        }
        return config.mfa.maxAttempts - (mfaAttempts.get(jti)?.count ?? 0);
    }
    function recordMfaAttempt(jti: string, expiresAt: number, count = 1) {
        const entry = mfaAttempts.get(jti) ?? { count: 0, expiresAt };
        entry.count += count;
        mfaAttempts.set(jti, entry);
    }

    // Accepts a current TOTP code or an unused recovery code, and uses it up
    // so it can't be replayed. Null when it's wrong or already used.
    async function checkSecondFactor(
        user: User,
        code: string,
    ): Promise<"totp" | "recovery" | null> {
        if (!user.totp_secret || !user.totp_enabled_at) return null;
        if (looksLikeRecoveryCode(code)) {
            const hash = await config.mfa.box.hashRecoveryCode(code);
            return db.useRecoveryCode(user.id, hash) ? "recovery" : null;
        }
        const secret = await config.mfa.box.decrypt(user.totp_secret);
        const step = matchTotp(secret, code);
        if (step === null) return null;
        return db.claimTotpStep(user.id, step) ? "totp" : null;
    }

    // Behind the API gateway every request comes from the gateway's address.
    // When the connecting address is a trusted proxy, the client is the last
    // X-Forwarded-For entry: the one the gateway appended, which a client
    // can't forge. Anyone else's header is ignored, so a client that reaches
    // this service directly can't pick its own rate-limit key.
    const isTrustedProxy = createProxyCheck(config.trustProxy);
    function clientIp(request: Request, server: Bun.Server<unknown>) {
        const socketIp = server.requestIP(request)?.address;
        const forwarded =
            socketIp && isTrustedProxy(socketIp)
                ? lastForwardedIp(request.headers.get("x-forwarded-for"))
                : undefined;
        return forwarded || socketIp || "unknown";
    }

    // APP_URL without trailing slashes once, with a loop: CodeQL
    // flags /\/+$/ as slow on long runs of "/".
    let appBase = config.emailVerification.appUrl;
    while (appBase.endsWith("/")) appBase = appBase.slice(0, -1);

    // Creates a fresh link (replacing any earlier one) and emails it. A
    // failed send is logged, not thrown: the account exists either way and
    // the user can ask for another email.
    async function sendVerification(user: User, log: Logger) {
        const { mailer, ttlSeconds } = config.emailVerification;
        const token = newToken();
        // In the fragment, so the token never reaches a server log or a
        // Referer header.
        const link = `${appBase}/verify-email#token=${token}`;
        try {
            // Inside the try: resend doesn't await this, so a failed write
            // must not become an unhandled rejection.
            // Every link, resent ones too, ends when the account's first
            // one does, so resending can't hold an address for longer.
            db.setEmailVerification(
                user.id,
                sha256(token),
                user.created_at + ttlSeconds * 1000,
            );
            await mailer.sendVerification(user.email, link);
            log.info("verification email sent", { userId: user.id });
            return true;
        } catch (error) {
            log.error("verification email failed", {
                userId: user.id,
                error: String(error),
            });
            return false;
        }
    }

    // Like sendVerification: a new link replaces the old one, and a failed
    // send is logged, not thrown (nobody awaits it).
    async function sendPasswordReset(user: User, log: Logger) {
        const token = newToken();
        // In the fragment, so the token never reaches a server log or a
        // Referer header.
        const link = `${appBase}/reset-password#token=${token}`;
        try {
            db.setPasswordReset(
                user.id,
                sha256(token),
                Date.now() + config.passwordReset.ttlSeconds * 1000,
                DAY_MS,
            );
            await config.emailVerification.mailer.sendPasswordReset(
                user.email,
                link,
            );
            log.info("password reset email sent", { userId: user.id });
        } catch (error) {
            log.error("password reset email failed", {
                userId: user.id,
                error: String(error),
            });
        }
    }

    return instrumentAll(config.logger, {
        ...docsRoutes,

        "/register": {
            OPTIONS: preflight,
            POST: async (request, server, { log }) => {
                const ip = clientIp(request, server);
                if (!allow(ip)) {
                    log.warn("register rejected", {
                        reason: "rate_limited",
                        clientIp: ip,
                    });
                    return fail("rate_limited", 429);
                }
                const { email, password } = await readCredentials(request);
                const reject = (reason: string) =>
                    log.warn("register rejected", {
                        reason,
                        email: maskEmail(email),
                    });
                if (!emailPattern.test(email) || email.length > 254) {
                    reject("invalid_email");
                    return fail("invalid_email", 400);
                }
                if (password.length < 8 || password.length > 256) {
                    reject("invalid_password");
                    return fail("invalid_password_length", 400);
                }
                // An account nobody confirmed within the link's lifetime
                // doesn't hold the address any longer, so someone who signs
                // up with another person's email can't block them for good.
                if (
                    db.deleteUnverifiedUser(
                        email,
                        Date.now() - config.emailVerification.ttlSeconds * 1000,
                    )
                ) {
                    log.info("stale unverified account removed", {
                        email: maskEmail(email),
                    });
                }
                if (db.findUserByEmail(email)) {
                    reject("duplicate");
                    return fail("email_taken", 409);
                }
                // After the duplicate check: no third-party call when the
                // answer is 409 anyway.
                if ((await config.passwordCheck?.(password)) === true) {
                    reject("password_breached");
                    return fail("password_breached", 400);
                }

                const user = db.createUser(
                    email,
                    await Bun.password.hash(password),
                );
                log.info("user registered", { userId: user.id });
                // No sign-in until the address is confirmed, so the storage
                // quota can't be multiplied with made-up addresses.
                const emailSent = await sendVerification(user, log);
                return json(
                    {
                        id: user.id,
                        email: user.email,
                        verificationRequired: true,
                        emailSent,
                    },
                    201,
                );
            },
        },

        "/login": {
            OPTIONS: preflight,
            POST: async (request, server, ctx) => {
                const ip = clientIp(request, server);
                if (!allow(ip)) {
                    ctx.log.warn("login rate limited", { clientIp: ip });
                    return fail("rate_limited", 429);
                }
                const { email, password } = await readCredentials(request);
                // No account has an address this long (sign-up refuses
                // them), so don't store it in the backoff table.
                if (email.length > 254) {
                    ctx.log.warn("login failed", {
                        clientIp: ip,
                        reason: "unknown_email",
                    });
                    return fail("invalid_credentials", 401);
                }
                // Before the password check, so a locked account can't be
                // guessed at all. Unknown addresses are counted the same way,
                // so a lock says nothing about whether an account exists.
                const now = Date.now();
                const { loginBackoff: b } = config;
                const attempt = db.beginLoginAttempt(email, now, {
                    threshold: b.threshold,
                    baseMs: b.baseSeconds * 1000,
                    maxMs: b.maxSeconds * 1000,
                    resetMs: b.resetSeconds * 1000,
                });
                if (attempt.locked) {
                    const retryAfterSeconds = Math.ceil(
                        (attempt.lockedUntil - now) / 1000,
                    );
                    ctx.log.warn("login locked", {
                        email: maskEmail(email),
                        clientIp: ip,
                        retryAfterSeconds,
                    });
                    const response = fail("login_backoff", 429, {
                        retryAfterSeconds,
                    });
                    response.headers.set(
                        "Retry-After",
                        String(retryAfterSeconds),
                    );
                    return response;
                }
                const user = db.findUserByEmail(email);
                const valid = await Bun.password.verify(
                    password,
                    user?.password_hash ?? dummyHash,
                );
                if (!user || !valid) {
                    // The reason is for operators only; the client gets the
                    // same response either way.
                    ctx.log.warn("login failed", {
                        email: maskEmail(email),
                        clientIp: ip,
                        reason: user ? "wrong_password" : "unknown_email",
                        failures: attempt.failures,
                        ...(attempt.lockedUntil
                            ? {
                                  lockedForSeconds: Math.ceil(
                                      (attempt.lockedUntil - now) / 1000,
                                  ),
                              }
                            : {}),
                    });
                    return fail("invalid_credentials", 401);
                }
                // The attempt was counted up front; the password was right.
                db.clearLoginFailures(email);

                ctx.userId = user.id;
                // Only after the password check, so this doesn't tell anyone
                // which addresses have accounts.
                if (user.email_verified_at === null) {
                    // Past the link's lifetime a resend won't be sent, so
                    // say to sign up again instead.
                    const reason =
                        Date.now() >=
                        user.created_at +
                            config.emailVerification.ttlSeconds * 1000
                            ? "verification_expired"
                            : "email_not_verified";
                    ctx.log.info("login refused", {
                        reason,
                        userId: user.id,
                        clientIp: ip,
                    });
                    return fail(reason, 403);
                }
                if (user.totp_enabled_at) {
                    // Password is right; no session until the code is too.
                    ctx.log.info("mfa challenge issued", {
                        userId: user.id,
                        clientIp: ip,
                    });
                    return json({
                        mfaRequired: true,
                        mfaToken: await signMfaToken(user),
                    });
                }

                issueRefreshToken(request, user.id, false);
                ctx.log.info("login succeeded", {
                    userId: user.id,
                    clientIp: ip,
                });
                return json({
                    accessToken: await signAccessToken(user.id, false),
                });
            },
        },

        "/login/mfa": {
            OPTIONS: preflight,
            POST: async (request, server, ctx) => {
                const ip = clientIp(request, server);
                if (!allow(ip)) {
                    ctx.log.warn("mfa rate limited", { clientIp: ip });
                    return fail("rate_limited", 429);
                }
                const body = await readBody(request);
                const restart = (reason: string, userId?: string) => {
                    ctx.log.warn("mfa failed", {
                        reason,
                        clientIp: ip,
                        ...(userId ? { userId } : {}),
                    });
                    return fail("mfa_token_expired", 401, { restart: true });
                };

                const claims = await readMfaToken(field(body, "mfaToken"));
                if ("error" in claims) return restart(claims.error);
                ctx.userId = claims.userId;
                if (mfaAttemptsLeft(claims.jti) <= 0) {
                    return restart("too_many_attempts", claims.userId);
                }
                const user = db.findUserById(claims.userId);
                if (!user?.totp_enabled_at) {
                    return restart("invalid_token", claims.userId);
                }
                // The password was reset after this sign-in started.
                if (claims.pwd !== passwordFingerprint(user.password_hash)) {
                    return restart("password_changed", user.id);
                }

                const factor = await checkSecondFactor(
                    user,
                    field(body, "code"),
                );
                if (!factor) {
                    recordMfaAttempt(claims.jti, claims.expiresAt);
                    if (mfaAttemptsLeft(claims.jti) <= 0) {
                        return restart("too_many_attempts", user.id);
                    }
                    ctx.log.warn("mfa failed", {
                        reason: "wrong_code",
                        userId: user.id,
                        clientIp: ip,
                    });
                    return fail("invalid_code", 401);
                }
                // One sign-in per step-two token.
                recordMfaAttempt(
                    claims.jti,
                    claims.expiresAt,
                    config.mfa.maxAttempts,
                );
                if (factor === "recovery") {
                    ctx.log.warn("recovery code used", {
                        userId: user.id,
                        remaining: db.countUnusedRecoveryCodes(user.id),
                    });
                }

                issueRefreshToken(request, user.id, true);
                ctx.log.info("login succeeded", {
                    userId: user.id,
                    clientIp: ip,
                    mfa: factor,
                });
                return json({
                    accessToken: await signAccessToken(user.id, true),
                });
            },
        },

        "/verify-email": {
            OPTIONS: preflight,
            POST: async (request, server, ctx) => {
                const ip = clientIp(request, server);
                if (!allow(ip)) {
                    ctx.log.warn("verify email rate limited", { clientIp: ip });
                    return fail("rate_limited", 429);
                }
                const body = await readBody(request);
                const token = field(body, "token");
                const password = field(body, "password");
                // Real tokens are 43 characters.
                const tokenHash =
                    token && token.length <= 64 ? sha256(token) : null;
                const pending = tokenHash
                    ? db.pendingEmailVerification(tokenHash)
                    : null;
                if (!tokenHash || !pending) {
                    ctx.log.info("email verification failed", {
                        clientIp: ip,
                        reason: "invalid_link",
                    });
                    return fail("invalid_verification_link", 400);
                }
                // The link alone isn't enough: someone could sign up with
                // another person's address, and if that person opened the
                // email, the account (with the other's password) would be
                // confirmed for good. Only whoever chose the password can
                // confirm, and a wrong one leaves the link usable.
                const valid =
                    password.length > 0 &&
                    password.length <= 256 &&
                    (await Bun.password.verify(password, pending.passwordHash));
                if (!valid) {
                    ctx.log.warn("email verification failed", {
                        userId: pending.userId,
                        clientIp: ip,
                        reason: "wrong_password",
                    });
                    return fail("wrong_password", 401);
                }
                ctx.userId = pending.userId;
                // Checked again inside the transaction: the link may have
                // been used or replaced while the password was hashed.
                const userId = db.verifyEmail(tokenHash);
                if (!userId) {
                    ctx.log.info("email verification failed", {
                        clientIp: ip,
                        reason: "invalid_link",
                    });
                    return fail("invalid_verification_link", 400);
                }
                ctx.userId = userId;
                ctx.log.info("email verified", { userId });
                return json({ verified: true });
            },
        },

        "/verify-email/resend": {
            OPTIONS: preflight,
            POST: async (request, server, ctx) => {
                const ip = clientIp(request, server);
                if (!allow(ip)) {
                    ctx.log.warn("resend rate limited", { clientIp: ip });
                    return fail("rate_limited", 429);
                }
                const email = field(await readBody(request), "email")
                    .trim()
                    .toLowerCase();
                // Same answer whether or not the account exists or is
                // verified, so this can't be used to find accounts.
                const accepted = () => json({ accepted: true }, 202);
                const user =
                    email.length <= 254 && emailPattern.test(email)
                        ? db.findUserByEmail(email)
                        : null;
                if (!user || user.email_verified_at !== null) {
                    ctx.log.info("resend skipped", {
                        email: maskEmail(email),
                        reason: user ? "already_verified" : "unknown_email",
                    });
                    return accepted();
                }
                ctx.userId = user.id;
                if (
                    Date.now() >=
                    user.created_at + config.emailVerification.ttlSeconds * 1000
                ) {
                    // Too late for a link: signing up again starts over.
                    ctx.log.info("resend skipped", {
                        userId: user.id,
                        reason: "expired",
                    });
                    return accepted();
                }
                const sent = db.emailVerificationSent(user.id);
                const cooldown =
                    config.emailVerification.resendCooldownSeconds * 1000;
                const reason = !sent
                    ? null
                    : sent.sends >= MAX_VERIFICATION_EMAILS
                      ? "limit"
                      : Date.now() - sent.sentAt < cooldown
                        ? "cooldown"
                        : null;
                if (reason) {
                    ctx.log.info("resend skipped", { userId: user.id, reason });
                    return accepted();
                }
                // Not awaited, so an unconfirmed account answers as fast as
                // an unknown address. sendVerification logs its own errors.
                void sendVerification(user, ctx.log);
                return accepted();
            },
        },

        "/password/forgot": {
            OPTIONS: preflight,
            POST: async (request, server, ctx) => {
                const ip = clientIp(request, server);
                if (!allow(ip)) {
                    ctx.log.warn("password reset rate limited", {
                        clientIp: ip,
                    });
                    return fail("rate_limited", 429);
                }
                const email = field(await readBody(request), "email")
                    .trim()
                    .toLowerCase();
                // Same answer, as fast, whether or not the account exists, so
                // this can't be used to find accounts.
                const accepted = () => json({ accepted: true }, 202);
                const user =
                    email.length <= 254 && emailPattern.test(email)
                        ? db.findUserByEmail(email)
                        : null;
                if (!user) {
                    ctx.log.info("password reset skipped", {
                        email: maskEmail(email),
                        reason: "unknown_email",
                        clientIp: ip,
                    });
                    return accepted();
                }
                ctx.userId = user.id;
                // Per account, so many IPs together can't flood an inbox.
                const sent = db.passwordResetSent(user.id);
                const now = Date.now();
                const reason = !sent
                    ? null
                    : now - sent.sentAt <
                        config.passwordReset.cooldownSeconds * 1000
                      ? "cooldown"
                      : sent.sends >= config.passwordReset.maxPerDay &&
                          now - sent.windowStartedAt < DAY_MS
                        ? "limit"
                        : null;
                if (reason) {
                    ctx.log.info("password reset skipped", {
                        userId: user.id,
                        reason,
                        clientIp: ip,
                    });
                    return accepted();
                }
                ctx.log.info("password reset requested", {
                    userId: user.id,
                    clientIp: ip,
                });
                // Not awaited, so a known address answers as fast as an
                // unknown one. sendPasswordReset logs its own errors.
                void sendPasswordReset(user, ctx.log);
                return accepted();
            },
        },

        "/password/reset": {
            OPTIONS: preflight,
            POST: async (request, server, ctx) => {
                const ip = clientIp(request, server);
                if (!allow(ip)) {
                    ctx.log.warn("password reset rate limited", {
                        clientIp: ip,
                    });
                    return fail("rate_limited", 429);
                }
                const body = await readBody(request);
                const token = field(body, "token");
                const password = field(body, "password");
                // Real tokens are 43 characters.
                const tokenHash =
                    token && token.length <= 64 ? sha256(token) : null;
                const reject = (reason: string, userId?: string) =>
                    ctx.log.warn("password reset rejected", {
                        reason,
                        clientIp: ip,
                        ...(userId ? { userId } : {}),
                    });
                const userId = tokenHash
                    ? db.findPasswordReset(tokenHash)
                    : null;
                if (!tokenHash || !userId) {
                    reject("invalid_link");
                    return fail("invalid_reset_link", 400);
                }
                ctx.userId = userId;
                // The same rules as sign-up. A refused password leaves the
                // link usable, so the user can try another one.
                if (password.length < 8 || password.length > 256) {
                    reject("invalid_password", userId);
                    return fail("invalid_password_length", 400);
                }
                if ((await config.passwordCheck?.(password)) === true) {
                    reject("password_breached", userId);
                    return fail("password_breached", 400);
                }
                const passwordHash = await Bun.password.hash(password);
                // Checks the link again: another request may have used it
                // while this one was hashing.
                if (db.resetPassword(tokenHash, passwordHash) !== userId) {
                    reject("invalid_link", userId);
                    return fail("invalid_reset_link", 400);
                }
                clearRefreshCookie(request);
                ctx.log.info("password reset", { userId });
                return json({ reset: true });
            },
        },

        "/mfa/setup": {
            OPTIONS: preflight,
            POST: async (request, _server, ctx) => {
                const user = await authenticate(request);
                if (!user) return fail("unauthorized", 401);
                ctx.userId = user.id;
                if (user.totp_enabled_at) {
                    return fail("mfa_already_on", 409);
                }
                // Replaces any unfinished setup. MFA stays off until
                // /mfa/enable proves the app has the secret.
                const secret = newTotpSecret();
                db.setTotpSecret(user.id, await config.mfa.box.encrypt(secret));
                ctx.log.info("mfa setup started", { userId: user.id });
                return json({
                    secret,
                    otpauthUrl: otpauthUrl(
                        secret,
                        user.email,
                        config.mfa.issuer,
                    ),
                });
            },
        },

        "/mfa/enable": {
            OPTIONS: preflight,
            POST: async (request, server, ctx) => {
                const ip = clientIp(request, server);
                if (!allow(ip)) {
                    ctx.log.warn("mfa rate limited", { clientIp: ip });
                    return fail("rate_limited", 429);
                }
                const user = await authenticate(request);
                if (!user) return fail("unauthorized", 401);
                ctx.userId = user.id;
                if (user.totp_enabled_at) {
                    return fail("mfa_already_on", 409);
                }
                if (!user.totp_secret) {
                    return fail("mfa_setup_required", 400);
                }
                const body = await readBody(request);
                const step = matchTotp(
                    await config.mfa.box.decrypt(user.totp_secret),
                    field(body, "code"),
                );
                if (step === null) {
                    ctx.log.warn("mfa failed", {
                        reason: "wrong_code",
                        during: "enable",
                        userId: user.id,
                        clientIp: ip,
                    });
                    return fail("invalid_code", 401);
                }

                const recoveryCodes = generateRecoveryCodes();
                db.replaceRecoveryCodes(
                    user.id,
                    await Promise.all(
                        recoveryCodes.map((code) =>
                            config.mfa.box.hashRecoveryCode(code),
                        ),
                    ),
                );
                db.enableTotp(user.id, step);
                ctx.log.info("mfa enabled", { userId: user.id });
                // The only time the plain codes leave the server.
                return json({ recoveryCodes });
            },
        },

        "/mfa/disable": {
            OPTIONS: preflight,
            POST: async (request, server, ctx) => {
                const ip = clientIp(request, server);
                if (!allow(ip)) {
                    ctx.log.warn("mfa rate limited", { clientIp: ip });
                    return fail("rate_limited", 429);
                }
                const user = await authenticate(request);
                if (!user) return fail("unauthorized", 401);
                ctx.userId = user.id;
                if (!user.totp_enabled_at) {
                    return fail("mfa_not_on", 400);
                }
                const body = await readBody(request);
                if (
                    !(await Bun.password.verify(
                        field(body, "password"),
                        user.password_hash,
                    ))
                ) {
                    ctx.log.warn("mfa disable rejected", {
                        reason: "wrong_password",
                        userId: user.id,
                    });
                    return fail("wrong_password", 401);
                }
                if (!(await checkSecondFactor(user, field(body, "code")))) {
                    ctx.log.warn("mfa failed", {
                        reason: "wrong_code",
                        during: "disable",
                        userId: user.id,
                        clientIp: ip,
                    });
                    return fail("invalid_code", 401);
                }
                db.disableTotp(user.id);
                ctx.log.info("mfa disabled", { userId: user.id });
                return new Response(null, {
                    status: 204,
                    headers: corsHeaders,
                });
            },
        },

        "/refresh": {
            OPTIONS: preflight,
            POST: async (request, _server, ctx) => {
                const token = request.cookies.get(REFRESH_COOKIE);
                const stored = token
                    ? db.findRefreshToken(sha256(token))
                    : null;
                if (!stored) {
                    ctx.log.info("refresh rejected", {
                        reason: token ? "unknown_token" : "no_cookie",
                    });
                    clearRefreshCookie(request);
                    return fail("not_logged_in", 401);
                }
                if (stored.revoked_at !== null) {
                    // A rotated-out token was used again: it was probably stolen.
                    // Log the user out everywhere.
                    db.revokeAllForUser(stored.user_id);
                    ctx.log.warn("refresh token reuse detected", {
                        userId: stored.user_id,
                    });
                    clearRefreshCookie(request);
                    return fail("not_logged_in", 401);
                }
                if (stored.expires_at <= Date.now()) {
                    ctx.log.info("refresh rejected", {
                        reason: "expired",
                        userId: stored.user_id,
                    });
                    clearRefreshCookie(request);
                    return fail("session_expired", 401);
                }

                // The session keeps the strength it was opened with.
                const mfa = stored.mfa === 1;
                db.revokeRefreshToken(stored.id);
                issueRefreshToken(request, stored.user_id, mfa);
                ctx.userId = stored.user_id;
                ctx.log.debug("token refreshed", { userId: stored.user_id });
                return json({
                    accessToken: await signAccessToken(stored.user_id, mfa),
                });
            },
        },

        "/logout": {
            OPTIONS: preflight,
            POST: (request, _server, ctx) => {
                const token = request.cookies.get(REFRESH_COOKIE);
                const stored = token
                    ? db.findRefreshToken(sha256(token))
                    : null;
                if (stored) db.revokeRefreshToken(stored.id);
                ctx.userId = stored?.user_id;
                ctx.log.info(
                    "logged out",
                    stored ? { userId: stored.user_id } : {},
                );
                clearRefreshCookie(request);
                return new Response(null, {
                    status: 204,
                    headers: corsHeaders,
                });
            },
        },

        "/me": {
            OPTIONS: preflight,
            GET: async (request, _server, ctx) => {
                const user = await authenticate(request);
                if (!user) {
                    return fail("unauthorized", 401);
                }
                ctx.userId = user.id;
                return json({
                    id: user.id,
                    email: user.email,
                    mfaEnabled: user.totp_enabled_at !== null,
                });
            },
            // GDPR right to erasure. The password is asked again so a stolen
            // access token alone can't delete the account.
            DELETE: async (request, server, ctx) => {
                const ip = clientIp(request, server);
                if (!allow(ip)) {
                    ctx.log.warn("account deletion rejected", {
                        reason: "rate_limited",
                        clientIp: ip,
                    });
                    return fail("rate_limited", 429);
                }
                const user = await authenticate(request);
                if (!user) {
                    return fail("unauthorized", 401);
                }
                ctx.userId = user.id;
                const body = await readBody(request);
                if (
                    !(await Bun.password.verify(
                        field(body, "password"),
                        user.password_hash,
                    ))
                ) {
                    ctx.log.warn("account deletion rejected", {
                        reason: "wrong_password",
                        userId: user.id,
                    });
                    return fail("wrong_password", 401);
                }
                if (
                    user.totp_enabled_at &&
                    !(await checkSecondFactor(user, field(body, "code")))
                ) {
                    ctx.log.warn("account deletion rejected", {
                        reason: "wrong_code",
                        userId: user.id,
                    });
                    return fail("invalid_code", 401);
                }

                // Other services erase first. If one fails the account stays,
                // so the user can retry instead of leaving data nobody can
                // reach. Their erasure is idempotent, so retrying is safe.
                for (const url of config.eraseUrls) {
                    const status = await fetch(url, {
                        method: "DELETE",
                        headers: {
                            Authorization:
                                request.headers.get("authorization") ?? "",
                            "X-Request-Id": ctx.requestId,
                        },
                    })
                        .then((response) => response.status)
                        .catch(() => 0);
                    if (status < 200 || status > 299) {
                        ctx.log.error("account deletion failed", {
                            userId: user.id,
                            service: new URL(url).host,
                            status,
                        });
                        return fail("erase_failed", 502);
                    }
                }

                db.deleteUser(user.id);
                clearRefreshCookie(request);
                ctx.log.info("account deleted", { userId: user.id });
                return new Response(null, {
                    status: 204,
                    headers: corsHeaders,
                });
            },
        },

        "/.well-known/jwks.json": {
            GET: () =>
                Response.json(
                    { keys: [key.publicJwk] },
                    { headers: { "Cache-Control": "public, max-age=300" } },
                ),
        },
    });
}
