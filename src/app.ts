import { join } from "node:path";
import { openDb } from "./db";
import { loadSigningKey } from "./keys";
import { createLogger } from "./log";
import { mailerFromEnv } from "./mail";
import { createSecretBox } from "./mfa";
import { passwordCheckFromEnv } from "./pwned";
import { type AuthConfig, createRoutes, errorBody, instrument } from "./routes";
import { parseTrustProxy } from "./trustedProxy";

export type ServerOptions = Partial<AuthConfig> & {
    port?: number;
    dbPath?: string;
    privateJwk?: string;
    // MFA_ENCRYPTION_KEY: encrypts stored TOTP secrets.
    mfaKey?: string;
};

export async function startServer(options: ServerOptions = {}) {
    const env = process.env;
    const privateJwk = options.privateJwk ?? env.AUTH_PRIVATE_KEY;
    if (!privateJwk) {
        throw new Error(
            "Missing AUTH_PRIVATE_KEY. Run `bun run gen-key >> .env`.",
        );
    }

    const mfaKey = options.mfaKey ?? env.MFA_ENCRYPTION_KEY;
    if (!options.mfa && !mfaKey) {
        throw new Error(
            "Missing MFA_ENCRYPTION_KEY. Run `bun run gen-mfa-key >> .env`.",
        );
    }

    const port = options.port ?? Number(env.PORT ?? 4000);
    const logger = options.logger ?? createLogger({ service: "auth" });
    const config: AuthConfig = {
        db:
            options.db ??
            openDb(
                options.dbPath ??
                    env.DB_PATH ??
                    join(import.meta.dir, "..", "auth.sqlite"),
            ),
        key: options.key ?? (await loadSigningKey(privateJwk)),
        issuer: options.issuer ?? env.AUTH_ISSUER ?? `http://localhost:${port}`,
        audience:
            options.audience ??
            (env.AUTH_AUDIENCE ?? "blob_storage,todos_service").split(","),
        corsOrigin:
            options.corsOrigin ?? env.CORS_ORIGIN ?? "http://localhost:5173",
        accessTtlSeconds: options.accessTtlSeconds ?? 15 * 60,
        refreshTtlSeconds: options.refreshTtlSeconds ?? 14 * 24 * 60 * 60,
        cookieSecure: options.cookieSecure ?? env.COOKIE_SECURE !== "false",
        rateLimit: options.rateLimit ?? { limit: 20, windowMs: 60_000 },
        trustProxy: options.trustProxy ?? parseTrustProxy(env.TRUST_PROXY),
        eraseUrls:
            options.eraseUrls ??
            (env.ERASE_URLS ?? "http://localhost:3000/files")
                .split(",")
                .map((url) => url.trim())
                .filter(Boolean),
        logger,
        emailVerification: options.emailVerification ?? {
            mailer: mailerFromEnv(env, logger),
            appUrl: env.APP_URL || "http://localhost:5173",
            ttlSeconds: 24 * 60 * 60,
            resendCooldownSeconds: 60,
        },
        passwordReset: options.passwordReset ?? {
            ttlSeconds: 60 * 60,
            cooldownSeconds: 60,
            maxPerDay: 5,
        },
        loginBackoff: options.loginBackoff ?? {
            threshold: 5,
            baseSeconds: 30,
            maxSeconds: 15 * 60,
            resetSeconds: 60 * 60,
        },
        passwordCheck:
            options.passwordCheck !== undefined
                ? options.passwordCheck
                : passwordCheckFromEnv(env, logger),
        mfa: options.mfa ?? {
            box: await createSecretBox(mfaKey ?? ""),
            issuer: env.MFA_ISSUER ?? "Blob storage",
            tokenTtlSeconds: 5 * 60,
            maxAttempts: 5,
        },
    };

    const server = Bun.serve({
        port,
        routes: createRoutes(config),
        fetch: instrument(config.logger, "unmatched", () =>
            Response.json(errorBody("not_found"), { status: 404 }),
        ),
    });
    const { from, to } = config.db.migrated;
    if (from !== to) config.logger.info("database migrated", { from, to });
    config.logger.info("listening", { port: server.port });
    return server;
}

if (import.meta.main) {
    await startServer();
}
