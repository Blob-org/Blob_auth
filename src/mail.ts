import { SESv2Client, SendEmailCommand } from "@aws-sdk/client-sesv2";
import type { Logger } from "./log";

// Sends the emails auth_service needs. The link in a verification email is
// a credential: never log it, except with the "log" transport, which exists
// so local development and the e2e suite work without a mail provider.
export type Mailer = {
    sendVerification(to: string, link: string): Promise<void>;
};

function verificationEmail(link: string) {
    const subject = "Confirm your email address";
    const text = [
        "Confirm your email address to finish creating your account:",
        "",
        link,
        "",
        "The link works once and expires soon. If you didn't sign up yourself, don't click it: ignore this email and the sign-up is never confirmed.",
    ].join("\n");
    const href = link.replaceAll("&", "&amp;").replaceAll('"', "&quot;");
    const html = `<p>Confirm your email address to finish creating your account:</p>
<p><a href="${href}">Confirm email address</a></p>
<p>The link works once and expires soon. If you didn't sign up yourself, don't click it: ignore this email and the sign-up is never confirmed.</p>`;
    return { subject, text, html };
}

// The SDK has no timeouts by default; sign-up waits on this send.
const sesTimeouts = { connectionTimeout: 3000, requestTimeout: 5000 };

// Amazon SES (API v2). Credentials and region come from the usual AWS
// sources: environment, shared config, or the task role.
export function createSesMailer({
    from,
    client = new SESv2Client({ requestHandler: sesTimeouts, maxAttempts: 2 }),
}: {
    from: string;
    client?: Pick<SESv2Client, "send">;
}): Mailer {
    return {
        async sendVerification(to, link) {
            const { subject, text, html } = verificationEmail(link);
            await client.send(
                new SendEmailCommand({
                    FromEmailAddress: from,
                    Destination: { ToAddresses: [to] },
                    Content: {
                        Simple: {
                            Subject: { Data: subject, Charset: "UTF-8" },
                            Body: {
                                Text: { Data: text, Charset: "UTF-8" },
                                Html: { Data: html, Charset: "UTF-8" },
                            },
                        },
                    },
                }),
            );
        },
    };
}

// Writes the email, full address and link included, to the log instead of
// sending it. Local use only: the e2e suite reads the link from here.
export function createLogMailer(logger: Logger): Mailer {
    return {
        async sendVerification(to, link) {
            logger.warn("email not sent (MAIL_TRANSPORT=log)", {
                kind: "verification",
                to,
                link,
            });
        },
    };
}

// The frontend's address, which verification links point to. Required in
// production: a missing APP_URL would silently send every user a link to
// localhost, and no sign-up could be confirmed.
export function appUrlFromEnv(env: Record<string, string | undefined>): string {
    const raw = env.APP_URL?.trim();
    if (!raw) {
        if (env.NODE_ENV === "production") {
            throw new Error(
                "Set APP_URL (the frontend's address, e.g. https://files.example.com) when NODE_ENV=production: verification links point there.",
            );
        }
        return "http://localhost:5173";
    }
    let url: URL;
    try {
        url = new URL(raw);
    } catch {
        throw new Error(`APP_URL must be an http(s) URL, not "${raw}".`);
    }
    // Links are <APP_URL>/verify-email#token=…, so a query or fragment
    // here would break every one of them.
    if (
        (url.protocol !== "https:" && url.protocol !== "http:") ||
        url.search ||
        url.hash
    ) {
        throw new Error(
            `APP_URL must be an http(s) URL without a query or fragment, not "${raw}".`,
        );
    }
    return raw;
}

// MAIL_TRANSPORT: "ses" (needs MAIL_FROM, a verified SES identity) or "log"
// (the default, for local use).
export function mailerFromEnv(
    env: Record<string, string | undefined>,
    logger: Logger,
): Mailer {
    // In production the transport must be chosen on purpose: falling back to
    // "log" there would put every verification link in the logs.
    if (!env.MAIL_TRANSPORT && env.NODE_ENV === "production") {
        throw new Error(
            'Set MAIL_TRANSPORT ("ses", or "log" to write emails to the log) when NODE_ENV=production.',
        );
    }
    const transport = (env.MAIL_TRANSPORT ?? "log").trim().toLowerCase();
    if (transport === "ses") {
        if (!env.MAIL_FROM) {
            throw new Error(
                "MAIL_TRANSPORT=ses needs MAIL_FROM, an address or domain verified in SES.",
            );
        }
        const region = env.SES_REGION || env.AWS_REGION;
        if (!region) {
            throw new Error(
                "MAIL_TRANSPORT=ses needs SES_REGION or AWS_REGION.",
            );
        }
        return createSesMailer({
            from: env.MAIL_FROM,
            client: new SESv2Client({
                region,
                requestHandler: sesTimeouts,
                // Sign-up waits on this; a failed send can be resent.
                maxAttempts: 2,
            }),
        });
    }
    if (transport === "log") {
        logger.warn(
            "MAIL_TRANSPORT=log: emails are written to this log, not sent. Use ses in production.",
        );
        return createLogMailer(logger);
    }
    throw new Error(
        `MAIL_TRANSPORT must be "ses" or "log", not "${transport}".`,
    );
}
