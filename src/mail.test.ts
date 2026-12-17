import { expect, test } from "bun:test";
import type { SendEmailCommand } from "@aws-sdk/client-sesv2";
import { createLogger } from "./log";
import {
    appUrlFromEnv,
    createLogMailer,
    createSesMailer,
    mailerFromEnv,
} from "./mail";

const quiet = createLogger({ service: "auth", write: () => {} });

test("the SES mailer sends a text and HTML email with the link", async () => {
    const commands: SendEmailCommand[] = [];
    const mailer = createSesMailer({
        from: "Blob storage <no-reply@example.com>",
        client: {
            send: (async (command: SendEmailCommand) => {
                commands.push(command);
                return {};
            }) as never,
        },
    });

    await mailer.sendVerification(
        "user@example.com",
        "https://app.example.com/verify-email#token=abc&x=1",
    );

    const input = commands[0]?.input;
    expect(input?.FromEmailAddress).toBe("Blob storage <no-reply@example.com>");
    expect(input?.Destination?.ToAddresses).toEqual(["user@example.com"]);
    const body = input?.Content?.Simple?.Body;
    expect(body?.Text?.Data).toContain(
        "https://app.example.com/verify-email#token=abc&x=1",
    );
    // Escaped inside the href.
    expect(body?.Html?.Data).toContain(
        'href="https://app.example.com/verify-email#token=abc&amp;x=1"',
    );
});

test("the SES mailer sends the password reset email with its link", async () => {
    const commands: SendEmailCommand[] = [];
    const mailer = createSesMailer({
        from: "no-reply@example.com",
        client: {
            send: (async (command: SendEmailCommand) => {
                commands.push(command);
                return {};
            }) as never,
        },
    });
    await mailer.sendPasswordReset(
        "user@example.com",
        "https://app.example.com/reset-password#token=abc",
    );
    const input = commands[0]?.input;
    expect(input?.Destination?.ToAddresses).toEqual(["user@example.com"]);
    expect(input?.Content?.Simple?.Subject?.Data).toBe("Reset your password");
    expect(input?.Content?.Simple?.Body?.Text?.Data).toContain(
        "https://app.example.com/reset-password#token=abc",
    );
    expect(input?.Content?.Simple?.Body?.Html?.Data).toContain(
        'href="https://app.example.com/reset-password#token=abc"',
    );
});

test("the log mailer writes the link to the log instead", async () => {
    const lines: string[] = [];
    const mailer = createLogMailer(
        createLogger({ service: "auth", write: (line) => lines.push(line) }),
    );
    await mailer.sendVerification("user@example.com", "http://x/#token=t");
    expect(JSON.parse(lines[0] ?? "{}")).toMatchObject({
        level: "warn",
        to: "user@example.com",
        link: "http://x/#token=t",
    });
    await mailer.sendPasswordReset("user@example.com", "http://x/#token=r");
    expect(JSON.parse(lines[1] ?? "{}")).toMatchObject({
        kind: "password_reset",
        link: "http://x/#token=r",
    });
});

test("MAIL_TRANSPORT picks the mailer and refuses bad settings", () => {
    expect(mailerFromEnv({}, quiet)).toBeDefined();
    expect(
        mailerFromEnv(
            {
                MAIL_TRANSPORT: "SES",
                MAIL_FROM: "a@example.com",
                AWS_REGION: "eu-central-1",
            },
            quiet,
        ),
    ).toBeDefined();
    expect(() => mailerFromEnv({ MAIL_TRANSPORT: "ses" }, quiet)).toThrow(
        /MAIL_FROM/,
    );
    expect(() =>
        mailerFromEnv(
            { MAIL_TRANSPORT: "ses", MAIL_FROM: "a@example.com" },
            quiet,
        ),
    ).toThrow(/REGION/);
    // An empty SES_REGION (as in .env.example) falls back to AWS_REGION.
    expect(
        mailerFromEnv(
            {
                MAIL_TRANSPORT: "ses",
                MAIL_FROM: "a@example.com",
                SES_REGION: "",
                AWS_REGION: "eu-central-1",
            },
            quiet,
        ),
    ).toBeDefined();
    expect(() => mailerFromEnv({ NODE_ENV: "production" }, quiet)).toThrow(
        /MAIL_TRANSPORT/,
    );
    expect(
        mailerFromEnv({ NODE_ENV: "production", MAIL_TRANSPORT: "log" }, quiet),
    ).toBeDefined();
    expect(() => mailerFromEnv({ MAIL_TRANSPORT: "smtp" }, quiet)).toThrow(
        /"ses" or "log"/,
    );
});

test("APP_URL is required in production and must be an http(s) URL", () => {
    expect(appUrlFromEnv({})).toBe("http://localhost:5173");
    expect(appUrlFromEnv({ APP_URL: " https://files.example.com " })).toBe(
        "https://files.example.com",
    );
    expect(() => appUrlFromEnv({ NODE_ENV: "production" })).toThrow(
        "Set APP_URL",
    );
    expect(() =>
        appUrlFromEnv({ NODE_ENV: "production", APP_URL: "  " }),
    ).toThrow("Set APP_URL");
    expect(
        appUrlFromEnv({
            NODE_ENV: "production",
            APP_URL: "https://files.example.com",
        }),
    ).toBe("https://files.example.com");
    expect(() => appUrlFromEnv({ APP_URL: "files.example.com" })).toThrow(
        "http(s) URL",
    );
    expect(() => appUrlFromEnv({ APP_URL: "javascript:alert(1)" })).toThrow(
        "http(s) URL",
    );
    for (const APP_URL of ["https://x.example/?a=1", "https://x.example/#y"]) {
        expect(() => appUrlFromEnv({ APP_URL })).toThrow("without a query");
    }
});
