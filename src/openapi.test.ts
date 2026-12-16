import { expect, test } from "bun:test";
import spec from "../openapi.yaml";
import { generatePrivateJwk } from "../scripts/gen-key";
import { openDb } from "./db";
import { loadSigningKey } from "./keys";
import { createLogger } from "./log";
import { createSecretBox, generateMfaKey } from "./mfa";
import { createRoutes, ERROR_CODES } from "./routes";

// Served for people, not part of the API, so not in the spec.
const UNDOCUMENTED = new Set(["/docs", "/openapi.json"]);
const HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"];

const routes = createRoutes({
    db: openDb(":memory:"),
    key: await loadSigningKey(await generatePrivateJwk()),
    issuer: "http://auth.test",
    audience: ["blob_storage"],
    corsOrigin: "http://app.test",
    accessTtlSeconds: 60,
    refreshTtlSeconds: 60,
    cookieSecure: false,
    rateLimit: { limit: 20, windowMs: 60_000 },
    trustProxy: false,
    eraseUrls: [],
    emailVerification: {
        mailer: {
            sendVerification: async () => {},
            sendPasswordReset: async () => {},
        },
        appUrl: "http://app.test",
        ttlSeconds: 60,
        resendCooldownSeconds: 60,
    },
    passwordReset: { ttlSeconds: 3600, cooldownSeconds: 60, maxPerDay: 5 },
    logger: createLogger({ service: "auth", write: () => {} }),
    loginBackoff: {
        threshold: 5,
        baseSeconds: 30,
        maxSeconds: 900,
        resetSeconds: 3600,
    },
    passwordCheck: null,
    mfa: {
        box: await createSecretBox(generateMfaKey()),
        issuer: "test",
        tokenTtlSeconds: 60,
        maxAttempts: 5,
    },
});

// Docs routes use neither the request body nor the server.
const get = (path: "/openapi.json" | "/docs") =>
    routes[path].GET(
        new Request(`http://auth.test${path}`) as Bun.BunRequest,
        {} as Bun.Server<unknown>,
    );

test("the spec documents exactly the routes the server has", () => {
    const served = Object.entries(routes)
        .filter(([path]) => !UNDOCUMENTED.has(path))
        .flatMap(([path, handlers]) =>
            Object.keys(handlers)
                .filter((method) => HTTP_METHODS.includes(method))
                .map((method) => `${method} ${path}`),
        );
    const documented = Object.entries(
        spec.paths as Record<string, object>,
    ).flatMap(([path, operations]) =>
        Object.keys(operations).map(
            (method) => `${method.toUpperCase()} ${path}`,
        ),
    );

    expect(documented.sort()).toEqual(served.sort());
});

test("serves the spec as JSON and a Swagger UI page", async () => {
    const json = await get("/openapi.json");
    expect(json.status).toBe(200);
    expect((await json.json()).openapi).toStartWith("3.1");

    const page = await get("/docs");
    expect(page.headers.get("content-type")).toContain("text/html");
    expect(await page.text()).toContain("SwaggerUIBundle");
});

test("the spec's error codes are exactly the ones the service sends", () => {
    type Schema = { properties: { code: { enum: string[] } } };
    const { schemas } = (
        spec as { components: { schemas: { Error: Schema; MfaError: Schema } } }
    ).components;
    const sent = [...ERROR_CODES].sort();
    expect([...schemas.Error.properties.code.enum].sort()).toEqual(sent);
    expect([...schemas.MfaError.properties.code.enum].sort()).toEqual(sent);
});
