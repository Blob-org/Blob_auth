import { expect, test } from "bun:test";
import { createLogger } from "./log";
import { createPwnedCheck, passwordCheckFromEnv } from "./pwned";

const quiet = createLogger({ service: "auth", write: () => {} });

// SHA-1("password123") = CBFDAC6008F9CAB4083784CBD1874F76618D2A97
const PREFIX = "CBFDA";
const SUFFIX = "C6008F9CAB4083784CBD1874F76618D2A97";

function fakeApi(body: string, status = 200) {
    const calls: { url: string; init: RequestInit }[] = [];
    const fetch = async (url: string, init: RequestInit) => {
        calls.push({ url, init });
        return new Response(body, { status });
    };
    return { calls, fetch };
}

test("sends only the hash prefix and finds the suffix in the answer", async () => {
    const api = fakeApi(
        `0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n${SUFFIX}:2254650\r\n`,
    );
    const check = createPwnedCheck({ logger: quiet, fetch: api.fetch });
    expect(await check("password123")).toBe(true);
    expect(api.calls[0]?.url).toBe(
        `https://api.pwnedpasswords.com/range/${PREFIX}`,
    );
    expect(api.calls[0]?.url).not.toContain(SUFFIX);
    const headers = api.calls[0]?.init.headers as Record<string, string>;
    expect(headers["Add-Padding"]).toBe("true");
});

test("a suffix that is missing, or only padding (count 0), is not breached", async () => {
    expect(
        await createPwnedCheck({
            logger: quiet,
            fetch: fakeApi("0018A45C4D1DEF81644B54AB7F969B88D65:3\n").fetch,
        })("password123"),
    ).toBe(false);
    expect(
        await createPwnedCheck({
            logger: quiet,
            fetch: fakeApi(`${SUFFIX}:0\n`).fetch,
        })("password123"),
    ).toBe(false);
});

test("an unreachable or failing API means unknown, and is logged", async () => {
    const lines: string[] = [];
    const logger = createLogger({
        service: "auth",
        write: (line) => lines.push(line),
    });
    expect(
        await createPwnedCheck({ logger, fetch: fakeApi("", 503).fetch })(
            "password123",
        ),
    ).toBeNull();
    expect(
        await createPwnedCheck({
            logger,
            fetch: async () => {
                throw new Error("offline");
            },
        })("password123"),
    ).toBeNull();
    expect(lines.map((l) => JSON.parse(l).message)).toEqual([
        "breached password check unavailable",
        "breached password check unavailable",
    ]);
});

test("an API slower than the timeout means unknown", async () => {
    const check = createPwnedCheck({
        logger: quiet,
        timeoutMs: 20,
        fetch: (_url, init) =>
            new Promise((_resolve, reject) => {
                init.signal?.addEventListener("abort", () =>
                    reject(init.signal?.reason),
                );
            }),
    });
    expect(await check("password123")).toBeNull();
});

test("PWNED_PASSWORDS turns the check on (default) or off", () => {
    expect(passwordCheckFromEnv({}, quiet)).toBeFunction();
    expect(passwordCheckFromEnv({ PWNED_PASSWORDS: "OFF" }, quiet)).toBeNull();
    expect(() =>
        passwordCheckFromEnv({ PWNED_PASSWORDS: "maybe" }, quiet),
    ).toThrow(/"on" or "off"/);
});
