import type { Logger } from "./log";

// Whether a password appears in a known data breach, using the Have I Been
// Pwned "range" API (k-anonymity): only the first 5 hex characters of the
// password's SHA-1 leave this service, and the answer lists every suffix
// with that prefix. https://haveibeenpwned.com/API/v3#PwnedPasswords
//
// true: breached. false: not found. null: couldn't tell (the API was slow
// or unreachable); sign-up then goes ahead rather than depending on a third
// party.
export type PasswordCheck = (password: string) => Promise<boolean | null>;

const RANGE_URL = "https://api.pwnedpasswords.com/range/";

export function createPwnedCheck({
    logger,
    fetch: fetchFn = fetch,
    timeoutMs = 2000,
}: {
    logger: Logger;
    fetch?: (url: string, init: RequestInit) => Promise<Response>;
    timeoutMs?: number;
}): PasswordCheck {
    return async (password) => {
        const hash = new Bun.CryptoHasher("sha1")
            .update(password)
            .digest("hex")
            .toUpperCase();
        const prefix = hash.slice(0, 5);
        const suffix = hash.slice(5);
        try {
            const response = await fetchFn(RANGE_URL + prefix, {
                // Padding hides how many suffixes the prefix really has.
                headers: { "Add-Padding": "true", "User-Agent": "blob-auth" },
                signal: AbortSignal.timeout(timeoutMs),
            });
            if (!response.ok) {
                await response.body?.cancel();
                throw new Error(`HTTP ${response.status}`);
            }
            for (const line of (await response.text()).split("\n")) {
                const [candidate, count] = line.trim().split(":");
                // Padding lines have a count of 0.
                if (candidate === suffix) return Number(count) > 0;
            }
            return false;
        } catch (error) {
            logger.warn("breached password check unavailable", {
                error: String(error),
            });
            return null;
        }
    };
}

// PWNED_PASSWORDS: "on" (the default) or "off", e.g. for a network without
// internet access.
export function passwordCheckFromEnv(
    env: Record<string, string | undefined>,
    logger: Logger,
): PasswordCheck | null {
    const value = (env.PWNED_PASSWORDS ?? "on").trim().toLowerCase();
    if (value === "off") {
        logger.warn(
            "PWNED_PASSWORDS=off: sign-up doesn't check passwords against known breaches.",
        );
        return null;
    }
    if (value !== "on") {
        throw new Error(
            `PWNED_PASSWORDS must be "on" or "off", not "${value}".`,
        );
    }
    return createPwnedCheck({ logger });
}
