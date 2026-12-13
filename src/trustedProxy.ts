import { BlockList, isIP } from "node:net";

// The same file is in Blob_api_gateway/src/trustedProxy.ts; keep them alike so both
// services read TRUST_PROXY the same way.

// Which connecting addresses may set the client IP with X-Forwarded-For.
// Anyone else's header is ignored, so a client that reaches this service
// directly can't pick its own rate-limit key.
//
// TRUST_PROXY:
// - unset or "false": nobody; the connecting address is the client.
// - "true": loopback and private addresses (a proxy on the same host or
//   network, e.g. Docker Compose or a load balancer in a VPC).
// - a comma-separated list of addresses and CIDR ranges, e.g.
//   "10.0.1.15, 172.18.0.0/16", to trust only those.
export type TrustProxy = boolean | string;

const PRIVATE_RANGES = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "::1/128",
    "fc00::/7",
];

function add(list: BlockList, entry: string) {
    const parts = entry.split("/");
    if (parts.length > 2) {
        throw new Error(
            `TRUST_PROXY: "${entry}" is not an IP address or CIDR range`,
        );
    }
    const [address = "", bits] = parts;
    const family = isIP(address);
    if (family === 0) {
        throw new Error(
            `TRUST_PROXY: "${entry}" is not an IP address or CIDR range`,
        );
    }
    const type = family === 4 ? "ipv4" : "ipv6";
    if (bits === undefined) {
        list.addAddress(address, type);
        return;
    }
    const prefix = Number(bits);
    if (
        !/^\d{1,3}$/.test(bits) ||
        prefix < 0 ||
        prefix > (family === 4 ? 32 : 128)
    ) {
        throw new Error(`TRUST_PROXY: "${entry}" has a bad prefix length`);
    }
    list.addSubnet(address, prefix, type);
}

export function parseTrustProxy(value: string | undefined): TrustProxy {
    const trimmed = value?.trim() ?? "";
    const word = trimmed.toLowerCase();
    if (word === "" || word === "false") return false;
    if (word === "true") return true;
    return trimmed;
}

// Throws on a malformed list, so a typo fails at startup instead of
// silently trusting nobody (or everybody).
export function createProxyCheck(
    trustProxy: TrustProxy,
): (address: string) => boolean {
    if (trustProxy === false) return () => false;
    const list = new BlockList();
    const entries =
        trustProxy === true
            ? PRIVATE_RANGES
            : trustProxy
                  .split(",")
                  .map((entry) => entry.trim())
                  .filter(Boolean);
    for (const entry of entries) add(list, entry);
    return (address) => {
        const family = isIP(address);
        if (family === 0) return false;
        // BlockList matches IPv4-mapped IPv6 (::ffff:10.0.0.1) against
        // IPv4 ranges when checked as ipv6.
        return list.check(address, family === 4 ? "ipv4" : "ipv6");
    };
}

// The client address a trusted proxy put last in X-Forwarded-For, or
// undefined when that entry is missing or isn't an IP, so a garbage value
// never becomes a rate-limit key or lands in a log line.
export function lastForwardedIp(header: string | null): string | undefined {
    const last = header?.split(",").at(-1)?.trim();
    return last && isIP(last) !== 0 ? last : undefined;
}
