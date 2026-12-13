import { expect, test } from "bun:test";
import {
    createProxyCheck,
    lastForwardedIp,
    parseTrustProxy,
} from "./trustedProxy";

test("parseTrustProxy reads off, private ranges and lists", () => {
    expect(parseTrustProxy(undefined)).toBe(false);
    expect(parseTrustProxy("")).toBe(false);
    expect(parseTrustProxy("false")).toBe(false);
    expect(parseTrustProxy("true")).toBe(true);
    expect(parseTrustProxy("TRUE")).toBe(true);
    expect(parseTrustProxy("False")).toBe(false);
    expect(parseTrustProxy(" 10.0.0.0/8 ")).toBe("10.0.0.0/8");
});

test("false trusts nobody", () => {
    const check = createProxyCheck(false);
    expect(check("127.0.0.1")).toBe(false);
    expect(check("10.0.0.1")).toBe(false);
});

test("true trusts loopback and private addresses only", () => {
    const check = createProxyCheck(true);
    for (const address of [
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "10.1.2.3",
        "172.18.0.5",
        "::ffff:172.18.0.5",
        "192.168.1.1",
        "fd00::1",
    ]) {
        expect(check(address)).toBe(true);
    }
    for (const address of ["8.8.8.8", "172.32.0.1", "2001:db8::1", "unknown"]) {
        expect(check(address)).toBe(false);
    }
});

test("a list trusts exactly its addresses and ranges", () => {
    const check = createProxyCheck("10.0.1.15, 172.18.0.0/16, ::1");
    expect(check("10.0.1.15")).toBe(true);
    expect(check("10.0.1.16")).toBe(false);
    expect(check("172.18.200.1")).toBe(true);
    expect(check("::ffff:172.18.200.1")).toBe(true);
    expect(check("172.19.0.1")).toBe(false);
    expect(check("::1")).toBe(true);
    expect(check("127.0.0.1")).toBe(false);
});

test("a malformed list fails loudly", () => {
    expect(() => createProxyCheck("gateway")).toThrow(/not an IP/);
    expect(() => createProxyCheck("10.0.0.0/33")).toThrow(/prefix/);
    // A stray slash must not read as /0, which would trust everyone.
    expect(() => createProxyCheck("10.0.0.0/")).toThrow(/prefix/);
    expect(() => createProxyCheck("10.0.0.0/0x8")).toThrow(/prefix/);
    expect(() => createProxyCheck("10.0.0.0/8/1")).toThrow(/not an IP/);
});

test("lastForwardedIp takes the last entry only if it is an IP", () => {
    expect(lastForwardedIp("1.2.3.4, 10.0.0.1")).toBe("10.0.0.1");
    expect(lastForwardedIp("::1")).toBe("::1");
    expect(lastForwardedIp("1.2.3.4,")).toBeUndefined();
    expect(lastForwardedIp("1.2.3.4, not-an-ip")).toBeUndefined();
    expect(lastForwardedIp(null)).toBeUndefined();
});

test("empty list entries are skipped", () => {
    expect(createProxyCheck("10.0.0.1,,")("10.0.0.1")).toBe(true);
});
