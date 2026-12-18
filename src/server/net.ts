import dns from "node:dns";
import net from "node:net";
import { Agent, fetch as undiciFetch } from "undici";
import { serverConfig } from "./config";

/**
 * Network egress guard.
 *
 * In public mode every scanner connection must land on a public, routable
 * address. Checking the target once at submission time is not enough: an HTTP
 * redirect or a DNS record that changes between checks (DNS rebinding) could
 * still steer a probe at 127.0.0.1, 169.254.169.254 or a private network. So
 * the guard runs at connect time, on the resolved address, for every hop.
 */

function ipv4ToInt(ip: string): number {
  return ip.split(".").reduce((acc, oct) => (acc << 8) + (parseInt(oct, 10) & 255), 0) >>> 0;
}

const BLOCKED_V4: [string, number][] = [
  ["0.0.0.0", 8], // "this" network
  ["10.0.0.0", 8], // private
  ["100.64.0.0", 10], // carrier-grade NAT
  ["127.0.0.0", 8], // loopback
  ["169.254.0.0", 16], // link-local, cloud metadata
  ["172.16.0.0", 12], // private
  ["192.0.0.0", 24], // IETF protocol assignments
  ["192.0.2.0", 24], // TEST-NET-1
  ["192.88.99.0", 24], // 6to4 relay
  ["192.168.0.0", 16], // private
  ["198.18.0.0", 15], // benchmarking
  ["198.51.100.0", 24], // TEST-NET-2
  ["203.0.113.0", 24], // TEST-NET-3
  ["224.0.0.0", 4], // multicast
  ["240.0.0.0", 4], // reserved + broadcast
];

function v4Blocked(ip: string): boolean {
  const n = ipv4ToInt(ip);
  return BLOCKED_V4.some(([base, bits]) => {
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    return (n & mask) === (ipv4ToInt(base) & mask);
  });
}

function expandV6(ip: string): number[] | null {
  let addr = ip.toLowerCase().split("%")[0] ?? "";
  // Embedded IPv4 tail (e.g. ::ffff:1.2.3.4)
  const v4Tail = addr.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4Tail?.[1]) {
    const n = ipv4ToInt(v4Tail[1]);
    addr = addr.replace(
      v4Tail[1],
      `${((n >>> 16) & 0xffff).toString(16)}:${(n & 0xffff).toString(16)}`,
    );
  }
  const [head, tail] = addr.split("::");
  const h = head ? head.split(":") : [];
  const t = tail !== undefined ? (tail ? tail.split(":") : []) : [];
  const missing = addr.includes("::") ? 8 - h.length - t.length : 0;
  const parts = [...h, ...Array(Math.max(0, missing)).fill("0"), ...t];
  if (parts.length !== 8) return null;
  const nums = parts.map((p) => parseInt(p || "0", 16));
  return nums.some((x) => !Number.isFinite(x) || x < 0 || x > 0xffff) ? null : nums;
}

function v6Blocked(ip: string): boolean {
  const p = expandV6(ip);
  if (!p) return true; // unparseable → refuse
  const [a = 0, b = 0, , , , f = 0, g = 0, h = 0] = p;
  if (p.every((x) => x === 0)) return true; // ::
  if (p.slice(0, 7).every((x) => x === 0) && h === 1) return true; // ::1
  // IPv4-mapped ::ffff:a.b.c.d and IPv4-compatible — judge the embedded IPv4
  if (p.slice(0, 5).every((x) => x === 0) && (f === 0xffff || f === 0)) {
    return v4Blocked(`${g >> 8}.${g & 255}.${h >> 8}.${h & 255}`);
  }
  if (a === 0x64 && b === 0xff9b) return v4Blocked(`${g >> 8}.${g & 255}.${h >> 8}.${h & 255}`); // NAT64
  if ((a & 0xfe00) === 0xfc00) return true; // unique local fc00::/7
  if ((a & 0xffc0) === 0xfe80) return true; // link-local fe80::/10
  if ((a & 0xff00) === 0xff00) return true; // multicast
  if (a === 0x2001 && b === 0x0db8) return true; // documentation
  if (a === 0x2002) return v4Blocked(`${b >> 8}.${b & 255}.${p[2]! >> 8}.${p[2]! & 255}`); // 6to4
  return false;
}

/** True if the address is a public, routable unicast address. */
export function isPublicIp(ip: string): boolean {
  const kind = net.isIP(ip);
  if (kind === 4) return !v4Blocked(ip);
  if (kind === 6) return !v6Blocked(ip);
  return false;
}

export class BlockedAddressError extends Error {
  code = "EFLIBOBLOCKED";
  constructor(host: string, address: string) {
    super(`Blocked connection to non-public address ${address} (resolved from ${host})`);
  }
}

/** Should connections be restricted to public addresses right now? */
export function egressGuardEnabled(): boolean {
  return serverConfig.publicMode;
}

type LookupCb = (
  err: NodeJS.ErrnoException | null,
  address: string | dns.LookupAddress[],
  family?: number,
) => void;

/**
 * Drop-in replacement for dns.lookup that refuses non-public addresses.
 * Usable as the `lookup` option of net.connect / tls.connect / undici.
 */
export function safeLookup(
  hostname: string,
  options: dns.LookupOptions | LookupCb,
  callback?: LookupCb,
): void {
  const cb = (typeof options === "function" ? options : callback) as LookupCb;
  const opts: dns.LookupOptions = typeof options === "function" ? {} : (options ?? {});
  dns.lookup(hostname, { ...opts, all: true }, (err, addresses) => {
    if (err) return cb(err, opts.all ? [] : "", undefined);
    const list = addresses as dns.LookupAddress[];
    const bad = list.find((a) => !isPublicIp(a.address));
    if (bad || list.length === 0) {
      return cb(
        new BlockedAddressError(hostname, bad?.address ?? "none") as NodeJS.ErrnoException,
        opts.all ? [] : "",
        undefined,
      );
    }
    if (opts.all) return cb(null, list);
    const first = list[0]!;
    return cb(null, first.address, first.family);
  });
}

/** Resolve a hostname and return every address, throwing if any is non-public. */
export async function resolvePublic(host: string): Promise<string[]> {
  if (net.isIP(host)) {
    if (!isPublicIp(host)) throw new BlockedAddressError(host, host);
    return [host];
  }
  const list = await dns.promises.lookup(host, { all: true });
  if (list.length === 0) throw new Error(`No addresses found for ${host}`);
  const bad = list.find((a) => !isPublicIp(a.address));
  if (bad) throw new BlockedAddressError(host, bad.address);
  return list.map((a) => a.address);
}

let guardedAgent: Agent | null = null;
function getGuardedAgent(): Agent {
  if (!guardedAgent) {
    guardedAgent = new Agent({
      connect: { lookup: safeLookup as never },
      connections: 32,
    });
  }
  return guardedAgent;
}

/**
 * fetch() for scanner agents. In public mode every connection — including each
 * redirect hop — goes through the egress guard.
 */
export async function scanFetch(input: string | URL, init?: RequestInit): Promise<Response> {
  if (!egressGuardEnabled()) return fetch(input, init);
  const res = await undiciFetch(input, {
    ...(init as object),
    dispatcher: getGuardedAgent(),
  } as never);
  return res as unknown as Response;
}

/** Options to spread into net.connect / tls.connect so raw sockets get the same guard. */
export function guardedSocketOptions(): { lookup?: typeof safeLookup } {
  return egressGuardEnabled() ? { lookup: safeLookup } : {};
}

// ---------- DNS with fallback ----------

type RecordType = "A" | "AAAA" | "MX" | "TXT" | "CNAME" | "NS";

let fallbackResolver: dns.promises.Resolver | null = null;
function getFallbackResolver(): dns.promises.Resolver {
  if (!fallbackResolver) {
    fallbackResolver = new dns.promises.Resolver({ timeout: 4000, tries: 2 });
    fallbackResolver.setServers(["1.1.1.1", "8.8.8.8"]);
  }
  return fallbackResolver;
}

/** Errors that mean "the resolver is unusable", as opposed to "the name has no such record". */
const RESOLVER_FAILURES = new Set(["ECONNREFUSED", "ETIMEOUT", "ESERVFAIL", "ECONNRESET", "EREFUSED"]);

/**
 * DNS record lookup that tolerates a broken local resolver (common on dev
 * machines with a dead loopback DNS proxy) by retrying against public resolvers.
 */
export async function resolveRecords<T = unknown>(name: string, type: RecordType): Promise<T[]> {
  try {
    return (await dns.promises.resolve(name, type)) as T[];
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? "";
    if (!RESOLVER_FAILURES.has(code)) throw err;
    return (await getFallbackResolver().resolve(name, type)) as T[];
  }
}

/** IPv4 addresses for a host: DNS first, then the OS resolver (hosts file, mDNS). */
export async function resolveIPv4(host: string): Promise<string[]> {
  if (net.isIPv4(host)) return [host];
  try {
    const a = await resolveRecords<string>(host, "A");
    if (a.length) return a;
  } catch {
    // fall through to the OS resolver
  }
  const list = await dns.promises.lookup(host, { all: true, family: 4 });
  return list.map((x) => x.address);
}
