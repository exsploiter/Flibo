import { cachedFeed, FeedError } from "./feeds";

/**
 * Passive sources: data other people already collected about the target, so
 * Flibo learns about it without sending a single probe.
 *  - Certificate Transparency: crt.sh and SSLMate CertSpotter (subdomains from issued certificates)
 *  - Shodan InternetDB: ports, software (CPE) and tags Shodan observed for an IP (free, keyless)
 */

const UA = "Flibo-Recon/1.0 (+https://github.com/exsploiter/Flibo)";
const HOUR = 3_600_000;

async function getJson(url: string, timeoutMs: number): Promise<unknown> {
  const res = await fetch(url, {
    headers: { "user-agent": UA, accept: "application/json" },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (res.status === 404) return null;
  if (!res.ok) throw new FeedError(`${new URL(url).host} answered HTTP ${res.status}`);
  return res.json();
}

/** True for `name` being `domain` itself or any subdomain of it (not lookalikes like notexample.com). */
export function isUnder(name: string, domain: string): boolean {
  return name === domain || name.endsWith(`.${domain}`);
}

/** Normalise a certificate name: lowercase, strip wildcard and trailing dot; null if not a hostname. */
export function cleanName(raw: string): string | null {
  const n = raw.trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
  return /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(n) ? n : null;
}

// ------------------------------------------------------------------ Certificate Transparency

export interface CtSource {
  name: string;
  ok: boolean;
  count: number;
  error?: string | undefined;
}

async function crtSh(domain: string): Promise<string[]> {
  const data = (await getJson(
    `https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json&exclude=expired`,
    20_000,
  )) as { name_value?: string }[] | null;
  return (data ?? []).flatMap((d) => (d.name_value ?? "").split("\n"));
}

async function certSpotter(domain: string): Promise<string[]> {
  const data = (await getJson(
    `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names`,
    15_000,
  )) as { dns_names?: string[] }[] | null;
  return (data ?? []).flatMap((d) => d.dns_names ?? []);
}

/**
 * Subdomains of `domain` seen in CT logs, from all sources in parallel. Each
 * source is cached on its own (6 h) so one slow or rate-limited log doesn't
 * erase what the other found.
 */
export async function ctSubdomains(
  domain: string,
): Promise<{ subdomains: string[]; sources: CtSource[] }> {
  const sources: [string, (d: string) => Promise<string[]>][] = [
    ["crt.sh", crtSh],
    ["CertSpotter", certSpotter],
  ];
  const all = new Set<string>();
  const report: CtSource[] = await Promise.all(
    sources.map(async ([name, fn]) => {
      try {
        const names = await cachedFeed(`ct:v1:${name}:${domain}`, 6 * HOUR, async () => {
          const out = new Set<string>();
          for (const raw of await fn(domain)) {
            const n = cleanName(raw);
            if (n && n !== domain && isUnder(n, domain)) out.add(n);
          }
          return [...out].slice(0, 2000);
        });
        names.forEach((n) => all.add(n));
        return { name, ok: true, count: names.length };
      } catch (err) {
        const e = err as Error;
        return {
          name,
          ok: false,
          count: 0,
          error: e.name === "TimeoutError" ? "timed out" : e.message,
        };
      }
    }),
  );
  return { subdomains: [...all].sort(), sources: report };
}

// ------------------------------------------------------------------ Shodan InternetDB

export interface InternetDbHost {
  ip: string;
  ports: number[];
  /** CPE 2.2 URIs, e.g. "cpe:/a:openbsd:openssh:8.9p1". */
  cpes: string[];
  hostnames: string[];
  tags: string[];
  vulns: string[];
}

/** What Shodan has observed for `ip`, or null if it has no record. Cached 12 h. */
export function internetDb(ip: string): Promise<InternetDbHost | null> {
  return cachedFeed(`internetdb:v1:${ip}`, 12 * HOUR, async () => {
    const d = (await getJson(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`, 8_000)) as
      | (Partial<InternetDbHost> & { detail?: string })
      | null;
    if (!d || d.detail) return null; // 404 / "No information available"
    return {
      ip,
      ports: (d.ports ?? []).filter((p) => Number.isInteger(p)).slice(0, 500),
      cpes: (d.cpes ?? []).slice(0, 100),
      hostnames: (d.hostnames ?? []).slice(0, 100),
      tags: (d.tags ?? []).slice(0, 20),
      vulns: (d.vulns ?? []).slice(0, 500),
    };
  });
}
