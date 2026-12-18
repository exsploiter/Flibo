import { ctSubdomains } from "../intel/passive";
import { resolveRecords } from "../net";
import { scanFetch } from "../net";
import dns from "node:dns/promises";
import type { Finding } from "../types";

export interface DnsScanOptions {
  target: string;
  intensity: "quick" | "standard" | "deep";
  onProgress: (pct: number) => void;
  onLog: (line: string) => void;
  shouldStop: () => boolean;
}

const COMMON_SUBDOMAINS = [
  "www", "api", "admin", "staging", "dev", "vpn", "mail", "app",
  "auth", "portal", "test", "cdn", "beta", "status", "git",
  "internal", "db", "docs", "remote", "corp", "k8s", "monitor"
];

function extractDomain(raw: string): string {
  let host = raw.trim();
  if (host.startsWith("http://") || host.startsWith("https://")) {
    try {
      const parsed = new URL(host);
      host = parsed.hostname;
    } catch {
      // fallback
    }
  }
  if (host.includes(":")) host = host.split(":")[0] || host;
  if (host.includes("/")) host = host.split("/")[0] || host;
  return host;
}

function isIpAddress(host: string): boolean {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host.includes(":");
}

export async function runDnsScan(options: DnsScanOptions): Promise<Finding[]> {
  const host = extractDomain(options.target);
  const findings: Finding[] = [];

  options.onLog(`[DnsEnum] Starting DNS and Subdomain Reconnaissance for ${host}`);

  if (isIpAddress(host)) {
    options.onLog(`[DnsEnum] Target is an IP address — performing reverse PTR lookup`);
    try {
      const hostnames = await dns.reverse(host);
      if (hostnames && hostnames.length > 0) {
        options.onLog(`[DnsEnum] Reverse PTR resolved: ${hostnames.join(", ")}`);
        findings.push({
          id: `find-ptr-${Date.now()}`,
          agent: "subdomain-enum",
          kind: "subdomain",
          severity: "info",
          title: `Reverse DNS: ${hostnames[0]}`,
          detail: `IP ${host} reverses to ${hostnames.join(", ")}`,
          tags: ["dns", "ptr", "reverse-lookup"],
          note: `Reverse DNS lookup succeeded. Hostnames: ${hostnames.join(", ")}`,
        });
      }
    } catch (err) {
      options.onLog(`[DnsEnum] No PTR records found for ${host}`);
    }
    options.onProgress(100);
    return findings;
  }

  // 1. Resolve Root DNS Records (A, AAAA, MX, TXT)
  options.onLog(`[DnsEnum] Querying authoritative records (A, AAAA, MX, TXT)...`);
  options.onProgress(15);

  try {
    const aRecords = await resolveRecords<string>(host, "A").catch(() => []);
    if (aRecords.length > 0) {
      options.onLog(`[DnsEnum] A records: ${aRecords.join(", ")}`);
    }

    const aaaaRecords = await resolveRecords<string>(host, "AAAA").catch(() => []);
    if (aaaaRecords.length > 0) {
      options.onLog(`[DnsEnum] AAAA records: ${aaaaRecords.join(", ")}`);
    }

    const mxRecords = await resolveRecords<{ exchange: string; priority: number }>(host, "MX").catch(() => []);
    if (mxRecords.length > 0) {
      options.onLog(`[DnsEnum] MX mail exchangers: ${mxRecords.map((m) => `${m.exchange} (pri: ${m.priority})`).join(", ")}`);
    }

    // Check TXT for SPF and DMARC
    const txtRecords = await resolveRecords<string[]>(host, "TXT").catch(() => []);
    const flatTxt = txtRecords.map((t) => t.join(""));
    const hasSpf = flatTxt.some((t) => t.includes("v=spf1"));
    if (!hasSpf) {
      options.onLog(`[DnsEnum] WARNING: Missing SPF record on ${host} (email spoofing risk)`);
      findings.push({
        id: `find-spf-${Date.now()}`,
        agent: "subdomain-enum",
        kind: "tech",
        severity: "medium",
        title: "Missing Email SPF Record",
        detail: `The domain ${host} lacks an SPF (Sender Policy Framework) record, allowing unauthorized senders to spoof emails from this domain.`,
        tags: ["dns", "spf", "email-security"],
        note: "Add a TXT record with 'v=spf1 mx -all' or appropriate mail relays.",
      });
    } else {
      options.onLog(`[DnsEnum] SPF record verified`);
    }

    // Check DMARC
    try {
      const dmarcTxt = await resolveRecords<string[]>(`_dmarc.${host}`, "TXT").catch(() => []);
      const hasDmarc = dmarcTxt.some((t) => t.join("").includes("v=DMARC1"));
      if (!hasDmarc) {
        options.onLog(`[DnsEnum] WARNING: Missing DMARC record on _dmarc.${host}`);
        findings.push({
          id: `find-dmarc-${Date.now()}`,
          agent: "subdomain-enum",
          kind: "tech",
          severity: "low",
          title: "Missing DMARC Policy",
          detail: `Domain does not enforce DMARC (Domain-based Message Authentication, Reporting, and Conformance).`,
          tags: ["dns", "dmarc", "email-security"],
          note: "Configure '_dmarc' TXT record to enforce reject or quarantine policies.",
        });
      } else {
        options.onLog(`[DnsEnum] DMARC record found on _dmarc.${host}`);
      }
    } catch {
      // ignore
    }
  } catch (err) {
    options.onLog(`[DnsEnum] DNS query error: ${String(err)}`);
  }

  options.onProgress(35);

  // 2. Passive Certificate Transparency Enumeration (crt.sh + CertSpotter, in parallel)
  options.onLog(`[DnsEnum] Querying Certificate Transparency logs (crt.sh, CertSpotter)...`);
  const discoveredSubdomains = new Set<string>();
  const ct = await ctSubdomains(host);
  for (const src of ct.sources) {
    options.onLog(
      src.ok
        ? `[DnsEnum] ${src.name}: ${src.count} subdomains in issued certificates`
        : `[DnsEnum] [!] ${src.name} unavailable (${src.error}); continuing with other sources`,
    );
  }
  // Resolving every CT name can exceed the agent's time budget on large estates.
  const ctCap = options.intensity === "quick" ? 100 : options.intensity === "deep" ? 600 : 250;
  ct.subdomains.slice(0, ctCap).forEach((s) => discoveredSubdomains.add(s));
  const fromCt = new Set(discoveredSubdomains);
  options.onLog(
    `[DnsEnum] Certificate Transparency total: ${ct.subdomains.length} unique subdomains` +
      (ct.subdomains.length > ctCap ? ` (validating the first ${ctCap} at ${options.intensity} intensity)` : ""),
  );

  options.onProgress(55);

  // 3. Active DNS Bruteforce of Common Subdomains — run in parallel batches for speed
  const candidates = options.intensity === "deep" ? COMMON_SUBDOMAINS : COMMON_SUBDOMAINS.slice(0, 14);
  for (const prefix of candidates) {
    discoveredSubdomains.add(`${prefix}.${host}`);
  }

  const subList = Array.from(discoveredSubdomains);
  options.onLog(`[DnsEnum] Validating ${subList.length} candidate subdomains in parallel...`);

  let resolvedCount = 0;
  const BATCH = 25; // parallel DNS lookups per batch

    for (let i = 0; i < subList.length; i += BATCH) {
      if (options.shouldStop()) break;
          const batch = subList.slice(i, i + BATCH);
          const results = await Promise.allSettled(
            batch.map(async (sub) => {
              const ips = await resolveRecords<string>(sub, "A");
              return { sub, ips };
            })
          );

          for (const r of results) {
            if (r.status === "fulfilled" && r.value.ips.length > 0) {
              const { sub, ips } = r.value;
              resolvedCount++;
              const isSensitive = /staging|admin|internal|vpn|dev|db|corp|auth/.test(sub);
              const severity = isSensitive ? "medium" : "info";
              options.onLog(`[DnsEnum] [+] RESOLVED: ${sub} -> [${ips.join(", ")}]`);
              findings.push({
                id: `find-sub-${sub}`,
                agent: "subdomain-enum",
                kind: "subdomain",
                severity,
                title: `Discovered Subdomain: ${sub}`,
                detail: `Active DNS resolution for ${sub} points to: ${ips.join(", ")}. ${isSensitive ? "High value target (administrative/internal/staging environment)." : ""
                  }`,
                tags: [
                  "subdomain",
                  "dns",
                  fromCt.has(sub) ? "ct-log" : "bruteforce",
                  isSensitive ? "sensitive-asset" : "public-asset",
                ],
                note: `Resolved IPv4: ${ips.join(", ")}`,
              });
            }
          }

          options.onProgress(55 + Math.round(((i + BATCH) / subList.length) * 40));
        }

        options.onProgress(100);
        options.onLog(
          `[DnsEnum] Subdomain enumeration completed: ${resolvedCount} live subdomains confirmed active`
        );

        return findings;
      }
