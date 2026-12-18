import { resolveIPv4, isPublicIp } from "../net";
import { internetDb, type InternetDbHost } from "../intel/passive";
import type { Finding, Severity } from "../types";

/**
 * Passive exposure from Shodan InternetDB: what Shodan's own crawlers saw on
 * the target's IPs (ports, software as CPE, tags). No packet is sent to the
 * target. Software CPEs are emitted as evidence the CVE matcher reads, so a
 * version Shodan saw can be matched even if our own probe didn't see it.
 */

const TAG_SEVERITY: Record<string, { severity: Severity; label: string; why: string }> = {
  compromised: { severity: "critical", label: "Flagged as compromised", why: "Shodan flagged this host as compromised (e.g. a known backdoor or ransom note was observed)." },
  malware: { severity: "critical", label: "Malware infrastructure", why: "Shodan identified this host as malware or C2 infrastructure." },
  "eol-os": { severity: "medium", label: "End-of-life operating system", why: "The operating system no longer receives security updates." },
  "eol-product": { severity: "medium", label: "End-of-life software", why: "Software on this host no longer receives security updates." },
  "self-signed": { severity: "low", label: "Self-signed certificate", why: "A service presents a self-signed TLS certificate." },
  "starttls": { severity: "info", label: "STARTTLS service", why: "Mail or other service supports opportunistic TLS." },
  honeypot: { severity: "info", label: "Possible honeypot", why: "Shodan believes this host is a honeypot; treat other results with caution." },
  database: { severity: "medium", label: "Database exposed", why: "A database service is reachable from the internet." },
  ics: { severity: "high", label: "Industrial control system", why: "An ICS/SCADA protocol is exposed to the internet." },
};

function hostOf(target: string): string {
  try {
    return target.includes("://") ? new URL(target).hostname : target.split("/")[0]!.split(":")[0]!;
  } catch {
    return target;
  }
}

function hostFindings(h: InternetDbHost): Finding[] {
  const out: Finding[] = [];
  const ref = [{ label: "Shodan", url: `https://www.shodan.io/host/${h.ip}` }];

  if (h.ports.length) {
    out.push({
      id: `find-exposure-ports-${h.ip}`,
      agent: "exposure-intel",
      kind: "osint",
      severity: "info",
      title: `Shodan saw ${h.ports.length} open port${h.ports.length === 1 ? "" : "s"} on ${h.ip}`,
      detail: `Ports observed by Shodan's crawlers (passive, may be days old): ${h.ports.join(", ")}.${h.hostnames.length ? ` Hostnames on this IP: ${h.hostnames.slice(0, 15).join(", ")}${h.hostnames.length > 15 ? ", ..." : ""}.` : ""}`,
      evidence: `ports=${h.ports.join(",")}`,
      references: ref,
      tags: ["passive", "shodan", "exposure"],
      note: "Compare with the active port scan: ports only Shodan saw may be filtered from Flibo's network or recently closed.",
      confidence: 70,
    });
  }

  for (const cpe of h.cpes) {
    out.push({
      id: `find-exposure-cpe-${h.ip}-${cpe}`,
      agent: "exposure-intel",
      kind: "tech",
      severity: "info",
      title: `Shodan: ${cpe.replace(/^cpe:\/[aho]:/, "").replace(/:/g, " ")}`,
      detail: `Software identified by Shodan on ${h.ip}.`,
      evidence: cpe,
      references: ref,
      tags: ["passive", "shodan", "cpe"],
      note: "Version-bearing CPEs feed the CVE Matcher.",
      confidence: 70,
    });
  }

  for (const tag of h.tags) {
    const t = TAG_SEVERITY[tag];
    if (!t) continue;
    out.push({
      id: `find-exposure-tag-${h.ip}-${tag}`,
      agent: "exposure-intel",
      kind: "osint",
      severity: t.severity,
      title: `${t.label} (${h.ip})`,
      detail: `${t.why} Source: Shodan tag "${tag}".`,
      references: ref,
      tags: ["passive", "shodan", tag],
      note: "Passive observation; verify before acting.",
      confidence: 65,
    });
  }

  if (h.vulns.length) {
    out.push({
      id: `find-exposure-vulns-${h.ip}`,
      agent: "exposure-intel",
      kind: "osint",
      severity: "info",
      title: `Shodan associates ${h.vulns.length} CVE${h.vulns.length === 1 ? "" : "s"} with ${h.ip}`,
      detail: `Shodan infers these from software versions: ${h.vulns.slice(0, 30).join(", ")}${h.vulns.length > 30 ? ", ..." : ""}. The CVE Matcher re-checks versions against NVD and ranks them by exploitation.`,
      references: ref,
      tags: ["passive", "shodan", "cve-hint"],
      note: "Not verified: Shodan's CVE list is version-inferred, like a banner match.",
      confidence: 50,
    });
  }
  return out;
}

export async function runExposureIntel(
  target: string,
  onLog?: (line: string) => void,
  onProgress: (pct: number) => void = () => {},
): Promise<{ findings: Finding[] }> {
  const log = (l: string) => onLog?.(`[Exposure] ${l}`);
  const host = hostOf(target);
  const findings: Finding[] = [];

  let ips: string[] = [];
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) ips = [host];
  else {
    try {
      ips = await resolveIPv4(host);
    } catch {
      log(`Could not resolve ${host}; no passive exposure data`);
      onProgress(100);
      return { findings };
    }
  }
  ips = ips.filter(isPublicIp).slice(0, 4);
  log(`Looking up ${ips.length} IP${ips.length === 1 ? "" : "s"} in Shodan InternetDB (passive, no probes sent): ${ips.join(", ")}`);
  onProgress(15);

  for (const [i, ip] of ips.entries()) {
    try {
      const h = await internetDb(ip);
      if (!h) log(`${ip}: Shodan has no record`);
      else {
        log(`${ip}: ${h.ports.length} ports, ${h.cpes.length} software CPEs, ${h.vulns.length} CVE hints${h.tags.length ? `, tags: ${h.tags.join(", ")}` : ""}`);
        findings.push(...hostFindings(h));
      }
    } catch (err) {
      log(`[!] InternetDB lookup for ${ip} failed: ${(err as Error).message}`);
    }
    onProgress(15 + Math.round(((i + 1) / Math.max(1, ips.length)) * 80));
  }
  onProgress(100);
  return { findings };
}
