import { computeRiskScore, countFindingsBySeverity } from "./scanner/synthesis";
import type { Finding, Scan, Severity } from "./types";

/**
 * Asset inventory, derived from the user's finished scans.
 *
 * Nothing is stored: the inventory is rebuilt from scan history on request, so
 * it can never drift from the evidence. Each asset records when it was first
 * and last seen and whether it is still there. An asset is "gone" only when the
 * latest scan of its target ran the agent that reports it *successfully* and
 * no longer saw it; otherwise a failed agent would look like a cleanup.
 */

export type AssetStatus = "active" | "gone";

export interface HostAsset {
  name: string;
  kind: "target" | "subdomain" | "ip";
  /** The scan target this host was found under. */
  target: string;
  ips: string[];
  /** Name suggests an admin / staging / internal environment. */
  sensitive: boolean;
  status: AssetStatus;
  firstSeen: number;
  lastSeen: number;
  sources: string[];
  /** Only for hosts that were scanned themselves. */
  scan?: {
    lastScanId: string;
    scans: number;
    riskScore: number;
    counts: Record<Severity, number>;
    openPorts: number[];
  };
}

export interface ServiceAsset {
  host: string;
  port: number;
  protocol: "tcp" | "udp";
  service: string;
  product?: string | undefined;
  version?: string | undefined;
  /** Seen by an active probe, or only by a passive source (Shodan). */
  observedBy: "active" | "passive";
  status: AssetStatus;
  firstSeen: number;
  lastSeen: number;
  lastScanId: string;
}

export interface TechAsset {
  name: string;
  version?: string | undefined;
  category: "server" | "framework" | "software" | "os" | "edge" | "cms";
  hosts: string[];
  cves: number;
  kevCves: number;
  worstSeverity?: Severity | undefined;
  status: AssetStatus;
  firstSeen: number;
  lastSeen: number;
}

export interface Inventory {
  hosts: HostAsset[];
  services: ServiceAsset[];
  technologies: TechAsset[];
  summary: {
    targets: number;
    hosts: number;
    activeServices: number;
    technologies: number;
    vulnerableTechnologies: number;
    scansAnalyzed: number;
    /** Hosts and services that disappeared in the latest scans. */
    gone: number;
    /** Assets first seen within the last 7 days. */
    newThisWeek: number;
  };
  generatedAt: number;
}

const RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const worse = (a: Severity | undefined, b: Severity): Severity => (!a || RANK[b] > RANK[a] ? b : a);
const SENSITIVE = /(^|[.-])(staging|stage|admin|internal|intranet|vpn|dev|test|qa|db|corp|auth|jenkins|grafana|kibana|git|ci)([.-]|$)/;
const IP_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;

/** A real version string ("1.18.0", "6.6.1p1"), not a range or a label from older engine output. */
const cleanVersion = (v: string | undefined) => (v && /^v?\d[\w.+-]*$/.test(v.trim()) ? v.trim() : undefined);

/** Hostname of a scan target, which older scans stored as a URL ("https://host/#/"). */
export function hostOf(target: string): string {
  let t = target.trim().toLowerCase();
  if (/^[a-z][a-z0-9+.-]*:\/\//.test(t)) {
    try {
      t = new URL(t).hostname;
    } catch {
      t = t.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
    }
  }
  t = t.split(/[/?#]/)[0] ?? t;
  if (!t.startsWith("[") && (t.match(/:/g)?.length ?? 0) === 1) t = t.split(":")[0] ?? t;
  return t.replace(/^\[|\]$/g, "").replace(/\.$/, "");
}

const finished = (s: Scan) => s.status === "complete" || s.status === "partial";
const cleanAgents = (s: Scan) => new Set(s.agents.filter((a) => a.status === "complete").map((a) => a.id));

/** Hostname from a subdomain / reverse-DNS finding. */
export function hostFromFinding(f: Finding): string | null {
  if (f.kind !== "subdomain") return null;
  const m = f.title.match(/^(?:Discovered Subdomain|Reverse DNS):\s*(\S+)/i) ?? f.title.match(/^([a-z0-9.-]+\.[a-z]{2,})$/i);
  return m?.[1]?.toLowerCase().replace(/\.$/, "") ?? null;
}

/** Technology (name, version, category) described by a finding, if any. */
export function techFromFinding(f: Finding): { name: string; version?: string; category: TechAsset["category"] } | null {
  const t = f.title;
  let m: RegExpMatchArray | null;
  if ((m = t.match(/^Web Server:\s*(.+)$/i))) return splitVersion(m[1]!, "server");
  if ((m = t.match(/^Technology Disclosed:\s*(.+)$/i))) return splitVersion(m[1]!, "framework");
  if ((m = t.match(/^Client Stack:\s*(.+)$/i))) return splitVersion(m[1]!, "framework");
  if ((m = t.match(/^Operating System:\s*(.+)$/i))) return { name: m[1]!.trim(), category: "os" };
  if ((m = t.match(/^Edge WAF \/ CDN Identified \((.+)\)$/i))) return { name: m[1]!.trim(), category: "edge" };
  if (f.kind === "cms" && /wordpress/i.test(t)) return { name: "WordPress", category: "cms" };
  if (f.agent === "exposure-intel" && f.evidence?.startsWith("cpe:/")) {
    // cpe:/a:vendor:product:version
    const [, part, vendor, product, version] = f.evidence.split(":");
    if (!product) return null;
    const name = `${pretty(vendor ?? "")} ${pretty(product)}`.trim();
    return { name, ...(version ? { version } : {}), category: part === "/o" ? "os" : "software" };
  }
  return null;
}

function pretty(s: string): string {
  return s.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

/** "nginx/1.18.0 (Ubuntu)" → nginx 1.18.0 */
function splitVersion(raw: string, category: TechAsset["category"]): { name: string; version?: string; category: TechAsset["category"] } {
  const s = raw.trim().replace(/\s*\(.*\)\s*$/, "");
  const m = s.match(/^([^/\s]+)[/\s]+v?(\d[\w.-]*)/);
  return m ? { name: m[1]!, version: m[2]!, category } : { name: s, category };
}

const techKey = (name: string, version?: string) => `${name.toLowerCase()}|${version ?? ""}`;

export function buildInventory(allScans: Scan[], now = Date.now()): Inventory {
  const scans = allScans.filter(finished).sort((a, b) => a.createdAt - b.createdAt);

  const hosts = new Map<string, HostAsset>();
  const services = new Map<string, ServiceAsset>();
  const techs = new Map<string, TechAsset & { lastTarget: string }>();
  // Latest finished scan per target decides what is still present.
  const latestByTarget = new Map<string, Scan>();
  for (const s of scans) latestByTarget.set(hostOf(s.target), s);

  const touchHost = (name: string, init: Omit<HostAsset, "firstSeen" | "lastSeen" | "status" | "sources">, at: number, source: string) => {
    const h = hosts.get(name);
    if (!h) {
      hosts.set(name, { ...init, status: "active", firstSeen: at, lastSeen: at, sources: [source] });
      return hosts.get(name)!;
    }
    h.lastSeen = Math.max(h.lastSeen, at);
    h.firstSeen = Math.min(h.firstSeen, at);
    if (!h.sources.includes(source)) h.sources.push(source);
    for (const ip of init.ips) if (!h.ips.includes(ip)) h.ips.push(ip);
    if (init.kind === "target") h.kind = "target";
    return h;
  };

  for (const s of scans) {
    const at = s.finishedAt ?? s.createdAt;
    const target = hostOf(s.target);
    const isIp = /^[\d.]+$|:/.test(target);
    const scanned = touchHost(target, { name: target, kind: isIp ? "ip" : "target", target, ips: isIp ? [target] : [], sensitive: SENSITIVE.test(target) }, at, "scan target");
    scanned.kind = "target";
    scanned.scan = {
      lastScanId: s.id,
      scans: (scanned.scan?.scans ?? 0) + 1,
      riskScore: computeRiskScore(s.findings),
      counts: countFindingsBySeverity(s.findings.filter((f) => f.triageStatus !== "false_positive")),
      openPorts: [...new Set(s.findings.filter((f) => f.kind === "port" && f.port).map((f) => f.port!))].sort((a, b) => a - b),
    };

    for (const f of s.findings) {
      // Discovered hosts
      const sub = hostFromFinding(f);
      if (sub && sub !== target) {
        const ips = [...new Set((f.detail ?? "").match(IP_RE) ?? [])];
        const h = touchHost(sub, { name: sub, kind: "subdomain", target, ips, sensitive: SENSITIVE.test(sub) || f.severity !== "info" }, at, f.agent);
        if (f.severity !== "info") h.sensitive = true;
      }
      // IPs reported by passive intel ("Shodan saw 5 open ports on 1.2.3.4")
      if (f.agent === "exposure-intel" && f.kind === "osint") {
        const ip = f.title.match(IP_RE)?.[0];
        if (ip) {
          if (!scanned.ips.includes(ip)) scanned.ips.push(ip);
          const passivePorts = (f.evidence ?? "").match(/ports=([\d,]+)/)?.[1]?.split(",").map(Number) ?? [];
          for (const port of passivePorts) {
            const key = `${target}|tcp|${port}`;
            const existing = services.get(key);
            if (!existing) {
              services.set(key, { host: target, port, protocol: "tcp", service: `port-${port}`, observedBy: "passive", status: "active", firstSeen: at, lastSeen: at, lastScanId: s.id });
            } else {
              existing.lastSeen = Math.max(existing.lastSeen, at);
            }
          }
        }
      }
      // Services from active probes
      if (f.kind === "port" && f.port) {
        const key = `${target}|${f.protocol ?? "tcp"}|${f.port}`;
        const existing = services.get(key);
        const svc = f.service && !/^port-\d+$/.test(f.service) ? f.service : existing?.service ?? `port-${f.port}`;
        services.set(key, {
          host: target,
          port: f.port,
          protocol: f.protocol ?? "tcp",
          service: svc,
          product: existing?.product,
          version: existing?.version,
          observedBy: "active",
          status: "active",
          firstSeen: existing?.firstSeen ?? at,
          lastSeen: at,
          lastScanId: s.id,
        });
      }
      // Product/version on a port, as matched by the CVE engine
      if (f.kind === "cve" && f.port && f.service) {
        const key = `${target}|${f.protocol ?? "tcp"}|${f.port}`;
        const svc = services.get(key);
        if (svc) {
          svc.product = f.service;
          const v = cleanVersion(f.version);
          if (v) svc.version = v;
        }
      }
      // Technologies
      const tech = techFromFinding(f);
      if (tech) {
        const key = techKey(tech.name, tech.version);
        const t = techs.get(key);
        if (!t) {
          techs.set(key, { name: tech.name, version: tech.version, category: tech.category, hosts: [target], cves: 0, kevCves: 0, status: "active", firstSeen: at, lastSeen: at, lastTarget: target });
        } else {
          t.lastSeen = Math.max(t.lastSeen, at);
          if (!t.hosts.includes(target)) t.hosts.push(target);
        }
      }
    }
  }

  // CVE exposure per technology, from each target's latest scan only (fixed
  // versions shouldn't keep old CVEs alive).
  for (const [host, s] of latestByTarget) {
    const cves = s.findings.filter((f) => f.kind === "cve" && f.cveId && f.service && f.triageStatus !== "false_positive");
    for (const f of cves) {
      const name = f.service!.toLowerCase();
      const version = cleanVersion(f.version);
      let t = [...techs.values()].find(
        (x) => (x.name.toLowerCase().includes(name) || name.includes(x.name.toLowerCase())) && (!version || !x.version || x.version === version),
      );
      if (!t) {
        // The CVE engine fingerprinted something no other agent named: record
        // it, but only with a real version (older engines stored ranges).
        if (!version) continue;
        const at = s.finishedAt ?? s.createdAt;
        t = { name: f.service!, version, category: "software", hosts: [host], cves: 0, kevCves: 0, status: "active", firstSeen: at, lastSeen: at, lastTarget: host };
        techs.set(techKey(f.service!, version), t);
      }
      t.cves++;
      if (f.cisaKev) t.kevCves++;
      t.worstSeverity = worse(t.worstSeverity, f.severity);
    }
  }

  // Presence: compare with each target's latest scan.
  for (const h of hosts.values()) {
    if (h.kind === "target") continue;
    const latest = latestByTarget.get(h.target);
    if (!latest || (latest.finishedAt ?? latest.createdAt) <= h.lastSeen) continue;
    const reporter = h.sources.find((src) => src !== "scan target");
    if (reporter && cleanAgents(latest).has(reporter)) h.status = "gone";
  }
  for (const svc of services.values()) {
    const latest = latestByTarget.get(svc.host);
    if (!latest || latest.id === svc.lastScanId) continue;
    const agent = svc.observedBy === "active" ? "port-scan" : "exposure-intel";
    if (cleanAgents(latest).has(agent) && (latest.finishedAt ?? latest.createdAt) > svc.lastSeen) svc.status = "gone";
  }
  for (const t of techs.values()) {
    const stillThere = t.hosts.some((h) => {
      const latest = latestByTarget.get(h);
      return latest && (latest.finishedAt ?? latest.createdAt) <= t.lastSeen;
    });
    if (!stillThere) t.status = "gone";
  }

  const hostList = [...hosts.values()].sort(
    (a, b) => Number(b.kind === "target") - Number(a.kind === "target") || (b.scan?.riskScore ?? 0) - (a.scan?.riskScore ?? 0) || a.name.localeCompare(b.name),
  );
  const serviceList = [...services.values()].sort((a, b) => a.host.localeCompare(b.host) || a.port - b.port);
  const techList = [...techs.values()]
    .map(({ lastTarget: _t, ...t }) => t)
    .sort((a, b) => b.kevCves - a.kevCves || b.cves - a.cves || a.name.localeCompare(b.name));

  const week = now - 7 * 86_400_000;
  return {
    hosts: hostList,
    services: serviceList,
    technologies: techList,
    summary: {
      targets: hostList.filter((h) => h.kind === "target").length,
      hosts: hostList.filter((h) => h.status === "active").length,
      activeServices: serviceList.filter((s) => s.status === "active").length,
      technologies: techList.filter((t) => t.status === "active").length,
      vulnerableTechnologies: techList.filter((t) => t.status === "active" && t.cves > 0).length,
      scansAnalyzed: scans.length,
      gone: hostList.filter((h) => h.status === "gone").length + serviceList.filter((s) => s.status === "gone").length,
      newThisWeek:
        hostList.filter((h) => h.firstSeen >= week).length + serviceList.filter((s) => s.firstSeen >= week).length,
    },
    generatedAt: now,
  };
}
