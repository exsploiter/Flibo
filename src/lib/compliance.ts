import type { Finding, Scan, Severity } from "./types";

/**
 * Compliance views: Flibo's findings mapped to controls of common frameworks.
 *
 * Flibo looks at a target from the outside, so a mapping can only say that
 * evidence relevant to a control was found ("issues"), that the checks able to
 * see such evidence ran cleanly and saw nothing ("no issues observed"), or that
 * nothing Flibo runs can see it ("not assessed"). It is never a pass/fail
 * compliance verdict, and every view says so.
 *
 * Findings are first sorted into themes (what the evidence shows), then each
 * framework maps themes to controls. Pure code with no server dependencies, so
 * the browser can use it on a single scan too.
 */

export type Theme =
  | "vulnerable-software"
  | "unsupported-software"
  | "weak-crypto"
  | "insecure-service"
  | "remote-admin"
  | "data-store-exposed"
  | "misconfiguration"
  | "access-control"
  | "auth-weakness"
  | "secrets"
  | "dns-takeover"
  | "email-spoofing";

export const THEMES: Record<Theme, { label: string; agents: string[] }> = {
  "vulnerable-software": {
    label: "Software with known vulnerabilities",
    agents: ["cve-matcher", "exposure-intel"],
  },
  "unsupported-software": { label: "End-of-life software", agents: ["exposure-intel"] },
  "weak-crypto": {
    label: "Weak or missing encryption in transit",
    agents: ["ssl-deep", "tech-fingerprint"],
  },
  "insecure-service": {
    label: "Risky or unnecessary network services",
    agents: ["port-scan", "exposure-intel"],
  },
  "remote-admin": { label: "Remote administration exposed", agents: ["port-scan"] },
  "data-store-exposed": {
    label: "Databases and caches reachable from the internet",
    agents: ["port-scan", "exposure-intel"],
  },
  misconfiguration: {
    label: "Security misconfiguration",
    agents: ["tech-fingerprint", "webcontent", "api-discovery", "cms-fingerprint", "js-secrets"],
  },
  "access-control": {
    label: "Sensitive files or storage publicly readable",
    agents: ["webcontent", "cloud-recon"],
  },
  "auth-weakness": { label: "Weak session or authentication handling", agents: ["auth-surface"] },
  secrets: { label: "Credentials exposed publicly", agents: ["js-secrets", "webcontent"] },
  "dns-takeover": { label: "Dangling DNS / subdomain takeover", agents: ["takeover-audit"] },
  "email-spoofing": {
    label: "Email spoofing protection (SPF / DMARC)",
    agents: ["subdomain-enum"],
  },
};

const DATA_STORE_PORTS = new Set([1433, 1521, 2049, 3306, 5432, 6379, 9200, 11211, 27017]);
const REMOTE_ADMIN_PORTS = new Set([22, 23, 3389, 5900]);
const OWASP_CODE = /^(A\d\d):2021/;

/** What a finding is evidence of. Inventory-only findings (ports 80/443, subdomains, tech banners) have none. */
export function themesOf(f: Finding): Theme[] {
  const tags = new Set(f.tags.map((t) => t.toLowerCase()));
  const out = new Set<Theme>();
  switch (f.kind) {
    case "cve":
      if (!tags.has("feed-error") && !tags.has("no-version")) out.add("vulnerable-software");
      break;
    case "osint":
      if (tags.has("cve-hint")) out.add("vulnerable-software");
      if (tags.has("eol-os") || tags.has("eol-product")) out.add("unsupported-software");
      if (tags.has("self-signed")) out.add("weak-crypto");
      if (tags.has("database")) out.add("data-store-exposed");
      if (tags.has("ics")) out.add("insecure-service");
      break;
    case "tls":
      if (tags.has("deprecated") || tags.has("expiration")) out.add("weak-crypto");
      break;
    case "tech":
      if (tags.has("cleartext") || tags.has("hsts")) out.add("weak-crypto");
      else if (tags.has("spf") || tags.has("dmarc")) out.add("email-spoofing");
      else if (tags.has("security-headers") || tags.has("information-disclosure"))
        out.add("misconfiguration");
      break;
    case "port": {
      const port = f.port ?? 0;
      if (DATA_STORE_PORTS.has(port)) out.add("data-store-exposed");
      if (REMOTE_ADMIN_PORTS.has(port)) out.add("remote-admin");
      if (f.severity !== "info" && !REMOTE_ADMIN_PORTS.has(port)) out.add("insecure-service");
      if (port === 23) out.add("insecure-service");
      break;
    }
    case "content":
      if (tags.has("secret")) out.add("secrets");
      else if (tags.has("sourcemap") || /phpinfo|actuator|swagger/i.test(f.title))
        out.add("misconfiguration");
      else {
        out.add("access-control");
        if (/\.env|config|\.git/i.test(f.title)) out.add("secrets");
      }
      break;
    case "api":
    case "cms":
      out.add("misconfiguration");
      break;
    case "cloud":
      out.add("access-control");
      break;
    case "auth":
      if (tags.has("cookie") || tags.has("session")) out.add("auth-weakness");
      break;
    case "takeover":
      out.add("dns-takeover");
      break;
  }
  return [...out];
}

// ---------------------------------------------------------------- frameworks

export type FrameworkId = "owasp-top10-2021" | "cis-v8" | "pci-dss-4" | "iso27001-2022";

export interface ControlDef {
  id: string;
  title: string;
  themes: Theme[];
  /** For controls no external check can see: why. */
  outOfScope?: string;
}

export interface FrameworkDef {
  id: FrameworkId;
  name: string;
  short: string;
  /** What the listed controls are, relative to the whole framework. */
  scope: string;
  controls: ControlDef[];
}

export const FRAMEWORKS: FrameworkDef[] = [
  {
    id: "owasp-top10-2021",
    name: "OWASP Top 10 (2021)",
    short: "OWASP",
    scope: "All ten categories. Five need tests Flibo does not run (it sends no attack payloads).",
    controls: [
      { id: "A01", title: "Broken Access Control", themes: ["access-control"] },
      { id: "A02", title: "Cryptographic Failures", themes: ["weak-crypto", "secrets"] },
      {
        id: "A03",
        title: "Injection",
        themes: [],
        outOfScope: "Needs active payload testing, which Flibo does not do.",
      },
      {
        id: "A04",
        title: "Insecure Design",
        themes: [],
        outOfScope: "A design review question; not visible from outside.",
      },
      {
        id: "A05",
        title: "Security Misconfiguration",
        themes: ["misconfiguration", "insecure-service", "data-store-exposed", "dns-takeover"],
      },
      {
        id: "A06",
        title: "Vulnerable and Outdated Components",
        themes: ["vulnerable-software", "unsupported-software"],
      },
      {
        id: "A07",
        title: "Identification and Authentication Failures",
        themes: ["auth-weakness", "secrets"],
      },
      {
        id: "A08",
        title: "Software and Data Integrity Failures",
        themes: [],
        outOfScope: "Needs build-pipeline and update-channel review.",
      },
      {
        id: "A09",
        title: "Security Logging and Monitoring Failures",
        themes: [],
        outOfScope: "Logging is internal; not visible from outside.",
      },
      {
        id: "A10",
        title: "Server-Side Request Forgery",
        themes: [],
        outOfScope: "Needs active payload testing, which Flibo does not do.",
      },
    ],
  },
  {
    id: "cis-v8",
    name: "CIS Critical Security Controls v8",
    short: "CIS v8",
    scope:
      "Safeguards that external evidence bears on. Most CIS safeguards are internal processes and are not listed.",
    controls: [
      {
        id: "2.2",
        title: "Ensure Authorized Software is Currently Supported",
        themes: ["unsupported-software"],
      },
      { id: "3.3", title: "Configure Data Access Control Lists", themes: ["access-control"] },
      { id: "3.10", title: "Encrypt Sensitive Data in Transit", themes: ["weak-crypto"] },
      {
        id: "4.1",
        title: "Establish and Maintain a Secure Configuration Process",
        themes: ["misconfiguration", "dns-takeover"],
      },
      {
        id: "4.4",
        title: "Implement and Manage a Firewall on Servers",
        themes: ["data-store-exposed", "remote-admin"],
      },
      {
        id: "4.8",
        title: "Uninstall or Disable Unnecessary Services on Enterprise Assets and Software",
        themes: ["insecure-service"],
      },
      { id: "7.7", title: "Remediate Detected Vulnerabilities", themes: ["vulnerable-software"] },
      { id: "9.5", title: "Implement DMARC", themes: ["email-spoofing"] },
      { id: "16", title: "Application Software Security", themes: ["auth-weakness", "secrets"] },
    ],
  },
  {
    id: "pci-dss-4",
    name: "PCI DSS v4.0",
    short: "PCI DSS",
    scope:
      "Requirements that external evidence bears on. This is not an ASV scan and cannot stand in for one.",
    controls: [
      {
        id: "1.4",
        title: "Network connections between trusted and untrusted networks are controlled",
        themes: ["data-store-exposed", "remote-admin"],
      },
      {
        id: "2.2",
        title: "System components are configured and managed securely",
        themes: ["misconfiguration", "dns-takeover"],
      },
      {
        id: "2.2.4",
        title: "Only necessary services, protocols, daemons and functions are enabled",
        themes: ["insecure-service"],
      },
      {
        id: "4.2.1",
        title: "Strong cryptography protects data during transmission over open, public networks",
        themes: ["weak-crypto"],
      },
      {
        id: "5.4.1",
        title: "Mechanisms are in place to detect and protect personnel against phishing attacks",
        themes: ["email-spoofing"],
      },
      {
        id: "6.2",
        title: "Bespoke and custom software is developed securely",
        themes: ["secrets", "auth-weakness"],
      },
      {
        id: "6.3.3",
        title: "System components are protected from known vulnerabilities by installing patches",
        themes: ["vulnerable-software", "unsupported-software"],
      },
      {
        id: "7.2",
        title: "Access to system components and data is appropriately defined and assigned",
        themes: ["access-control"],
      },
      {
        id: "8.3",
        title: "Strong authentication for users and administrators is established and managed",
        themes: ["auth-weakness"],
      },
    ],
  },
  {
    id: "iso27001-2022",
    name: "ISO/IEC 27001:2022 Annex A",
    short: "ISO 27001",
    scope:
      "Annex A controls that external evidence bears on. Most of the 93 controls are organisational and are not listed.",
    controls: [
      { id: "5.14", title: "Information transfer", themes: ["email-spoofing"] },
      { id: "5.17", title: "Authentication information", themes: ["secrets"] },
      { id: "8.3", title: "Information access restriction", themes: ["access-control"] },
      { id: "8.5", title: "Secure authentication", themes: ["auth-weakness"] },
      {
        id: "8.8",
        title: "Management of technical vulnerabilities",
        themes: ["vulnerable-software", "unsupported-software"],
      },
      {
        id: "8.9",
        title: "Configuration management",
        themes: ["misconfiguration", "dns-takeover"],
      },
      { id: "8.12", title: "Data leakage prevention", themes: ["secrets", "access-control"] },
      { id: "8.20", title: "Networks security", themes: ["data-store-exposed", "remote-admin"] },
      { id: "8.21", title: "Security of network services", themes: ["insecure-service"] },
      { id: "8.24", title: "Use of cryptography", themes: ["weak-crypto"] },
    ],
  },
];

/** Framework references for one finding ("OWASP A05", "CIS v8 4.8"...), for reports and SARIF. */
export function controlRefs(
  f: Finding,
): { framework: FrameworkId; short: string; id: string; title: string }[] {
  const themes = new Set(themesOf(f));
  const explicitOwasp = f.compliance?.owasp?.match(OWASP_CODE)?.[1];
  const out: { framework: FrameworkId; short: string; id: string; title: string }[] = [];
  for (const fw of FRAMEWORKS) {
    for (const c of fw.controls) {
      const hit =
        c.themes.some((t) => themes.has(t)) ||
        (fw.id === "owasp-top10-2021" && c.id === explicitOwasp);
      if (hit) out.push({ framework: fw.id, short: fw.short, id: c.id, title: c.title });
    }
  }
  return out;
}

// ---------------------------------------------------------------- reports

export type ControlStatus = "issues" | "no-issues" | "not-assessed";

export interface FindingRef {
  scanId: string;
  host: string;
  findingId: string;
  title: string;
  severity: Severity;
}

export interface ControlResult {
  id: string;
  title: string;
  status: ControlStatus;
  themes: { id: Theme; label: string }[];
  /** Findings at low severity or above that bear on the control. */
  issues: FindingRef[];
  /** Info-level findings that bear on it (context, not gaps). */
  observations: FindingRef[];
  /** Hosts with an issue / hosts where a relevant check ran cleanly. */
  hostsWithIssues: string[];
  hostsAssessed: string[];
  /** Why the control was not assessed. */
  reason?: string | undefined;
}

export interface FrameworkResult {
  id: FrameworkId;
  name: string;
  short: string;
  scope: string;
  controls: ControlResult[];
  counts: Record<ControlStatus, number>;
  /** Share of assessed controls with no issues observed, 0–100; null when nothing was assessed. */
  coverage: number | null;
}

export interface ComplianceReport {
  frameworks: FrameworkResult[];
  /** The scans the report was built from (latest finished scan per host). */
  scans: { id: string; host: string; finishedAt: number }[];
  generatedAt: number;
  disclaimer: string;
}

export const DISCLAIMER =
  "Mapped from external scan evidence only. An issue marks a control that needs attention; " +
  '"no issues observed" means the relevant checks ran and found nothing, not that the control is met. ' +
  "This is not a compliance assessment or an audit.";

const RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const MAX_REFS = 100;

function hostOfTarget(target: string): string {
  let t = target.trim().toLowerCase();
  if (/^[a-z][a-z0-9+.-]*:\/\//.test(t)) {
    try {
      t = new URL(t).hostname;
    } catch {
      t = t.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
    }
  }
  return (t.split(/[/?#]/)[0] ?? t).replace(/:\d+$/, "").replace(/\.$/, "");
}

const finished = (s: Scan) => s.status === "complete" || s.status === "partial";
/** Triaged-away findings don't count: dismissed as false positives, or marked fixed. */
const counts = (f: Finding) =>
  f.triageStatus !== "false_positive" && f.triageStatus !== "remediated";

/** The latest finished scan of each host. */
export function latestPerHost(scans: Scan[]): Scan[] {
  const byHost = new Map<string, Scan>();
  for (const s of scans) {
    if (!finished(s)) continue;
    const host = hostOfTarget(s.target);
    const at = s.finishedAt ?? s.createdAt;
    const cur = byHost.get(host);
    if (!cur || at > (cur.finishedAt ?? cur.createdAt)) byHost.set(host, s);
  }
  return [...byHost.values()];
}

/**
 * Compliance report over the given scans, using the latest finished scan of
 * each host. For one scan's own view, pass just that scan.
 */
export function buildCompliance(scans: Scan[], now = Date.now()): ComplianceReport {
  const latest = latestPerHost(scans);
  const perScan = latest.map((s) => {
    const host = hostOfTarget(s.target);
    const cleanAgents = new Set(s.agents.filter((a) => a.status === "complete").map((a) => a.id));
    const assessed = new Set<Theme>(
      (Object.keys(THEMES) as Theme[]).filter((t) =>
        THEMES[t].agents.some((a) => cleanAgents.has(a)),
      ),
    );
    const byTheme = new Map<Theme, Finding[]>();
    const owaspExplicit = new Map<string, Finding[]>();
    for (const f of s.findings) {
      if (!counts(f)) continue;
      for (const t of themesOf(f)) byTheme.set(t, [...(byTheme.get(t) ?? []), f]);
      const code = f.compliance?.owasp?.match(OWASP_CODE)?.[1];
      if (code) owaspExplicit.set(code, [...(owaspExplicit.get(code) ?? []), f]);
    }
    return { scan: s, host, assessed, byTheme, owaspExplicit };
  });

  const frameworks = FRAMEWORKS.map((fw): FrameworkResult => {
    const controls = fw.controls.map((c): ControlResult => {
      const themes = c.themes.map((id) => ({ id, label: THEMES[id].label }));
      if (c.outOfScope) {
        return {
          id: c.id,
          title: c.title,
          status: "not-assessed",
          themes,
          issues: [],
          observations: [],
          hostsWithIssues: [],
          hostsAssessed: [],
          reason: c.outOfScope,
        };
      }
      const issues: FindingRef[] = [];
      const observations: FindingRef[] = [];
      const hostsWithIssues = new Set<string>();
      const hostsAssessed = new Set<string>();
      for (const p of perScan) {
        const seen = new Set<string>();
        const related = [
          ...c.themes.flatMap((t) => p.byTheme.get(t) ?? []),
          ...(fw.id === "owasp-top10-2021" ? (p.owaspExplicit.get(c.id) ?? []) : []),
        ].filter((f) => !seen.has(f.id) && seen.add(f.id));
        if (c.themes.some((t) => p.assessed.has(t)) || related.length) hostsAssessed.add(p.host);
        for (const f of related) {
          const ref = {
            scanId: p.scan.id,
            host: p.host,
            findingId: f.id,
            title: f.title,
            severity: f.severity,
          };
          if (f.severity === "info") observations.push(ref);
          else {
            issues.push(ref);
            hostsWithIssues.add(p.host);
          }
        }
      }
      const bySeverity = (a: FindingRef, b: FindingRef) =>
        RANK[b.severity] - RANK[a.severity] || a.title.localeCompare(b.title);
      const status: ControlStatus = issues.length
        ? "issues"
        : hostsAssessed.size
          ? "no-issues"
          : "not-assessed";
      return {
        id: c.id,
        title: c.title,
        status,
        themes,
        issues: issues.sort(bySeverity).slice(0, MAX_REFS),
        observations: observations.sort(bySeverity).slice(0, MAX_REFS),
        hostsWithIssues: [...hostsWithIssues].sort(),
        hostsAssessed: [...hostsAssessed].sort(),
        reason:
          status === "not-assessed"
            ? perScan.length
              ? `None of the checks that cover this ran successfully (${[...new Set(c.themes.flatMap((t) => THEMES[t].agents))].join(", ")}).`
              : "No finished scans yet."
            : undefined,
      };
    });
    const tally: Record<ControlStatus, number> = { issues: 0, "no-issues": 0, "not-assessed": 0 };
    for (const c of controls) tally[c.status]++;
    const assessed = tally.issues + tally["no-issues"];
    return {
      id: fw.id,
      name: fw.name,
      short: fw.short,
      scope: fw.scope,
      controls,
      counts: tally,
      coverage: assessed ? Math.round((tally["no-issues"] / assessed) * 100) : null,
    };
  });

  return {
    frameworks,
    scans: perScan.map((p) => ({
      id: p.scan.id,
      host: p.host,
      finishedAt: p.scan.finishedAt ?? p.scan.createdAt,
    })),
    generatedAt: now,
    disclaimer: DISCLAIMER,
  };
}
