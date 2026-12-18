import { describe, expect, it } from "vitest";
import { buildCompliance, controlRefs, FRAMEWORKS, themesOf } from "../lib/compliance";
import { scanToSarif } from "../server/reports/sarif";
import type { Finding, Scan, ScanAgent } from "../server/types";

const f = (p: Partial<Finding> & Pick<Finding, "title" | "kind" | "agent">): Finding => ({
  id: Math.random().toString(36).slice(2),
  severity: "info",
  tags: [],
  note: "",
  ...p,
});
const agent = (id: string, status: ScanAgent["status"] = "complete"): ScanAgent => ({
  id,
  name: id,
  status,
  progress: 100,
  logs: [],
});

let t = Date.UTC(2026, 11, 1);
function scan(
  target: string,
  findings: Finding[],
  agents: string[],
  failed: string[] = [],
  status: Scan["status"] = "complete",
): Scan {
  t += 86_400_000;
  return {
    id: `scan-${t}`,
    name: target,
    target,
    targets: [target],
    tags: [],
    config: { intensity: "quick", agents, ports: "top-100", stealth: false, scheduled: null },
    status,
    createdAt: t,
    finishedAt: t + 60_000,
    agents: agents.map((a) => agent(a, failed.includes(a) ? "failed" : "complete")),
    findings,
  };
}

const control = (r: ReturnType<typeof buildCompliance>, fw: string, id: string) =>
  r.frameworks.find((x) => x.id === fw)!.controls.find((c) => c.id === id)!;

const ALL_AGENTS = [
  "port-scan",
  "subdomain-enum",
  "tech-fingerprint",
  "cve-matcher",
  "exposure-intel",
  "ssl-deep",
  "webcontent",
  "api-discovery",
  "cloud-recon",
  "takeover-audit",
  "cms-fingerprint",
  "js-secrets",
  "auth-surface",
];

describe("themes", () => {
  it("classifies findings by what they show, not by kind alone", () => {
    expect(
      themesOf(
        f({
          kind: "port",
          agent: "port-scan",
          title: "Open Port 6379/TCP",
          port: 6379,
          severity: "critical",
        }),
      ),
    ).toEqual(expect.arrayContaining(["data-store-exposed", "insecure-service"]));
    expect(
      themesOf(
        f({
          kind: "port",
          agent: "port-scan",
          title: "Open Port 22/TCP",
          port: 22,
          severity: "low",
        }),
      ),
    ).toEqual(["remote-admin"]);
    expect(
      themesOf(f({ kind: "port", agent: "port-scan", title: "Open Port 443/TCP", port: 443 })),
    ).toEqual([]);
    expect(
      themesOf(
        f({
          kind: "tech",
          agent: "tech-fingerprint",
          title: "Missing HSTS",
          tags: ["security-headers", "hsts"],
        }),
      ),
    ).toEqual(["weak-crypto"]);
    expect(
      themesOf(
        f({
          kind: "tech",
          agent: "tech-fingerprint",
          title: "Missing CSP",
          tags: ["security-headers", "csp"],
        }),
      ),
    ).toEqual(["misconfiguration"]);
    expect(
      themesOf(
        f({
          kind: "tech",
          agent: "subdomain-enum",
          title: "Missing DMARC Policy",
          tags: ["dns", "dmarc"],
        }),
      ),
    ).toEqual(["email-spoofing"]);
    expect(
      themesOf(
        f({ kind: "content", agent: "webcontent", title: "Exposed Environment File (.env)" }),
      ),
    ).toEqual(["access-control", "secrets"]);
    expect(
      themesOf(
        f({
          kind: "cve",
          agent: "cve-matcher",
          title: "CVE intelligence lookup incomplete",
          tags: ["cve", "feed-error"],
        }),
      ),
    ).toEqual([]);
    expect(
      themesOf(
        f({
          kind: "osint",
          agent: "exposure-intel",
          title: "End-of-life software",
          tags: ["passive", "shodan", "eol-product"],
        }),
      ),
    ).toEqual(["unsupported-software"]);
  });

  it("every control maps to themes or says why it can't be assessed", () => {
    for (const fw of FRAMEWORKS)
      for (const c of fw.controls) expect(c.themes.length > 0 || !!c.outOfScope).toBe(true);
  });
});

describe("compliance report", () => {
  it("separates issues, no-issues-observed and not-assessed controls", () => {
    const s = scan(
      "example.com",
      [
        f({
          kind: "tls",
          agent: "ssl-deep",
          title: "Obsolete Protocol Enabled (TLSv1)",
          severity: "medium",
          tags: ["tls", "deprecated"],
        }),
        f({
          kind: "cve",
          agent: "cve-matcher",
          title: "CVE-2021-23017: nginx 1.18.0",
          severity: "high",
          tags: ["cve"],
        }),
      ],
      ["ssl-deep", "cve-matcher", "auth-surface"],
    );
    const r = buildCompliance([s]);
    expect(control(r, "owasp-top10-2021", "A02").status).toBe("issues");
    expect(control(r, "owasp-top10-2021", "A06").issues[0]!.severity).toBe("high");
    // auth-surface ran cleanly and found nothing
    expect(control(r, "owasp-top10-2021", "A07").status).toBe("no-issues");
    // nobody looked at access control
    expect(control(r, "owasp-top10-2021", "A01").status).toBe("not-assessed");
    expect(control(r, "owasp-top10-2021", "A01").reason).toMatch(/webcontent/);
    // never assessable from outside
    expect(control(r, "owasp-top10-2021", "A03").status).toBe("not-assessed");
    expect(control(r, "cis-v8", "3.10").status).toBe("issues");
    expect(control(r, "pci-dss-4", "6.3.3").status).toBe("issues");
    expect(control(r, "iso27001-2022", "8.24").status).toBe("issues");
    const owasp = r.frameworks[0]!;
    expect(owasp.counts).toEqual({ issues: 2, "no-issues": 1, "not-assessed": 7 });
    expect(owasp.coverage).toBe(33);
  });

  it("a failed agent is not evidence that there is nothing to find", () => {
    const s = scan(
      "example.com",
      [],
      ["ssl-deep", "tech-fingerprint"],
      ["ssl-deep", "tech-fingerprint"],
      "partial",
    );
    expect(control(buildCompliance([s]), "cis-v8", "3.10").status).toBe("not-assessed");
  });

  it("ignores findings triaged as false positives or fixed, and treats info findings as context", () => {
    const s = scan(
      "example.com",
      [
        f({
          kind: "cloud",
          agent: "cloud-recon",
          title: "Publicly Listable AWS S3 Bucket",
          severity: "high",
          triageStatus: "false_positive",
        }),
        f({
          kind: "content",
          agent: "webcontent",
          title: "Exposed Git Repository Root (.git/HEAD)",
          severity: "high",
          triageStatus: "remediated",
        }),
        f({
          kind: "osint",
          agent: "exposure-intel",
          title: "Shodan associates 3 CVEs with 1.2.3.4",
          tags: ["passive", "shodan", "cve-hint"],
        }),
      ],
      ALL_AGENTS,
    );
    const r = buildCompliance([s]);
    expect(control(r, "owasp-top10-2021", "A01").status).toBe("no-issues");
    const a06 = control(r, "owasp-top10-2021", "A06");
    expect(a06.status).toBe("no-issues");
    expect(a06.observations).toHaveLength(1);
  });

  it("uses the latest finished scan of each host across a portfolio", () => {
    const old = scan(
      "a.example.com",
      [
        f({
          kind: "takeover",
          agent: "takeover-audit",
          title: "Subdomain Takeover",
          severity: "critical",
        }),
      ],
      ALL_AGENTS,
    );
    const fixed = scan("https://a.example.com/", [], ALL_AGENTS);
    const other = scan(
      "b.example.com",
      [
        f({
          kind: "port",
          agent: "port-scan",
          title: "Open Port 3389/TCP",
          port: 3389,
          severity: "high",
        }),
      ],
      ALL_AGENTS,
    );
    const running = scan("b.example.com", [], ALL_AGENTS, [], "running");
    const r = buildCompliance([old, fixed, other, running]);
    expect(r.scans.map((s) => s.id).sort()).toEqual([fixed.id, other.id].sort());
    expect(control(r, "owasp-top10-2021", "A05").status).toBe("no-issues");
    const net = control(r, "cis-v8", "4.4");
    expect(net.status).toBe("issues");
    expect(net.hostsWithIssues).toEqual(["b.example.com"]);
    expect(net.hostsAssessed).toEqual(["a.example.com", "b.example.com"]);
  });

  it("empty input yields an all-not-assessed report", () => {
    const r = buildCompliance([]);
    expect(r.scans).toEqual([]);
    for (const fw of r.frameworks) expect(fw.coverage).toBeNull();
  });
});

describe("report outputs", () => {
  it("tags SARIF results with every framework's controls, and honours an explicit OWASP mapping", () => {
    const finding = f({
      kind: "tls",
      agent: "ssl-deep",
      title: "TLS 1.0",
      severity: "medium",
      tags: ["tls", "deprecated"],
    });
    expect(controlRefs(finding).map((r) => `${r.short} ${r.id}`)).toEqual([
      "OWASP A02",
      "CIS v8 3.10",
      "PCI DSS 4.2.1",
      "ISO 27001 8.24",
    ]);
    const explicit = f({
      kind: "osint",
      agent: "osint-recon",
      title: "x",
      compliance: { owasp: "A05:2021-Security Misconfiguration" },
    });
    expect(controlRefs(explicit).map((r) => r.id)).toEqual(["A05"]);
    const sarif = JSON.parse(scanToSarif(scan("example.com", [finding], ["ssl-deep"])));
    const tags: string[] = sarif.runs[0].tool.driver.rules[0].properties.tags;
    expect(tags).toEqual(
      expect.arrayContaining([
        "owasp-top10-2021:A02",
        "cis-v8:3.10",
        "pci-dss-4:4.2.1",
        "iso27001-2022:8.24",
      ]),
    );
  });
});
