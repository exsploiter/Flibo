import { describe, expect, it } from "vitest";
import { buildInventory, hostFromFinding, techFromFinding } from "../server/assets";
import type { Finding, Scan, ScanAgent } from "../server/types";

const f = (p: Partial<Finding> & Pick<Finding, "title" | "kind" | "agent">): Finding => ({
  id: Math.random().toString(36).slice(2),
  severity: "info",
  tags: [],
  note: "",
  ...p,
});
const agent = (id: string, status: ScanAgent["status"] = "complete"): ScanAgent => ({ id, name: id, status, progress: 100, logs: [] });

let t = Date.UTC(2026, 11, 1);
function scan(target: string, findings: Finding[], agents = ["port-scan", "subdomain-enum", "tech-fingerprint", "cve-matcher", "exposure-intel"], failed: string[] = []): Scan {
  t += 86_400_000;
  return {
    id: `scan-${t}`,
    name: target,
    target,
    targets: [target],
    tags: [],
    config: { intensity: "quick", agents, ports: "top-100", stealth: false, scheduled: null },
    status: failed.length ? "partial" : "complete",
    createdAt: t,
    finishedAt: t + 60_000,
    agents: agents.map((a) => agent(a, failed.includes(a) ? "failed" : "complete")),
    findings,
  };
}

const port = (p: number, service: string) => f({ kind: "port", agent: "port-scan", title: `Open Port ${p}/TCP`, port: p, protocol: "tcp", service });
const sub = (name: string, severity: Finding["severity"] = "info") =>
  f({ kind: "subdomain", agent: "subdomain-enum", title: `Discovered Subdomain: ${name}`, detail: `Active DNS resolution for ${name} points to: 10.1.2.3, 10.1.2.4.`, severity });

describe("finding parsers", () => {
  it("extracts hosts and technologies", () => {
    expect(hostFromFinding(sub("api.example.com"))).toBe("api.example.com");
    expect(hostFromFinding(f({ kind: "subdomain", agent: "subdomain-enum", title: "Reverse DNS: scanme.nmap.org." }))).toBe("scanme.nmap.org");
    expect(techFromFinding(f({ kind: "tech", agent: "tech-fingerprint", title: "Web Server: nginx/1.18.0 (Ubuntu)" }))).toEqual({ name: "nginx", version: "1.18.0", category: "server" });
    expect(techFromFinding(f({ kind: "tech", agent: "exposure-intel", title: "Shodan: x", evidence: "cpe:/a:openbsd:openssh:6.6.1p1" }))).toEqual({ name: "Openbsd Openssh", version: "6.6.1p1", category: "software" });
    expect(techFromFinding(f({ kind: "tech", agent: "tech-fingerprint", title: "Missing Content-Security-Policy (CSP)" }))).toBeNull();
  });
});

describe("inventory", () => {
  it("tracks hosts, services and technologies across scans, with first/last seen and gone", () => {
    const s1 = scan("example.com", [
      port(22, "ssh"),
      port(80, "http"),
      sub("admin.example.com", "medium"),
      sub("www.example.com"),
      f({ kind: "tech", agent: "tech-fingerprint", title: "Web Server: nginx/1.18.0" }),
    ]);
    const s2 = scan("example.com", [
      port(22, "ssh"),
      port(443, "https"),
      sub("www.example.com"),
      f({ kind: "tech", agent: "tech-fingerprint", title: "Web Server: nginx/1.18.0" }),
      f({ kind: "cve", agent: "cve-matcher", title: "CVE-2021-23017: nginx 1.18.0", cveId: "CVE-2021-23017", service: "nginx", version: "1.18.0", severity: "high", port: 443, cisaKev: true }),
    ]);
    const inv = buildInventory([s2, s1], s2.finishedAt! + 1000);

    const target = inv.hosts.find((h) => h.name === "example.com")!;
    expect(target.kind).toBe("target");
    expect(target.scan).toMatchObject({ lastScanId: s2.id, scans: 2, openPorts: [22, 443] });

    const admin = inv.hosts.find((h) => h.name === "admin.example.com")!;
    expect(admin).toMatchObject({ kind: "subdomain", sensitive: true, status: "gone", ips: ["10.1.2.3", "10.1.2.4"] });
    expect(inv.hosts.find((h) => h.name === "www.example.com")!).toMatchObject({ status: "active", firstSeen: s1.finishedAt, lastSeen: s2.finishedAt });

    const svc = (p: number) => inv.services.find((s) => s.port === p)!;
    expect(svc(22)).toMatchObject({ status: "active", firstSeen: s1.finishedAt });
    expect(svc(80).status).toBe("gone");
    expect(svc(443)).toMatchObject({ status: "active", product: "nginx", version: "1.18.0" });

    expect(inv.technologies[0]).toMatchObject({ name: "nginx", version: "1.18.0", cves: 1, kevCves: 1, worstSeverity: "high", status: "active" });
    expect(inv.summary).toMatchObject({ targets: 1, activeServices: 2, vulnerableTechnologies: 1, scansAnalyzed: 2, gone: 2 });
  });

  it("does not mark assets gone when the reporting agent failed in the latest scan", () => {
    const s1 = scan("example.com", [port(8080, "http-proxy"), sub("dev.example.com")]);
    const s2 = scan("example.com", [], undefined, ["port-scan", "subdomain-enum"]);
    const inv = buildInventory([s1, s2]);
    expect(inv.services.find((s) => s.port === 8080)!.status).toBe("active");
    expect(inv.hosts.find((h) => h.name === "dev.example.com")!.status).toBe("active");
  });

  it("ignores unfinished scans and keeps targets separate", () => {
    const running = { ...scan("a.com", [port(1, "x")]), status: "running" as const };
    const b = scan("b.com", [port(25, "smtp")]);
    const inv = buildInventory([running, b]);
    expect(inv.hosts.map((h) => h.name)).toEqual(["b.com"]);
    expect(inv.services).toHaveLength(1);
    expect(buildInventory([]).summary.scansAnalyzed).toBe(0);
  });

  it("records passive (Shodan) ports and IPs, and technologies only the CVE engine named", () => {
    const s = scan("scanme.example", [
      f({ kind: "osint", agent: "exposure-intel", title: "Shodan saw 2 open ports on 45.33.32.156", evidence: "ports=22,9929" }),
      port(22, "ssh"),
      f({ kind: "cve", agent: "cve-matcher", title: "CVE-2023-38408", cveId: "CVE-2023-38408", service: "OpenSSH", version: "6.6.1p1", severity: "critical", port: 22 }),
    ]);
    const inv = buildInventory([s]);
    expect(inv.hosts[0]!.ips).toContain("45.33.32.156");
    expect(inv.services.find((x) => x.port === 9929)!.observedBy).toBe("passive");
    expect(inv.services.find((x) => x.port === 22)!).toMatchObject({ observedBy: "active", product: "OpenSSH" });
    expect(inv.technologies.find((x) => x.name === "OpenSSH")!).toMatchObject({ cves: 1, worstSeverity: "critical" });
  });
});

describe("legacy data", () => {
  it("normalizes URL targets and ignores version ranges from older engines", async () => {
    const { hostOf } = await import("../server/assets");
    expect(hostOf("https://juice-shop.herokuapp.com/#/")).toBe("juice-shop.herokuapp.com");
    expect(hostOf("http://localhost:8080")).toBe("localhost");
    expect(hostOf("Example.COM.")).toBe("example.com");

    const a = scan("https://example.com/", [port(443, "https")]);
    const b = scan("example.com", [
      port(443, "https"),
      f({ kind: "cve", agent: "cve-matcher", title: "old", cveId: "CVE-2023-0001", service: "nginx", version: "0.6.18 - 1.20.0", port: 443, severity: "high" }),
      f({ kind: "cve", agent: "cve-matcher", title: "old", cveId: "CVE-2023-0002", service: "http/2", version: "generic", severity: "medium" }),
    ]);
    const inv = buildInventory([a, b]);
    expect(inv.hosts.map((h) => h.name)).toEqual(["example.com"]);
    expect(inv.hosts[0]!.scan!.scans).toBe(2);
    expect(inv.services[0]).toMatchObject({ product: "nginx", version: undefined });
    expect(inv.technologies).toEqual([]);
  });
});
