import { describe, it, expect } from "vitest";
import { parsePortList } from "../server/scanner/ports";
import { runOsScan } from "../server/scanner/os";
import { computeRiskScore, countFindingsBySeverity, synthesizeAttackVectors } from "../server/scanner/synthesis";
import type { Finding } from "../server/types";

describe("Backend Reconnaissance & Scanner Core", () => {
  it("should parse port specifications accurately", () => {
    const quick = parsePortList("top-100", "quick");
    expect(quick.length).toBeGreaterThan(10);
    expect(quick).toContain(80);
    expect(quick).toContain(443);

    const custom = parsePortList("80,443,8080-8085", "standard");
    expect(custom).toContain(80);
    expect(custom).toContain(443);
    expect(custom).toContain(8080);
    expect(custom).toContain(8085);
    expect(custom).not.toContain(8086);
  });

  it("should heuristically detect operating systems from banners and open ports", async () => {
    const findings: Finding[] = [
      {
        id: "f-port",
        agent: "port-scan",
        kind: "port",
        severity: "low",
        title: "Open Port 22",
        port: 22,
        service: "ssh",
        banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4",
        tags: ["ssh"],
        note: "banner test",
      },
    ];

    const osFindings = await runOsScan({
      target: "10.0.0.1",
      previousFindings: findings,
      onProgress: () => {},
      onLog: () => {},
      shouldStop: () => false,
    });

    expect(osFindings.length).toBe(1);
    expect(osFindings[0]?.title).toContain("Ubuntu");
  });

  it("should synthesize attack vectors and compute composite risk scores", () => {
    const sampleFindings: Finding[] = [
      {
        id: "f-crit",
        agent: "cve-matcher",
        kind: "cve",
        severity: "critical",
        cveId: "CVE-2023-38408",
        cvss: 9.8,
        title: "OpenSSH RCE",
        tags: ["cve", "rce"],
        note: "",
      },
      {
        id: "f-redis",
        agent: "port-scan",
        kind: "port",
        port: 6379,
        service: "redis",
        severity: "critical",
        title: "Redis exposed",
        tags: ["redis"],
        note: "",
      },
      {
        id: "f-sub",
        agent: "subdomain-enum",
        kind: "subdomain",
        severity: "medium",
        title: "Discovered Subdomain: staging.target.com",
        tags: ["subdomain"],
        note: "",
      },
    ];

    const counts = countFindingsBySeverity(sampleFindings);
    expect(counts.critical).toBe(2);
    expect(counts.medium).toBe(1);

    const score = computeRiskScore(sampleFindings);
    // With calibrated scoring: 2 criticals + 1 medium → ~26. Should be meaningfully > 15, not inflated to 100.
    expect(score).toBeGreaterThan(15);
    expect(score).toBeLessThan(100);

    const vectors = synthesizeAttackVectors(sampleFindings);
    expect(vectors.some((v) => v.id === "vec-rce")).toBe(true);
    expect(vectors.some((v) => v.id === "vec-db-exposure")).toBe(true);
    expect(vectors.some((v) => v.id === "vec-subdomains")).toBe(true);
  });
});

