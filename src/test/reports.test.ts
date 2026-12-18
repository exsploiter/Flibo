import { describe, expect, it } from "vitest";
import fs from "node:fs";
import { PDFDocument } from "pdf-lib";
import { scanToSarif, ruleIdFor, SARIF_FINGERPRINT } from "../server/reports/sarif";
import { scanToPdf } from "../server/reports/pdf";
import type { Finding, Scan } from "../server/types";

const f = (p: Partial<Finding> & Pick<Finding, "id" | "title" | "severity" | "kind">): Finding => ({
  agent: "port-scan",
  tags: [],
  note: "",
  ...p,
});

function sampleScan(): Scan {
  const findings: Finding[] = [
    f({ id: "c1", kind: "cve", agent: "cve-matcher", severity: "critical", title: "OpenSSH 7.2p2 — CVE-2016-6210 user enumeration", cveId: "CVE-2016-6210", cvss: 9.8, epss: 0.91, cisaKev: true, service: "ssh", version: "7.2p2", port: 22, note: "Upgrade OpenSSH to 9.x or later.", delta: "new", mitreTechnique: "T1190" }),
    f({ id: "p1", kind: "port", severity: "high", title: "Open Port 3306/TCP (MySQL)", port: 3306, service: "mysql", note: "Bind MySQL to a private interface.", delta: "persisting" }),
    f({ id: "t1", kind: "tls", agent: "ssl-deep", severity: "medium", title: "TLS 1.0 enabled", detail: "The server still negotiates TLS 1.0 → downgrade risk “legacy clients”.", compliance: { owasp: "A02:2021-Cryptographic Failures", cis: "3.1" }, note: "Disable TLS 1.0/1.1." }),
    f({ id: "a1", kind: "auth", agent: "auth-surface", severity: "low", title: "Login form without rate limiting 🔐", compliance: { owasp: "A07:2021-Identification and Authentication Failures" }, evidence: "POST /login x50 → 200 OK ".repeat(20) }),
    f({ id: "s1", kind: "subdomain", agent: "subdomain-enum", severity: "info", title: "dev.example.com" }),
    f({ id: "fp", kind: "content", agent: "webcontent", severity: "high", title: "Exposed .git directory", triageStatus: "false_positive", triageNote: "Honeypot path, intentionally public." }),
  ];
  return {
    id: "scan-report-1",
    name: "Quarterly perimeter review",
    target: "example.com",
    targets: ["example.com"],
    tags: [],
    config: { intensity: "standard", agents: ["port-scan", "cve-matcher", "ssl-deep", "auth-surface"], ports: "top-1000", stealth: false, scheduled: null },
    status: "partial",
    createdAt: Date.UTC(2026, 11, 1, 9, 0),
    finishedAt: Date.UTC(2026, 11, 1, 9, 6),
    agents: [
      { id: "port-scan", name: "Port Scan", status: "complete", progress: 100, logs: [] },
      { id: "cve-matcher", name: "CVE Matcher", status: "complete", progress: 100, logs: [] },
      { id: "ssl-deep", name: "SSL Deep", status: "complete", progress: 100, logs: [] },
      { id: "auth-surface", name: "Auth Surface", status: "failed", progress: 40, logs: [], error: "Timed out after 90s" },
    ],
    findings,
    diff: {
      baselineScanId: "scan-old",
      baselineAt: Date.UTC(2026, 10, 1),
      newCount: 1,
      persistingCount: 1,
      resolvedCount: 1,
      resolved: [f({ id: "r1", kind: "port", severity: "medium", title: "Open Port 21/TCP (FTP)", port: 21 })],
      notCompared: ["auth-surface"],
    },
  };
}

describe("SARIF export", () => {
  const sarif = JSON.parse(scanToSarif(sampleScan()));
  const run = sarif.runs[0];
  if (process.env["SARIF_OUT"]) fs.writeFileSync(process.env["SARIF_OUT"], scanToSarif(sampleScan()));

  it("is a SARIF 2.1.0 log with one rule per kind of issue", () => {
    expect(sarif.version).toBe("2.1.0");
    expect(run.tool.driver.name).toBe("Flibo");
    expect(run.results).toHaveLength(6);
    const ids = run.tool.driver.rules.map((r: { id: string }) => r.id);
    expect(ids).toContain("CVE-2016-6210");
    expect(ids).toContain("flibo/port/exposed-service");
    expect(new Set(ids).size).toBe(ids.length);
    // Every result references a declared rule.
    for (const r of run.results) expect(ids).toContain(r.ruleId);
  });

  it("maps severity for GitHub code scanning", () => {
    const cve = run.tool.driver.rules.find((r: { id: string }) => r.id === "CVE-2016-6210");
    expect(cve.properties["security-severity"]).toBe("9.8");
    expect(cve.helpUri).toBe("https://nvd.nist.gov/vuln/detail/CVE-2016-6210");
    const levels = Object.fromEntries(run.results.map((r: { ruleId: string; level: string }) => [r.ruleId, r.level]));
    expect(levels["CVE-2016-6210"]).toBe("error");
    expect(levels["flibo/port/exposed-service"]).toBe("error");
  });

  it("locates findings on the scanned endpoint, fingerprints them stably and suppresses false positives", () => {
    const port = run.results.find((r: { ruleId: string }) => r.ruleId === "flibo/port/exposed-service");
    expect(port.locations[0].physicalLocation.artifactLocation.uri).toBe("tcp://example.com:3306");
    expect(port.baselineState).toBe("unchanged");
    const again = JSON.parse(scanToSarif({ ...sampleScan(), findings: sampleScan().findings.map((x) => ({ ...x, id: `${x.id}-2` })) }));
    expect(again.runs[0].results.map((r: { partialFingerprints: Record<string, string> }) => r.partialFingerprints[SARIF_FINGERPRINT])).toEqual(
      run.results.map((r: { partialFingerprints: Record<string, string> }) => r.partialFingerprints[SARIF_FINGERPRINT]),
    );
    const fp = run.results.find((r: { properties: { triageStatus?: string } }) => r.properties.triageStatus === "false_positive");
    expect(fp.suppressions[0]).toMatchObject({ kind: "external", status: "accepted" });
    expect(run.invocations[0].toolExecutionNotifications[0].message.text).toMatch(/Auth Surface failed/);
  });

  it("gives volatile titles a stable rule id", () => {
    const a = ruleIdFor(f({ id: "x", kind: "tls", severity: "low", title: "Certificate expires in 23 days" }));
    const b = ruleIdFor(f({ id: "y", kind: "tls", severity: "low", title: "Certificate expires in 9 days" }));
    expect(a).toBe(b);
  });
});

describe("PDF report", () => {
  it("renders a multi-page report, including characters outside the PDF fonts", async () => {
    const bytes = await scanToPdf(sampleScan(), {
      settings: { operatorName: "Red Team", clientName: "Example Corp", engagementName: "Q4 review" },
      generatedAt: Date.UTC(2026, 11, 17),
    });
    expect(Buffer.from(bytes.slice(0, 5)).toString()).toBe("%PDF-");
    const doc = await PDFDocument.load(bytes);
    expect(doc.getPageCount()).toBeGreaterThanOrEqual(3);
    expect(doc.getTitle()).toContain("Quarterly perimeter review");
    if (process.env["REPORT_OUT"]) fs.writeFileSync(process.env["REPORT_OUT"], bytes);
  });

  it("handles an empty scan and a large one", async () => {
    const empty = await scanToPdf({ ...sampleScan(), findings: [], diff: undefined, agents: [] });
    expect((await PDFDocument.load(empty)).getPageCount()).toBeGreaterThanOrEqual(2);
    const many = sampleScan();
    many.findings = Array.from({ length: 300 }, (_, i) =>
      f({ id: `m${i}`, kind: "port", severity: (["critical", "high", "medium", "low", "info"] as const)[i % 5]!, title: `Open Port ${1000 + i}/TCP`, port: 1000 + i, detail: "x ".repeat(200), note: "Close it." }),
    );
    const big = await PDFDocument.load(await scanToPdf(many));
    expect(big.getPageCount()).toBeGreaterThan(10);
  });
});

describe("export endpoint", () => {
  it("serves PDF and SARIF downloads; refuses a PDF while the scan runs", async () => {
    const { JsonStore } = await import("../server/store/json");
    const { setStore } = await import("../server/store");
    const { handleApiRequest } = await import("../server/api");
    const store = new JsonStore("unused", false);
    setStore(store);
    try {
      await store.insertScan({ ...sampleScan(), userId: "local" });
      const get = (fmt: string) =>
        handleApiRequest(new Request(`http://localhost/api/scans/scan-report-1/export?format=${fmt}`));

      const pdf = await get("pdf");
      expect(pdf.status).toBe(200);
      expect(pdf.headers.get("Content-Type")).toBe("application/pdf");
      expect(pdf.headers.get("Content-Disposition")).toContain('scan-report-1.pdf"');
      expect(Buffer.from(await pdf.arrayBuffer()).subarray(0, 5).toString()).toBe("%PDF-");

      const sarif = await get("sarif");
      expect(sarif.headers.get("Content-Type")).toContain("application/sarif+json");
      expect((await sarif.json()).version).toBe("2.1.0");

      await store.patchScan("scan-report-1", { status: "running" });
      expect((await get("pdf")).status).toBe(409);
    } finally {
      setStore(null);
    }
  });
});
