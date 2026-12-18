import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { compareVersions, inRange } from "../server/intel/version";
import { extractFingerprints, unversionedProducts } from "../server/intel/fingerprint";
import { clearFeedMemory, parseCpe, trimCve } from "../server/intel/feeds";
import { matchCve } from "../server/intel/matcher";
import { runCveScan } from "../server/scanner/cve";
import { JsonStore } from "../server/store/json";
import { setStore } from "../server/store";
import type { Finding } from "../server/types";

const port = (p: number, banner: string): Finding => ({
  id: `p${p}`,
  agent: "port-scan",
  kind: "port",
  severity: "info",
  title: `Open port ${p}`,
  port: p,
  banner,
  tags: [],
  note: "",
});

const tech = (title: string, banner?: string): Finding => ({
  id: `t-${title}`,
  agent: "http-probe",
  kind: "tech",
  severity: "info",
  title,
  ...(banner ? { banner } : {}),
  tags: [],
  note: "",
});

/** Minimal NVD 2.0 CVE object. */
function nvdCve(
  id: string,
  score: number,
  cpeMatch: Record<string, unknown>[],
  extra: Record<string, unknown> = {},
) {
  return {
    cve: {
      id,
      published: "2024-07-01T00:00:00.000",
      descriptions: [{ lang: "en", value: `${id} description` }],
      metrics: {
        cvssMetricV31: [{ type: "Primary", cvssData: { baseScore: score, baseSeverity: score >= 9 ? "CRITICAL" : score >= 7 ? "HIGH" : "MEDIUM", vectorString: "CVSS:3.1/AV:N" } }],
      },
      weaknesses: [{ description: [{ value: "CWE-362" }] }],
      configurations: [{ nodes: [{ operator: "OR", negate: false, cpeMatch }] }],
      references: [{ url: "https://example.org/exploit", tags: ["Exploit"] }],
      ...extra,
    },
  };
}

const OPENSSH_CVES = [
  // regreSSHion-like: affects 8.5p1 up to (not including) 9.8p1
  nvdCve("CVE-2024-6387", 8.1, [
    { vulnerable: true, criteria: "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", versionStartIncluding: "8.5", versionEndExcluding: "9.8" },
  ], { cisaExploitAdd: undefined }),
  // Exact version listing: only 8.9p1
  nvdCve("CVE-2099-0001", 5.3, [
    { vulnerable: true, criteria: "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*" },
  ]),
  // Only old versions: must NOT match 8.9p1
  nvdCve("CVE-2016-0777", 6.5, [
    { vulnerable: true, criteria: "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", versionStartIncluding: "5.4", versionEndIncluding: "7.1" },
  ]),
  // Wildcard with no range: ignored as too broad
  nvdCve("CVE-2099-0002", 9.8, [
    { vulnerable: true, criteria: "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*" },
  ]),
  // Different product in the same response: ignored
  nvdCve("CVE-2099-0003", 9.8, [
    { vulnerable: true, criteria: "cpe:2.3:a:other:thing:8.9:*:*:*:*:*:*:*" },
  ]),
];

describe("version comparison", () => {
  it("orders real-world version strings", () => {
    expect(compareVersions("8.9p1", "9.8")).toBeLessThan(0);
    expect(compareVersions("9.8", "9.8p1")).toBeLessThan(0);
    expect(compareVersions("1.0.2k", "1.0.2u")).toBeLessThan(0);
    expect(compareVersions("1.18.0", "1.20.1")).toBeLessThan(0);
    expect(compareVersions("2.4.49", "2.4.49")).toBe(0);
    expect(compareVersions("10.0", "9.9")).toBeGreaterThan(0);
  });

  it("evaluates NVD-style ranges", () => {
    expect(inRange("8.9p1", { startIncluding: "8.5", endExcluding: "9.8" })).toBe(true);
    expect(inRange("9.8p1", { startIncluding: "8.5", endExcluding: "9.8" })).toBe(false);
    expect(inRange("7.1", { endIncluding: "7.1" })).toBe(true);
    expect(inRange("8.5", { startExcluding: "8.5" })).toBe(false);
  });
});

describe("fingerprint extraction", () => {
  it("reads exact versions from banners and headers", () => {
    const fps = extractFingerprints([
      port(22, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"),
      tech("Web server: nginx/1.18.0", "nginx/1.18.0"),
      tech("Technology Disclosed: PHP/7.4.3", "PHP/7.4.3"),
      tech("Web server: Apache/2.4.49 (Unix) OpenSSL/1.1.1k", "Apache/2.4.49 (Unix) OpenSSL/1.1.1k"),
    ]);
    const byId = Object.fromEntries(fps.map((f) => [f.product.id, f]));
    expect(byId["openssh"]?.version).toBe("8.9p1");
    expect(byId["openssh"]?.distroBuild).toBe(true);
    expect(byId["openssh"]?.port).toBe(22);
    expect(byId["nginx"]?.version).toBe("1.18.0");
    expect(byId["nginx"]?.distroBuild).toBe(false);
    expect(byId["php"]?.version).toBe("7.4.3");
    expect(byId["apache-httpd"]?.version).toBe("2.4.49");
    expect(byId["openssl"]?.version).toBe("1.1.1k");
  });

  it("deduplicates and reports products whose version is hidden", () => {
    const findings = [tech("Web server: nginx", "nginx"), tech("Web server: nginx", "nginx")];
    const fps = extractFingerprints(findings);
    expect(fps).toHaveLength(0);
    expect(unversionedProducts(findings, fps)).toEqual(["nginx"]);
  });

  it("ignores CVE findings as evidence (no feedback loops)", () => {
    const f: Finding = { ...tech("CVE-x: nginx/1.2.3"), kind: "cve" };
    expect(extractFingerprints([f])).toHaveLength(0);
  });
});

describe("NVD record trimming and matching", () => {
  it("parses CPEs including the update field", () => {
    expect(parseCpe("cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*")).toEqual({
      vp: "openbsd:openssh",
      version: "8.9",
      update: "p1",
    });
  });

  it("matches ranges and exact versions, ignores wildcards and other products", () => {
    const recs = OPENSSH_CVES.map((v) => trimCve(v.cve as never, "openbsd:openssh"));
    const hits = recs.filter((r) => matchCve(r, "8.9p1")).map((r) => r.id);
    expect(hits).toEqual(["CVE-2024-6387", "CVE-2099-0001"]);
    expect(recs.filter((r) => matchCve(r, "9.8p1")).map((r) => r.id)).toEqual([]);
    expect(recs[0]?.cwe).toBe("CWE-362");
    expect(recs[0]?.severity).toBe("high");
  });

  it("computes the version that clears every matched CVE", async () => {
    const { upgradeTarget } = await import("../server/intel/matcher");
    const recs = OPENSSH_CVES.map((v) => trimCve(v.cve as never, "openbsd:openssh"));
    const m = (id: string) => matchCve(recs.find((r) => r.id === id)!, "8.9p1")!;
    expect(upgradeTarget([m("CVE-2024-6387")])).toEqual({ version: "9.8", clears: 1, total: 1 });
    // Exact-version listings have no fix version: reported as not covered.
    expect(upgradeTarget([m("CVE-2024-6387"), m("CVE-2099-0001")])).toEqual({ version: "9.8", clears: 1, total: 2 });
    expect(upgradeTarget([m("CVE-2099-0001")])).toBeUndefined();
  });

  it("flags platform-dependent configurations", () => {
    const raw = nvdCve("CVE-2099-0004", 7.0, []);
    raw.cve.configurations = [
      {
        operator: "AND",
        nodes: [
          { operator: "OR", negate: false, cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*" }] },
          { operator: "OR", negate: false, cpeMatch: [{ vulnerable: false, criteria: "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*" }] },
        ],
      },
    ] as never;
    const m = matchCve(trimCve(raw.cve as never, "openbsd:openssh"), "8.9p1");
    expect(m?.platformDependent).toBe(true);
  });
});

describe("runCveScan with live feeds (stubbed network)", () => {
  const calls: string[] = [];

  beforeEach(() => {
    calls.length = 0;
    clearFeedMemory();
    setStore(new JsonStore("unused", false));
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL) => {
        const url = String(input);
        calls.push(url);
        const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200 });
        if (url.includes("services.nvd.nist.gov")) {
          return json({ totalResults: OPENSSH_CVES.length, resultsPerPage: 2000, vulnerabilities: OPENSSH_CVES });
        }
        if (url.includes("known_exploited_vulnerabilities")) {
          return json({ vulnerabilities: [{ cveID: "CVE-2099-0001", dateAdded: "2025-01-02", knownRansomwareCampaignUse: "Known" }] });
        }
        if (url.includes("api.first.org")) {
          return json({ data: [{ cve: "CVE-2024-6387", epss: "0.42", percentile: "0.97" }] });
        }
        return new Response("not found", { status: 404 });
      }),
    );
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    setStore(null);
  });

  const scan = (findings: Finding[], logs: string[] = []) =>
    runCveScan({
      target: "example.com",
      previousFindings: findings,
      cveApiKey: "test-key",
      onProgress: () => {},
      onLog: (l) => logs.push(l),
      shouldStop: () => false,
    });

  it("matches, enriches with KEV and EPSS, and ranks by real-world risk", async () => {
    const logs: string[] = [];
    const all = await scan([port(22, "SSH-2.0-OpenSSH_8.9p1")], logs);
    const out = all.filter((f) => f.cveId);
    const ids = out.map((f) => f.cveId);
    // CVE-2099-0001 is an exact-version listing with no fixed version, so no single upgrade target.
    expect(all.find((f) => f.tags.includes("upgrade"))?.title).toBe(
      "Upgrade OpenSSH 8.9p1 to 9.8 or later (clears 1 of 2 known CVEs)",
    );
    expect(ids).toEqual(["CVE-2099-0001", "CVE-2024-6387"]); // KEV first, then EPSS/CVSS

    const kev = out[0]!;
    expect(kev.cisaKev).toBe(true);
    expect(kev.severity).toBe("high"); // medium CVSS bumped: exploited in the wild
    expect(kev.detail).toContain("ransomware");
    expect(kev.port).toBe(22);

    const rs = out[1]!;
    expect(rs.epss).toBeCloseTo(0.42);
    expect(rs.cvss).toBe(8.1);
    expect(rs.exploitAvailable).toBe(true);
    expect(rs.confidence).toBe(85);

    const nvdCall = calls.find((c) => c.includes("nvd"));
    expect(decodeURIComponent(nvdCall!)).toContain("virtualMatchString=cpe:2.3:*:openbsd:openssh");
  });

  it("lowers confidence for distro builds that may carry backports", async () => {
    const out = await scan([port(22, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10")]);
    expect(out.find((f) => f.cveId === "CVE-2024-6387")?.confidence).toBe(55);
    expect(out.find((f) => f.cveId)?.detail).toContain("backported");
  });

  it("uses the shared cache instead of refetching NVD", async () => {
    await scan([port(22, "SSH-2.0-OpenSSH_8.9p1")]);
    clearFeedMemory(); // new serverless instance: memory gone, store cache remains
    await scan([port(22, "SSH-2.0-OpenSSH_8.9p1")]);
    expect(calls.filter((c) => c.includes("nvd"))).toHaveLength(1);
  });

  it("summarises beyond the per-product limit", async () => {
    const out = await runCveScan({
      target: "example.com",
      previousFindings: [port(22, "SSH-2.0-OpenSSH_8.9p1")],
      cveApiKey: "k",
      perProductLimit: 1,
      onProgress: () => {},
      onLog: () => {},
      shouldStop: () => false,
    });
    expect(out.filter((f) => f.cveId)).toHaveLength(1);
    expect(out.find((f) => f.tags.includes("summary"))?.title).toContain("2 known CVEs");
  });

  it("makes no network calls and invents nothing without a version", async () => {
    const out = await scan([tech("Web server: nginx", "nginx")]);
    expect(calls).toHaveLength(0);
    expect(out).toHaveLength(1);
    expect(out[0]?.severity).toBe("info");
    expect(out[0]?.cveId).toBeUndefined();
  });

  it("reports an incomplete lookup honestly when NVD is down", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("busy", { status: 503 })));
    const logs: string[] = [];
    const out = await scan([port(22, "SSH-2.0-OpenSSH_8.9p1")], logs);
    expect(out.map((f) => f.id)).toEqual(["find-cve-feed-error"]);
    expect(logs.some((l) => l.includes("HTTP 503"))).toBe(true);
  });
});

describe("port presets", async () => {
  const { parsePortList, isPortPreset } = await import("../server/scanner/ports");

  it("top-100 and top-1000 are Nmap's frequency lists plus cloud ports", () => {
    const t100 = parsePortList("top-100");
    const t1000 = parsePortList("top-1000");
    expect(t100.slice(0, 5)).toEqual([80, 23, 443, 21, 22]);
    expect(t100.length).toBeGreaterThanOrEqual(100);
    expect(t1000.length).toBeGreaterThanOrEqual(1000);
    for (const p of [6379, 27017, 9200, 6443]) expect(t1000).toContain(p);
    expect(new Set(t1000).size).toBe(t1000.length);
  });

  it("intensity never changes which ports are scanned", () => {
    expect(parsePortList("top-1000", "quick")).toEqual(parsePortList("top-1000", "deep"));
  });

  it("maps the retired all-65k preset honestly", () => {
    expect(isPortPreset("all-65k")).toBe(true);
    expect(parsePortList("all-65k")).toEqual(parsePortList("top-1000"));
  });

  it("parses and bounds custom lists", () => {
    expect(parsePortList("80, 443;8000-8002")).toEqual([80, 443, 8000, 8001, 8002]);
    expect(parsePortList("1-65535").length).toBe(2000);
    expect(parsePortList("garbage")).toEqual(parsePortList("top-1000"));
  });
});

describe("JS secret detection", async () => {
  const { findSecrets, redact, extractScripts } = await import("../server/scanner/js_secrets");
  // Built at runtime so no token-shaped literal lives in the repository.
  const aws = "AK" + "IA" + "Q3EGRW7XKZ5VNP2M";
  const stripe = "sk" + "_live_" + "4eC39HqLyjWDarjtT1zdp7dc";
  const jwt = (payload: object) =>
    ["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", Buffer.from(JSON.stringify(payload)).toString("base64url"), "c2lnbmF0dXJlLXNpZ25hdHVyZS1zaWduYXR1cmU"].join(".");

  it("finds high-precision secret formats and redacts them", () => {
    const src = `const a="${aws}";\nconst s='${stripe}';\nconst pk="pk_live_abc";`;
    const hits = findSecrets(src);
    expect(hits.map((h) => h.rule.id)).toEqual(["aws-access-key", "stripe-secret"]);
    expect(hits[1]?.line).toBe(2);
    for (const h of hits) {
      expect(h.redacted).not.toContain(aws.slice(4, 16));
      expect(h.redacted).toMatch(/…/);
    }
    expect(redact(aws)).toBe("AKIA…NP2M (20 chars)");
  });

  it("flags Supabase service_role JWTs but not public anon keys", () => {
    const service = jwt({ iss: "supabase", role: "service_role" });
    const anon = jwt({ iss: "supabase", role: "anon" });
    expect(findSecrets(`x="${anon}"`)).toHaveLength(0);
    expect(findSecrets(`x="${service}"`).map((h) => h.rule.id)).toEqual(["supabase-service-role"]);
  });

  it("only follows scripts on the target's own site", () => {
    const html = `<script src="/app.js"></script><script src="https://cdn.example.com/x.js"></script>
      <script src="https://cdn.jsdelivr.net/lib.js"></script><script src="https://notexample.com/e.js"></script>
      <script>window.__CONFIG__ = { apiBase: "https://api.example.com" }</script>`;
    const r = extractScripts(html, "https://www.example.com/", "www.example.com");
    expect(r.external).toEqual(["https://www.example.com/app.js", "https://cdn.example.com/x.js"]);
    expect(r.inline).toHaveLength(1);
  });
});

describe("passive sources", () => {
  beforeEach(() => {
    clearFeedMemory();
    setStore(new JsonStore("unused", false));
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    setStore(null);
  });

  it("merges CT sources, drops lookalikes and survives one source failing", async () => {
    const { ctSubdomains, isUnder } = await import("../server/intel/passive");
    expect(isUnder("a.example.com", "example.com")).toBe(true);
    expect(isUnder("notexample.com", "example.com")).toBe(false);
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (String(url).includes("crt.sh")) {
          return new Response(
            JSON.stringify([{ name_value: "*.example.com\nwww.example.com\nnotexample.com\napi.example.com" }]),
          );
        }
        return new Response("rate limited", { status: 429 });
      }),
    );
    const r = await ctSubdomains("example.com");
    expect(r.subdomains).toEqual(["api.example.com", "www.example.com"]);
    expect(r.sources.find((s) => s.name === "CertSpotter")?.ok).toBe(false);
    expect(r.sources.find((s) => s.name === "crt.sh")?.count).toBe(2);
  });

  it("turns Shodan InternetDB data into findings whose CPEs feed the CVE matcher", async () => {
    const { runExposureIntel } = await import("../server/scanner/exposure");
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        new Response(
          JSON.stringify({
            ip: "8.8.8.8",
            ports: [22, 443],
            cpes: ["cpe:/a:openbsd:openssh:8.9p1", "cpe:/o:canonical:ubuntu_linux"],
            hostnames: ["example.com"],
            tags: ["eol-product"],
            vulns: ["CVE-2024-6387"],
          }),
        ),
      ),
    );
    const { findings } = await runExposureIntel("8.8.8.8");
    expect(findings.find((f) => f.tags.includes("eol-product"))?.severity).toBe("medium");
    const fps = extractFingerprints(findings);
    expect(fps.map((f) => `${f.product.id}@${f.version}`)).toEqual(["openssh@8.9p1"]);
  });
});
