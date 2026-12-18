import type { Finding, Severity } from "../types";
import {
  epssScores,
  kevCatalog,
  nvdCvesForProduct,
  type CveRecord,
  type EpssScore,
  type KevEntry,
} from "../intel/feeds";
import { extractFingerprints, unversionedProducts, type Fingerprint } from "../intel/fingerprint";
import { matchAll, upgradeTarget, type CveMatch } from "../intel/matcher";

/**
 * CVE matcher backed by live intelligence:
 *  1. read exact product versions from banners and headers found by earlier agents,
 *  2. pull that product's CVEs from NVD and evaluate NVD's affected-version ranges locally,
 *  3. enrich with CISA KEV (exploited in the wild) and FIRST EPSS (exploit likelihood),
 *  4. rank by real-world risk and report the top matches per product.
 *
 * No fingerprint, no CVE: a product seen without a version is reported as such
 * rather than flagged with every CVE it ever had.
 */

export interface CveScanOptions {
  target: string;
  previousFindings: Finding[];
  cveApiKey?: string | undefined;
  /** How many individual CVE findings to emit per product; the rest are summarised. */
  perProductLimit?: number | undefined;
  /** Epoch ms after which no new product lookups start. */
  deadline?: number | undefined;
  onProgress: (pct: number) => void;
  onLog: (line: string) => void;
  shouldStop: () => boolean;
}

const SEV_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

interface Enriched extends CveMatch {
  kev?: KevEntry | undefined;
  epss?: EpssScore | undefined;
}

/** Real-world risk first: exploited in the wild, then exploit likelihood, then CVSS. */
function riskOrder(a: Enriched, b: Enriched): number {
  const k = (b.kev ? 1 : 0) - (a.kev ? 1 : 0);
  if (k) return k;
  const e = (b.epss?.epss ?? 0) - (a.epss?.epss ?? 0);
  if (Math.abs(e) > 0.01) return e;
  return (b.record.cvss ?? 0) - (a.record.cvss ?? 0);
}

function confidenceFor(fp: Fingerprint, m: CveMatch): number {
  let c = 85;
  if (m.platformDependent) c -= 20;
  if (fp.distroBuild) c -= 30;
  return Math.max(30, c);
}

function bumpForKev(sev: Severity, kev: boolean): Severity {
  return kev && SEV_RANK[sev] < SEV_RANK.high ? "high" : sev;
}

function toFinding(fp: Fingerprint, e: Enriched): Finding {
  const r: CveRecord = e.record;
  const kev = !!e.kev || !!r.kevAdded;
  const exploitRef = r.refs.some((x) => x.label === "Exploit");
  const caveats: string[] = [];
  if (e.platformDependent) caveats.push("Only affects specific platforms or configurations; confirm the deployment matches.");
  if (fp.distroBuild) caveats.push("Distribution package: the vendor may have backported a fix without changing the version string. Check the package changelog.");
  const epssTxt = e.epss ? ` · EPSS ${(e.epss.epss * 100).toFixed(1)}% (top ${Math.max(1, Math.round((1 - e.epss.percentile) * 100))}%)` : "";
  const kevTxt = kev
    ? ` · CISA KEV since ${e.kev?.added ?? r.kevAdded}${e.kev?.ransomware ? " (used in ransomware campaigns)" : ""}`
    : "";

  return {
    id: `find-cve-${r.id.toLowerCase()}-${fp.product.id}`,
    agent: "cve-matcher",
    kind: "cve",
    severity: bumpForKev(r.severity, kev),
    title: `${r.id}: ${fp.product.name} ${fp.version}`,
    cveId: r.id,
    ...(r.cvss !== undefined ? { cvss: r.cvss } : {}),
    ...(e.epss ? { epss: e.epss.epss } : {}),
    cisaKev: kev,
    exploitAvailable: kev || exploitRef,
    service: fp.product.name,
    version: fp.version,
    port: fp.port ?? fp.product.defaultPort ?? 443,
    protocol: "tcp",
    description: r.description,
    detail:
      `${fp.product.name} ${fp.version} falls in NVD's ${e.how} for ${r.id}. ` +
      `CVSS ${r.cvss ?? "n/a"}${r.vector ? ` (${r.vector})` : ""}${epssTxt}${kevTxt}.` +
      (caveats.length ? ` ${caveats.join(" ")}` : ""),
    evidence: `Fingerprint: "${fp.evidence}"`,
    references: r.refs,
    tags: ["cve", fp.product.id, ...(r.cwe ? [r.cwe.toLowerCase()] : []), ...(kev ? ["kev"] : [])],
    note: kev
      ? "Known to be exploited in the wild (CISA KEV). Patch or mitigate first."
      : "Matched from the advertised version. Confirm before acting: banners can be stale or rewritten.",
    confidence: confidenceFor(fp, e),
  };
}

function summaryFinding(fp: Fingerprint, all: Enriched[], shown: number): Finding {
  const rest = all.slice(shown);
  const worst = all.reduce<Severity>(
    (s, e) => (SEV_RANK[e.record.severity] > SEV_RANK[s] ? e.record.severity : s),
    "info",
  );
  return {
    id: `find-cve-summary-${fp.product.id}-${fp.version}`,
    agent: "cve-matcher",
    kind: "cve",
    severity: worst === "critical" || worst === "high" ? "medium" : "low",
    title: `${fp.product.name} ${fp.version}: ${all.length} known CVEs (${rest.length} more not listed)`,
    service: fp.product.name,
    version: fp.version,
    port: fp.port ?? fp.product.defaultPort ?? 443,
    detail:
      `This version is affected by ${all.length} CVEs in NVD. The ${shown} highest-risk are reported individually. ` +
      `Others: ${rest.slice(0, 40).map((e) => e.record.id).join(", ")}${rest.length > 40 ? ", ..." : ""}. ` +
      `Upgrading to a current release resolves most of them.`,
    evidence: `Fingerprint: "${fp.evidence}"`,
    tags: ["cve", "summary", fp.product.id],
    note: "Upgrade the component rather than patching CVEs one by one.",
    confidence: fp.distroBuild ? 50 : 80,
  };
}

export async function runCveScan(options: CveScanOptions): Promise<Finding[]> {
  const { onLog, onProgress } = options;
  const limit = options.perProductLimit ?? 10;
  const findings: Finding[] = [];

  onLog("[CveMatcher] Building software fingerprints from earlier agents' banners and headers");
  const fps = extractFingerprints(options.previousFindings);
  const bare = unversionedProducts(options.previousFindings, fps);
  onProgress(5);

  if (bare.length) {
    onLog(`[CveMatcher] Seen without a version (cannot be matched to CVEs): ${bare.join(", ")}`);
  }
  if (!fps.length) {
    onLog("[CveMatcher] No versioned software fingerprints: nothing to correlate. This is normal for targets that hide version banners.");
    if (bare.length) {
      findings.push({
        id: `find-cve-noversion`,
        agent: "cve-matcher",
        kind: "cve",
        severity: "info",
        title: `Versions hidden for ${bare.join(", ")}`,
        detail: "These components were identified but do not disclose a version, so no CVEs can be matched remotely. That is good hygiene; use an authenticated scan or SBOM to check patch levels.",
        tags: ["cve", "no-version"],
        note: "Hiding versions does not remove vulnerabilities; it only stops remote matching.",
        confidence: 90,
      });
    }
    onProgress(100);
    return findings;
  }

  onLog(`[CveMatcher] Fingerprints: ${fps.map((f) => `${f.product.name} ${f.version}${f.distroBuild ? " (distro build)" : ""}`).join(" · ")}`);
  onLog(`[CveMatcher] Sources: NVD CVE API 2.0${options.cveApiKey ? " (API key)" : " (public quota)"}, CISA KEV, FIRST EPSS`);

  // KEV is independent of products: start it now, use it later.
  const kevP = kevCatalog().catch((err: Error) => {
    onLog(`[CveMatcher] [!] CISA KEV unavailable: ${err.message}. Falling back to NVD's KEV flags.`);
    return {} as Record<string, KevEntry>;
  });

  let failed = 0;
  for (let i = 0; i < fps.length; i++) {
    const fp = fps[i]!;
    if (options.shouldStop()) break;
    if (options.deadline && Date.now() > options.deadline) {
      onLog(`[CveMatcher] [!] Time budget reached; skipped ${fps.length - i} product(s): ${fps.slice(i).map((f) => f.product.name).join(", ")}`);
      break;
    }

    onLog(`[CveMatcher] Querying NVD for ${fp.product.name} (${fp.product.cpes.join(", ")})`);
    const records: CveRecord[] = [];
    for (const cpe of fp.product.cpes) {
      try {
        records.push(...(await nvdCvesForProduct(cpe, options.cveApiKey)));
      } catch (err) {
        failed++;
        onLog(`[CveMatcher] [!] NVD lookup failed for ${cpe}: ${(err as Error).message}`);
      }
    }

    const matches = matchAll(records, fp.version);
    onLog(`[CveMatcher] ${fp.product.name} ${fp.version}: ${records.length} CVEs on record, ${matches.length} affect this version`);

    if (matches.length) {
      const kev = await kevP;
      const epss = await epssScores(matches.map((m) => m.record.id)).catch((err: Error) => {
        onLog(`[CveMatcher] [!] EPSS unavailable: ${err.message}`);
        return {} as Record<string, EpssScore>;
      });
      const enriched: Enriched[] = matches
        .map((m) => ({ ...m, kev: kev[m.record.id], epss: epss[m.record.id] }))
        .sort(riskOrder);

      const fix = upgradeTarget(matches);
      const all = fix && fix.clears === fix.total;
      findings.push({
        id: `find-cve-upgrade-${fp.product.id}-${fp.version}`,
        agent: "cve-matcher",
        kind: "cve",
        severity: "info",
        title: fix
          ? `Upgrade ${fp.product.name} ${fp.version} to ${fix.version} or later (clears ${all ? "all" : `${fix.clears} of`} ${fix.total} known CVEs)`
          : `Upgrade ${fp.product.name} ${fp.version}: ${matches.length} known CVEs, no fixed version in NVD's data`,
        service: fp.product.name,
        version: fp.version,
        port: fp.port ?? fp.product.defaultPort ?? 443,
        detail: fix
          ? `Computed from NVD's affected-version ranges: ${fix.version} is past every range with a known fix.` +
            (all ? "" : ` ${fix.total - fix.clears} CVEs list exact affected versions without a fix version, so check them against the vendor's advisories.`) +
            " Prefer the latest supported release."
          : "None of the matched CVEs has a fixed version in NVD's data; upgrade to the latest supported release and check vendor advisories.",
        tags: ["cve", "upgrade", fp.product.id],
        note: fp.distroBuild ? "Distribution build: your vendor's patched package may carry a lower version number." : "",
        confidence: fp.distroBuild ? 50 : 85,
      });

      const kevCount = enriched.filter((e) => e.kev || e.record.kevAdded).length;
      if (kevCount) onLog(`[CveMatcher] [+] ${kevCount} of them are on CISA's Known Exploited list`);

      const shown = enriched.slice(0, limit);
      for (const e of shown) {
        const f = toFinding(fp, e);
        onLog(`[CveMatcher] [+] ${e.record.id} CVSS ${e.record.cvss ?? "n/a"}${e.epss ? ` EPSS ${(e.epss.epss * 100).toFixed(1)}%` : ""}${f.cisaKev ? " KEV" : ""}`);
        findings.push(f);
      }
      if (enriched.length > shown.length) findings.push(summaryFinding(fp, enriched, shown.length));
    }
    onProgress(5 + Math.round(((i + 1) / fps.length) * 90));
  }

  if (failed && !findings.length) {
    findings.push({
      id: "find-cve-feed-error",
      agent: "cve-matcher",
      kind: "cve",
      severity: "info",
      title: "CVE intelligence lookup incomplete",
      detail: "NVD could not be reached for some products, so CVE coverage for this scan is incomplete. Re-run the scan later or add an NVD API key in Settings.",
      tags: ["cve", "feed-error"],
      note: "Absence of CVE findings here does not mean the software is patched.",
      confidence: 100,
    });
  }

  onLog(`[CveMatcher] Done: ${findings.filter((f) => f.cveId).length} CVE findings across ${fps.length} fingerprinted product(s)`);
  onProgress(100);
  return findings;
}
