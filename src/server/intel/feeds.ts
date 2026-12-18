import { getStore } from "../store";
import type { Severity } from "../types";
import type { VersionRange } from "./version";

/**
 * Clients for public vulnerability-intelligence feeds:
 *  - NVD CVE API 2.0 (https://nvd.nist.gov/developers/vulnerabilities)
 *  - CISA Known Exploited Vulnerabilities catalog
 *  - FIRST EPSS (exploit prediction scores)
 *
 * Everything is cached twice: in process memory (warm serverless instances) and
 * in the shared store (Supabase `intel_cache`), so a burst of scans costs NVD a
 * handful of requests a day rather than several per scan. Records are trimmed to
 * the fields Flibo uses before caching.
 */

const NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const KEV_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS_URL = "https://api.first.org/data/v1/epss";

const HOUR = 3_600_000;
export const TTL = { nvd: 24 * HOUR, kev: 12 * HOUR, epss: 24 * HOUR } as const;
const UA = "Flibo-Recon/1.0 (+https://github.com/exsploiter/Flibo)";

// ------------------------------------------------------------------ types

export interface CpeMatch {
  /** Exact version from the criteria (version + update, e.g. "8.9p1"); "*" when a range is used. */
  v: string;
  r?: VersionRange | undefined;
}

export interface CveConfig {
  /** The product is only vulnerable in combination with another component (e.g. a specific OS). */
  platform: boolean;
  matches: CpeMatch[];
}

export interface CveRecord {
  id: string;
  published: string;
  description: string;
  cvss?: number | undefined;
  severity: Severity;
  vector?: string | undefined;
  cwe?: string | undefined;
  /** NVD's own KEV flag (date added to the CISA catalog). */
  kevAdded?: string | undefined;
  refs: { label: string; url: string }[];
  configs: CveConfig[];
}

export interface KevEntry {
  added: string;
  ransomware: boolean;
}

export interface EpssScore {
  epss: number;
  percentile: number;
}

export class FeedError extends Error {}

// ------------------------------------------------------------------ caching

const memory = new Map<string, { value: unknown; expiresAt: number }>();
const inflight = new Map<string, Promise<unknown>>();

/** Memory + shared-store cache with in-flight de-duplication. */
export async function cachedFeed<T>(
  key: string,
  ttlMs: number,
  load: () => Promise<T>,
): Promise<T> {
  const hit = memory.get(key);
  if (hit && hit.expiresAt > Date.now()) return hit.value as T;

  const pending = inflight.get(key);
  if (pending) return pending as Promise<T>;

  const p = (async () => {
    const store = getStore();
    const stored = await store.getCache<T>(key).catch(() => undefined);
    if (stored !== undefined) {
      memory.set(key, { value: stored, expiresAt: Date.now() + Math.min(ttlMs, HOUR) });
      return stored;
    }
    const fresh = await load();
    memory.set(key, { value: fresh, expiresAt: Date.now() + ttlMs });
    await store.setCache(key, fresh, ttlMs).catch(() => undefined);
    return fresh;
  })();
  inflight.set(key, p);
  try {
    return await p;
  } finally {
    inflight.delete(key);
  }
}

/** Test hook. */
export function clearFeedMemory(): void {
  memory.clear();
  inflight.clear();
  lastNvdCall = 0;
}

// ------------------------------------------------------------------ HTTP

async function getJson(url: string, headers: Record<string, string> = {}, timeoutMs = 25_000) {
  const res = await fetch(url, {
    headers: { "user-agent": UA, accept: "application/json", ...headers },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) {
    const hint =
      res.status === 403 || res.status === 429
        ? " (rate limited: add an NVD API key in Settings for 10x the quota)"
        : "";
    throw new FeedError(`${new URL(url).host} answered HTTP ${res.status}${hint}`);
  }
  return res.json() as Promise<unknown>;
}

// NVD allows 5 requests per rolling 30 s without a key and 50 with one. Space
// calls within this instance; the shared cache keeps cross-instance volume low.
let lastNvdCall = 0;
async function nvdThrottle(hasKey: boolean): Promise<void> {
  const gap = hasKey ? 700 : 6_500;
  const wait = lastNvdCall + gap - Date.now();
  lastNvdCall = Math.max(Date.now(), lastNvdCall + gap);
  if (wait > 0) await new Promise((r) => setTimeout(r, wait));
}

// ------------------------------------------------------------------ NVD

interface NvdCvssData {
  baseScore?: number;
  baseSeverity?: string;
  vectorString?: string;
}
interface NvdCve {
  id: string;
  published: string;
  descriptions?: { lang: string; value: string }[];
  metrics?: Record<string, { cvssData?: NvdCvssData; baseSeverity?: string; type?: string }[]>;
  weaknesses?: { description?: { value: string }[] }[];
  configurations?: {
    operator?: string;
    nodes?: {
      operator?: string;
      negate?: boolean;
      cpeMatch?: {
        vulnerable: boolean;
        criteria: string;
        versionStartIncluding?: string;
        versionStartExcluding?: string;
        versionEndIncluding?: string;
        versionEndExcluding?: string;
      }[];
    }[];
  }[];
  references?: { url: string; tags?: string[] }[];
  cisaExploitAdd?: string;
}
interface NvdPage {
  totalResults: number;
  resultsPerPage: number;
  vulnerabilities?: { cve: NvdCve }[];
}

function toSeverity(score: number | undefined, label?: string): Severity {
  const l = label?.toLowerCase();
  if (l === "critical" || l === "high" || l === "medium" || l === "low") return l;
  if (score === undefined) return "medium";
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score > 0) return "low";
  return "info";
}

function pickMetric(m: NvdCve["metrics"]): {
  score?: number | undefined;
  label?: string | undefined;
  vector?: string | undefined;
} {
  for (const key of ["cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"]) {
    const list = m?.[key];
    if (!list?.length) continue;
    const primary = list.find((x) => x.type === "Primary") ?? list[0];
    const d = primary?.cvssData;
    if (d?.baseScore === undefined) continue;
    return { score: d.baseScore, label: d.baseSeverity ?? primary?.baseSeverity, vector: d.vectorString };
  }
  return {};
}

const REF_PRIORITY = ["Exploit", "Vendor Advisory", "Patch", "Mitigation", "Third Party Advisory"];

function pickRefs(cve: NvdCve): CveRecord["refs"] {
  const refs: CveRecord["refs"] = [
    { label: "NVD", url: `https://nvd.nist.gov/vuln/detail/${cve.id}` },
  ];
  const ranked = [...(cve.references ?? [])]
    .map((r) => ({ r, rank: REF_PRIORITY.findIndex((t) => r.tags?.includes(t)) }))
    .filter((x) => x.rank >= 0)
    .sort((a, b) => a.rank - b.rank);
  for (const { r } of ranked.slice(0, 3)) {
    const tag = r.tags?.find((t) => REF_PRIORITY.includes(t)) ?? "Reference";
    refs.push({ label: tag, url: r.url });
  }
  return refs;
}

/** Split "cpe:2.3:a:vendor:product:version:update:..." into parts (handles escaped colons). */
export function parseCpe(criteria: string): { vp: string; version: string; update: string } {
  const parts = criteria.split(/(?<!\\):/);
  return {
    vp: `${parts[3] ?? ""}:${parts[4] ?? ""}`.toLowerCase(),
    version: parts[5] ?? "*",
    update: parts[6] ?? "*",
  };
}

/** Keep only what matching needs, for one vendor:product. Exported for tests. */
export function trimCve(cve: NvdCve, vendorProduct: string): CveRecord {
  const metric = pickMetric(cve.metrics);
  const configs: CveConfig[] = [];
  for (const cfg of cve.configurations ?? []) {
    const nodes = (cfg.nodes ?? []).filter((n) => !n.negate);
    const matches: CpeMatch[] = [];
    for (const node of nodes) {
      for (const m of node.cpeMatch ?? []) {
        if (!m.vulnerable) continue;
        const c = parseCpe(m.criteria);
        if (c.vp !== vendorProduct.toLowerCase()) continue;
        const upd = c.update !== "*" && c.update !== "-" ? c.update : "";
        const range: VersionRange = {
          startIncluding: m.versionStartIncluding,
          startExcluding: m.versionStartExcluding,
          endIncluding: m.versionEndIncluding,
          endExcluding: m.versionEndExcluding,
        };
        const anyRange = Object.values(range).some(Boolean);
        matches.push({ v: c.version === "*" ? "*" : c.version + upd, r: anyRange ? range : undefined });
      }
    }
    if (matches.length) {
      configs.push({ platform: cfg.operator === "AND", matches });
    }
  }
  const cwe = cve.weaknesses
    ?.flatMap((w) => w.description ?? [])
    .map((d) => d.value)
    .find((v) => /^CWE-\d+$/.test(v));
  const desc = cve.descriptions?.find((d) => d.lang === "en")?.value ?? "";
  return {
    id: cve.id,
    published: cve.published,
    description: desc.length > 500 ? `${desc.slice(0, 497)}...` : desc,
    cvss: metric.score,
    severity: toSeverity(metric.score, metric.label),
    vector: metric.vector,
    cwe,
    kevAdded: cve.cisaExploitAdd,
    refs: pickRefs(cve),
    configs,
  };
}

/** Every CVE NVD lists for a vendor:product, trimmed. Cached 24 h. */
export function nvdCvesForProduct(vendorProduct: string, apiKey?: string): Promise<CveRecord[]> {
  return cachedFeed(`nvd:v1:${vendorProduct}`, TTL.nvd, async () => {
    const out: CveRecord[] = [];
    const headers: Record<string, string> = apiKey ? { apiKey } : {};
    let start = 0;
    for (let page = 0; page < 10; page++) {
      await nvdThrottle(!!apiKey);
      const url =
        `${NVD_URL}?virtualMatchString=${encodeURIComponent(`cpe:2.3:*:${vendorProduct}`)}` +
        `&resultsPerPage=2000&startIndex=${start}&noRejected`;
      const data = (await getJson(url, headers, 40_000)) as NvdPage;
      for (const v of data.vulnerabilities ?? []) out.push(trimCve(v.cve, vendorProduct));
      start += data.resultsPerPage || 2000;
      if (start >= data.totalResults) break;
    }
    return out;
  });
}

// ------------------------------------------------------------------ CISA KEV

/** CISA KEV catalog as cveId → entry. Cached 12 h. */
export function kevCatalog(): Promise<Record<string, KevEntry>> {
  return cachedFeed("kev:v1", TTL.kev, async () => {
    const data = (await getJson(KEV_URL)) as {
      vulnerabilities?: { cveID: string; dateAdded: string; knownRansomwareCampaignUse?: string }[];
    };
    const out: Record<string, KevEntry> = {};
    for (const v of data.vulnerabilities ?? []) {
      out[v.cveID] = { added: v.dateAdded, ransomware: v.knownRansomwareCampaignUse === "Known" };
    }
    if (!Object.keys(out).length) throw new FeedError("CISA KEV feed was empty");
    return out;
  });
}

// ------------------------------------------------------------------ EPSS

/** EPSS scores for a set of CVEs. Cached per (sorted) set, 24 h. */
export function epssScores(cveIds: string[]): Promise<Record<string, EpssScore>> {
  const ids = [...new Set(cveIds)].sort();
  if (!ids.length) return Promise.resolve({});
  const key = `epss:v1:${hashIds(ids)}`;
  return cachedFeed(key, TTL.epss, async () => {
    const out: Record<string, EpssScore> = {};
    for (let i = 0; i < ids.length; i += 80) {
      const batch = ids.slice(i, i + 80);
      const data = (await getJson(`${EPSS_URL}?cve=${batch.join(",")}&limit=100`)) as {
        data?: { cve: string; epss: string; percentile: string }[];
      };
      for (const d of data.data ?? []) {
        out[d.cve] = { epss: parseFloat(d.epss), percentile: parseFloat(d.percentile) };
      }
    }
    return out;
  });
}

function hashIds(ids: string[]): string {
  // FNV-1a, enough to key a cache entry.
  let h = 0x811c9dc5;
  for (const ch of ids.join(",")) {
    h ^= ch.charCodeAt(0);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return `${ids.length}-${h.toString(16)}`;
}
