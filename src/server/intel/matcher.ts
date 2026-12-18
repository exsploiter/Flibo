import type { CveRecord } from "./feeds";
import { compareVersions, inRange } from "./version";

/**
 * The lowest version past every matched range that has a known fix, and how
 * many of the matches it clears (CVEs listed by exact version have no fix
 * version in NVD's data). Undefined when no match has a fix version.
 */
export function upgradeTarget(
  matches: CveMatch[],
): { version: string; clears: number; total: number } | undefined {
  let version: string | undefined;
  let clears = 0;
  for (const m of matches) {
    if (!m.fixedIn) continue;
    clears++;
    if (!version || compareVersions(m.fixedIn, version) > 0) version = m.fixedIn;
  }
  return version ? { version, clears, total: matches.length } : undefined;
}

export interface CveMatch {
  record: CveRecord;
  /** Vulnerable only together with another component (OS, platform) we did not confirm. */
  platformDependent: boolean;
  /** How the version matched, for evidence. */
  how: string;
  /** First fixed version when NVD gives an exclusive upper bound. */
  fixedIn?: string | undefined;
}

function describeRange(r: NonNullable<CveRecord["configs"][number]["matches"][number]["r"]>): string {
  const lo = r.startIncluding ? `>= ${r.startIncluding}` : r.startExcluding ? `> ${r.startExcluding}` : "";
  const hi = r.endExcluding ? `< ${r.endExcluding}` : r.endIncluding ? `<= ${r.endIncluding}` : "";
  return [lo, hi].filter(Boolean).join(", ");
}

/**
 * Does this CVE's NVD applicability data cover `version`? Wildcard criteria with
 * no range ("all versions") are ignored: they are almost always protocol-level
 * or vendor-disputed entries that would flag every install.
 */
export function matchCve(record: CveRecord, version: string): CveMatch | null {
  let best: CveMatch | null = null;
  for (const cfg of record.configs) {
    for (const m of cfg.matches) {
      let how: string | null = null;
      if (m.r) {
        if (m.v !== "*" && m.v !== "-" && compareVersions(m.v, version) !== 0) continue;
        if (inRange(version, m.r)) how = `affected range ${describeRange(m.r)}`;
      } else if (m.v !== "*" && m.v !== "-" && compareVersions(m.v, version) === 0) {
        how = `listed affected version ${m.v}`;
      }
      if (!how) continue;
      const candidate = { record, platformDependent: cfg.platform, how, fixedIn: m.r?.endExcluding };
      // Prefer an unconditional match over a platform-dependent one.
      if (!best || (best.platformDependent && !cfg.platform)) best = candidate;
      if (!best.platformDependent) return best;
    }
  }
  return best;
}

export function matchAll(records: CveRecord[], version: string): CveMatch[] {
  const out: CveMatch[] = [];
  const seen = new Set<string>();
  for (const r of records) {
    if (seen.has(r.id)) continue;
    const m = matchCve(r, version);
    if (m) {
      out.push(m);
      seen.add(r.id);
    }
  }
  return out;
}
