/**
 * Version comparison for software versions as they appear in banners and in
 * NVD CPE match criteria: "1.18.0", "8.9p1" (OpenSSH), "1.0.2k" (OpenSSL),
 * "2.4.49". Splits into numeric and alphabetic runs and compares run by run.
 * A version that is a strict prefix of another is lower: 9.8 < 9.8p1.
 */

type Token = number | string;

export function tokenize(version: string): Token[] {
  const out: Token[] = [];
  for (const m of version.toLowerCase().matchAll(/\d+|[a-z]+/g)) {
    const s = m[0];
    out.push(/^\d/.test(s) ? parseInt(s, 10) : s);
  }
  return out;
}

export function compareVersions(a: string, b: string): number {
  const ta = tokenize(a);
  const tb = tokenize(b);
  const n = Math.max(ta.length, tb.length);
  for (let i = 0; i < n; i++) {
    const x = ta[i];
    const y = tb[i];
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    if (x === y) continue;
    if (typeof x === "number" && typeof y === "number") return x - y;
    if (typeof x === "string" && typeof y === "string") return x < y ? -1 : 1;
    // Mixed number/letter at the same position: numbers sort first (1.0 < 1.a is rare; be stable).
    return typeof x === "number" ? 1 : -1;
  }
  return 0;
}

export interface VersionRange {
  startIncluding?: string | undefined;
  startExcluding?: string | undefined;
  endIncluding?: string | undefined;
  endExcluding?: string | undefined;
}

export function hasRange(r: VersionRange): boolean {
  return !!(r.startIncluding || r.startExcluding || r.endIncluding || r.endExcluding);
}

export function inRange(version: string, r: VersionRange): boolean {
  if (r.startIncluding && compareVersions(version, r.startIncluding) < 0) return false;
  if (r.startExcluding && compareVersions(version, r.startExcluding) <= 0) return false;
  if (r.endIncluding && compareVersions(version, r.endIncluding) > 0) return false;
  if (r.endExcluding && compareVersions(version, r.endExcluding) >= 0) return false;
  return true;
}
