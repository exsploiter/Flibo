import type { Finding, Scan, ScanDiff } from "./types";

/**
 * Change tracking between scans of the same target.
 *
 * Findings are matched on a stable identity, not their id (some agents put
 * timestamps in ids) and not their raw title (titles can contain counts and
 * latencies). A finding only counts as "resolved" when the agent that reported
 * it ran successfully in both scans; otherwise a failed agent would show up as
 * a batch of fixed vulnerabilities.
 */

const MAX_RESOLVED_STORED = 200;

/** Stable identity of a finding across scans. Exported for tests. */
export function findingKey(f: Finding): string {
  if (f.kind === "port" && f.port) return `port|${f.protocol ?? "tcp"}|${f.port}`;
  if (f.cveId) return `cve|${f.cveId}|${(f.service ?? "").toLowerCase()}`;
  if (f.kind === "subdomain") return `sub|${f.title.toLowerCase()}`;
  // Other kinds: agent + kind + title with volatile numbers masked
  // ("expires in 23 days", "Shodan saw 5 ports") so they stay comparable.
  const title = f.title.toLowerCase().replace(/\d+/g, "#").replace(/\s+/g, " ").trim();
  return `${f.agent}|${f.kind}|${title}`;
}

/**
 * Triage decisions follow a finding into the next scan, so a false positive
 * stays dismissed. A finding marked fixed that is still present is re-opened.
 */
function carryTriage(prev: Finding, cur: Finding): Partial<Finding> {
  const extraTags = prev.tags.filter((t) => t === "investigate");
  const tags = (more: string[] = []) => [...new Set([...cur.tags, ...extraTags, ...more])];

  if (prev.triageStatus === "remediated") {
    const when = prev.triagedAt ? new Date(prev.triagedAt).toISOString().slice(0, 10) : "earlier";
    return {
      triageStatus: "new",
      triageNote: `Reappeared: marked fixed on ${when}, but still detected.${prev.triageNote ? ` Previous note: ${prev.triageNote}` : ""}`,
      tags: tags(["regression"]),
    };
  }
  return {
    tags: tags(),
    ...(prev.triageStatus && prev.triageStatus !== "new" ? { triageStatus: prev.triageStatus } : {}),
    ...(prev.triageNote ? { triageNote: prev.triageNote } : {}),
    ...(prev.triagedAt ? { triagedAt: prev.triagedAt } : {}),
  };
}

function cleanAgents(scan: Scan): Set<string> {
  return new Set(scan.agents.filter((a) => a.status === "complete").map((a) => a.id));
}

export function computeDiff(
  current: Scan,
  baseline: Scan,
): { findings: Finding[]; diff: ScanDiff } {
  const baseKeys = new Map(baseline.findings.map((f) => [findingKey(f), f]));
  const currKeys = new Set(current.findings.map(findingKey));

  let newCount = 0;
  let persistingCount = 0;
  const findings = current.findings.map((f) => {
    const prev = baseKeys.get(findingKey(f));
    if (!prev) {
      newCount++;
      return { ...f, delta: "new" as const };
    }
    persistingCount++;
    return { ...f, ...carryTriage(prev, f), delta: "persisting" as const };
  });

  const nowClean = cleanAgents(current);
  const thenClean = cleanAgents(baseline);
  const comparable = (agent: string) => nowClean.has(agent) && thenClean.has(agent);

  const resolved = baseline.findings
    .filter((f) => !currKeys.has(findingKey(f)) && comparable(f.agent))
    .map((f) => ({ ...f, delta: "resolved" as const }));

  const allAgents = new Set([...current.agents, ...baseline.agents].map((a) => a.id));
  const notCompared = [...allAgents].filter((a) => !comparable(a)).sort();

  return {
    findings,
    diff: {
      baselineScanId: baseline.id,
      baselineAt: baseline.finishedAt ?? baseline.createdAt,
      newCount,
      persistingCount,
      resolvedCount: resolved.length,
      resolved: resolved.slice(0, MAX_RESOLVED_STORED),
      notCompared,
    },
  };
}

/** The most recent finished scan of the same target before `scan`, if any. */
export function pickBaseline(scan: Scan, candidates: Scan[]): Scan | undefined {
  return candidates
    .filter(
      (s) =>
        s.id !== scan.id &&
        s.target === scan.target &&
        (s.status === "complete" || s.status === "partial") &&
        s.createdAt < scan.createdAt,
    )
    .sort((a, b) => b.createdAt - a.createdAt)[0];
}
