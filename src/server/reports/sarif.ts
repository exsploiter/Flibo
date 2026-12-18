import { createHash } from "node:crypto";
import { findingKey } from "../diff";
import type { Finding, Scan, Severity } from "../types";
import { controlRefs } from "../../lib/compliance";

/**
 * SARIF 2.1.0 export, so scan results can be uploaded to GitHub code scanning
 * (or any SARIF viewer) and tracked alongside code findings.
 *
 * - Each distinct kind of issue is a rule; each finding is a result.
 * - `partialFingerprints` come from the same stable identity used for change
 *   tracking, so the same exposure is recognised across uploads.
 * - Findings triaged as false positive are exported as suppressed, so viewers
 *   hide them instead of re-opening them.
 * - Network findings have no source file: the location is the scanned
 *   endpoint (e.g. tcp://host:443), plus a logical location naming the host.
 */

const SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
export const SARIF_FINGERPRINT = "flibo/finding/v1";

/** GitHub code scanning reads `security-severity` (0–10) to rank alerts. */
const DEFAULT_SCORE: Record<Severity, number> = {
  critical: 9.5,
  high: 8.0,
  medium: 5.5,
  low: 3.0,
  info: 0.0,
};

const LEVEL: Record<Severity, "error" | "warning" | "note"> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
  info: "note",
};

function slug(s: string, max = 60): string {
  return (
    s
      .toLowerCase()
      .replace(/\d+/g, "n")
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-|-$/g, "")
      .slice(0, max)
      .replace(/-$/, "") || "issue"
  );
}

/** Rule id: the CVE itself, or a stable category for everything else. */
export function ruleIdFor(f: Finding): string {
  if (f.cveId) return f.cveId;
  if (f.kind === "port") return "flibo/port/exposed-service";
  if (f.kind === "subdomain") return "flibo/subdomain/discovered";
  return `flibo/${f.kind}/${slug(f.title)}`;
}

function score(f: Finding): number {
  const s = typeof f.cvss === "number" && f.cvss > 0 ? f.cvss : DEFAULT_SCORE[f.severity];
  return Math.round(Math.min(10, Math.max(0, s)) * 10) / 10;
}

function endpointUri(scan: Scan, f: Finding): string {
  const host = scan.target.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").split("/")[0] ?? scan.target;
  if (f.kind === "subdomain") return `dns://${f.title.split(/\s/)[0]?.toLowerCase() || host}`;
  if (f.port) {
    const web = f.port === 443 || f.service === "https" ? "https" : f.port === 80 || f.service === "http" ? "http" : null;
    return web ? `${web}://${host}:${f.port}/` : `${f.protocol ?? "tcp"}://${host}:${f.port}`;
  }
  return `https://${host}/`;
}

function fingerprint(scan: Scan, f: Finding): string {
  return createHash("sha256").update(`${scan.target}|${findingKey(f)}`).digest("hex").slice(0, 32);
}

function markdownHelp(f: Finding): string {
  const parts: string[] = [];
  if (f.description || f.detail) parts.push(f.description ?? f.detail ?? "");
  if (f.note) parts.push(`**Remediation:** ${f.note}`);
  if (f.cveId) {
    const bits = [
      f.cvss ? `CVSS ${f.cvss}` : null,
      typeof f.epss === "number" ? `EPSS ${(f.epss * 100).toFixed(1)}%` : null,
      f.cisaKev ? "listed in CISA KEV (known exploited)" : null,
    ].filter(Boolean);
    if (bits.length) parts.push(bits.join(" · "));
  }
  if (f.references?.length) parts.push(f.references.map((r) => `- [${r.label}](${r.url})`).join("\n"));
  return parts.join("\n\n") || f.title;
}

export function scanToSarif(scan: Scan, toolVersion = "2.0.0"): string {
  const rules = new Map<string, Record<string, unknown>>();
  const results: Record<string, unknown>[] = [];

  for (const f of scan.findings) {
    const ruleId = ruleIdFor(f);
    const existing = rules.get(ruleId);
    const tags = [
      "security",
      f.kind,
      ...controlRefs(f).map((r) => `${r.framework}:${r.id}`),
      ...(f.mitreTechnique ? [`mitre:${f.mitreTechnique}`] : []),
    ];
    // A rule's severity is the worst instance of it.
    if (!existing || score(f) > Number((existing["properties"] as { "security-severity": string })["security-severity"])) {
      const cveUrl = f.cveId ? `https://nvd.nist.gov/vuln/detail/${f.cveId}` : undefined;
      rules.set(ruleId, {
        id: ruleId,
        name: ruleId.replace(/[^A-Za-z0-9]+/g, " ").trim().replace(/ (\w)/g, (_, c: string) => c.toUpperCase()).replace(/^\w/, (c) => c.toUpperCase()),
        shortDescription: { text: f.cveId ? `${f.cveId}${f.service ? ` in ${f.service}` : ""}` : f.kind === "port" ? "Exposed network service" : f.title.slice(0, 120) },
        fullDescription: { text: (f.description ?? f.detail ?? f.title).slice(0, 1000) },
        help: { text: f.note || f.title, markdown: markdownHelp(f) },
        ...(cveUrl ? { helpUri: cveUrl } : f.references?.[0] ? { helpUri: f.references[0].url } : {}),
        defaultConfiguration: { level: LEVEL[f.severity] },
        properties: { tags: [...new Set(tags)], "security-severity": score(f).toFixed(1), precision: (f.confidence ?? 0.8) >= 0.8 ? "high" : "medium" },
      });
    }

    const message = [
      f.title,
      f.port ? `Port ${f.port}/${f.protocol ?? "tcp"}${f.service ? ` (${f.service}${f.version ? ` ${f.version}` : ""})` : ""}.` : null,
      f.cisaKev ? "Known exploited in the wild (CISA KEV)." : null,
      f.detail && f.detail !== f.title ? f.detail : null,
    ]
      .filter(Boolean)
      .join(" ")
      .slice(0, 2000);

    results.push({
      ruleId,
      level: LEVEL[f.severity],
      message: { text: message },
      locations: [
        {
          physicalLocation: { artifactLocation: { uri: endpointUri(scan, f) } },
          logicalLocations: [{ name: scan.target, kind: "module" }],
        },
      ],
      partialFingerprints: { [SARIF_FINGERPRINT]: fingerprint(scan, f) },
      ...(f.delta === "new" ? { baselineState: "new" } : f.delta === "persisting" ? { baselineState: "unchanged" } : {}),
      ...(f.triageStatus === "false_positive"
        ? { suppressions: [{ kind: "external", status: "accepted", justification: f.triageNote || "Marked as false positive in Flibo" }] }
        : {}),
      properties: {
        severity: f.severity,
        agent: f.agent,
        kind: f.kind,
        "security-severity": score(f).toFixed(1),
        ...(f.cveId ? { cve: f.cveId } : {}),
        ...(typeof f.cvss === "number" ? { cvss: f.cvss } : {}),
        ...(typeof f.epss === "number" ? { epss: f.epss } : {}),
        ...(f.cisaKev ? { cisaKev: true } : {}),
        ...(f.triageStatus ? { triageStatus: f.triageStatus } : {}),
        ...(f.evidence ? { evidence: f.evidence.slice(0, 1000) } : {}),
      },
    });
  }

  const failed = scan.agents.filter((a) => a.status === "failed");
  const sarif = {
    $schema: SARIF_SCHEMA,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Flibo",
            informationUri: "https://github.com/exsploiter/Flibo",
            semanticVersion: toolVersion,
            rules: [...rules.values()].sort((a, b) => String(a["id"]).localeCompare(String(b["id"]))),
          },
        },
        automationDetails: { id: `flibo/${scan.target}/` },
        invocations: [
          {
            executionSuccessful: scan.status === "complete",
            ...(scan.createdAt ? { startTimeUtc: new Date(scan.createdAt).toISOString() } : {}),
            ...(scan.finishedAt ? { endTimeUtc: new Date(scan.finishedAt).toISOString() } : {}),
            toolExecutionNotifications: failed.map((a) => ({
              level: "error",
              message: { text: `Agent ${a.name} failed: ${a.error ?? "unknown error"}` },
              descriptor: { id: a.id },
            })),
          },
        ],
        results,
        properties: {
          scanId: scan.id,
          scanName: scan.name,
          target: scan.target,
          status: scan.status,
          ...(scan.diff ? { baselineScanId: scan.diff.baselineScanId } : {}),
        },
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}
