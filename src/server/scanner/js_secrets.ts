import { scanFetch } from "../net";
import type { Finding, Severity } from "../types";

/**
 * Looks for credentials shipped to browsers: downloads the target's own
 * JavaScript (same site only, size-capped) and inline scripts, and matches
 * high-precision secret formats. Also reports publicly downloadable source maps,
 * which hand out the original source code.
 *
 * Matched secrets are redacted before they are stored or logged: Flibo's own
 * database must never become a second copy of a leaked credential.
 */

interface SecretRule {
  id: string;
  name: string;
  severity: Severity;
  re: RegExp;
  advice: string;
  /** Extra check on the match to cut false positives. */
  verify?: (m: string) => boolean;
}

function jwtPayload(token: string): Record<string, unknown> | null {
  try {
    const part = token.split(".")[1];
    if (!part) return null;
    return JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

export const SECRET_RULES: SecretRule[] = [
  { id: "aws-access-key", name: "AWS access key ID", severity: "high", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, advice: "Deactivate the key in IAM, review CloudTrail for its use, and move AWS calls server-side." },
  { id: "private-key", name: "Private key", severity: "critical", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g, advice: "Treat the key as compromised: revoke it, issue a new one, and remove it from the bundle." },
  { id: "stripe-secret", name: "Stripe live secret key", severity: "critical", re: /\b[sr]k_live_[0-9a-zA-Z]{24,}\b/g, advice: "Roll the key in the Stripe dashboard immediately; only publishable (pk_) keys belong in browsers." },
  { id: "github-token", name: "GitHub token", severity: "critical", re: /\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b/g, advice: "Revoke the token in GitHub settings and audit the account's recent activity." },
  { id: "slack-token", name: "Slack token", severity: "high", re: /\bxox[abprs]-[0-9A-Za-z-]{10,}\b/g, advice: "Revoke the token in the Slack app configuration." },
  { id: "slack-webhook", name: "Slack incoming webhook", severity: "medium", re: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{20,}/g, advice: "Regenerate the webhook; anyone holding it can post into your workspace." },
  { id: "openai-key", name: "OpenAI API key", severity: "critical", re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b/g, advice: "Revoke the key in the OpenAI dashboard and proxy model calls through your backend." },
  { id: "anthropic-key", name: "Anthropic API key", severity: "critical", re: /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}\b/g, advice: "Revoke the key in the Claude Console and call the API from your backend." },
  { id: "sendgrid-key", name: "SendGrid API key", severity: "high", re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, advice: "Delete the key in SendGrid; it can send mail as your domain." },
  { id: "google-api-key", name: "Google API key", severity: "low", re: /\bAIza[0-9A-Za-z_-]{35}\b/g, advice: "Often public by design (Maps, Firebase). Make sure it is restricted by HTTP referrer and to the APIs it needs." },
  {
    id: "supabase-service-role",
    name: "Supabase service_role key",
    severity: "critical",
    re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}\b/g,
    verify: (m) => jwtPayload(m)?.["role"] === "service_role",
    advice: "This key bypasses row-level security. Rotate the JWT secret in Supabase and only use the anon key in browsers.",
  },
];

export function redact(secret: string): string {
  if (secret.length <= 12) return `${secret.slice(0, 2)}…`;
  return `${secret.slice(0, 4)}…${secret.slice(-4)} (${secret.length} chars)`;
}

export interface SecretHit {
  rule: SecretRule;
  redacted: string;
  line: number;
}

export function findSecrets(source: string): SecretHit[] {
  const hits: SecretHit[] = [];
  const seen = new Set<string>();
  for (const rule of SECRET_RULES) {
    for (const m of source.matchAll(rule.re)) {
      const value = m[0];
      if (seen.has(value)) continue;
      if (rule.verify && !rule.verify(value)) continue;
      seen.add(value);
      const line = source.slice(0, m.index ?? 0).split("\n").length;
      hits.push({ rule, redacted: redact(value), line });
    }
  }
  return hits;
}

/** Script URLs referenced by the page, restricted to the target's own site. */
export function extractScripts(html: string, pageUrl: string, siteHost: string): { external: string[]; inline: string[] } {
  const base = siteHost.replace(/^www\./, "");
  const external = new Set<string>();
  const inline: string[] = [];
  for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const attrs = m[1] ?? "";
    const src = attrs.match(/\bsrc\s*=\s*["']?([^"'\s>]+)/i)?.[1];
    if (src) {
      try {
        const u = new URL(src, pageUrl);
        if (u.protocol.startsWith("http") && (u.hostname === base || u.hostname.endsWith(`.${base}`))) {
          external.add(u.toString());
        }
      } catch {
        /* malformed src */
      }
    } else if (m[2] && m[2].trim().length > 20) {
      inline.push(m[2]);
    }
  }
  return { external: [...external], inline };
}

const MAX_SCRIPTS = 25;
const MAX_BYTES = 3 * 1024 * 1024;

async function fetchText(url: string, timeoutMs = 6000): Promise<{ text: string; type: string } | null> {
  try {
    const res = await scanFetch(url, {
      headers: { "User-Agent": "Flibo-SecOps/2.0" },
      signal: AbortSignal.timeout(timeoutMs),
      redirect: "follow",
    });
    if (!res.ok) return null;
    const len = Number(res.headers.get("content-length") ?? 0);
    if (len > MAX_BYTES) return null;
    const text = await res.text();
    return { text: text.slice(0, MAX_BYTES), type: res.headers.get("content-type") ?? "" };
  } catch {
    return null;
  }
}

export async function runJsSecrets(
  target: string,
  onLog?: (line: string) => void,
  onProgress: (pct: number) => void = () => {},
): Promise<{ findings: Finding[] }> {
  const log = (l: string) => onLog?.(`[JsSecrets] ${l}`);
  const host = target.includes("://") ? new URL(target).hostname : target.split("/")[0]!.split(":")[0]!;
  const findings: Finding[] = [];

  let pageUrl = `https://${host}/`;
  let page = await fetchText(pageUrl, 8000);
  if (!page) {
    pageUrl = `http://${host}/`;
    page = await fetchText(pageUrl, 8000);
  }
  if (!page) {
    log(`Could not load ${host} over HTTPS or HTTP; nothing to analyse`);
    onProgress(100);
    return { findings };
  }

  const { external, inline } = extractScripts(page.text, pageUrl, host);
  const scripts = external.slice(0, MAX_SCRIPTS);
  log(`Found ${external.length} same-site script${external.length === 1 ? "" : "s"} and ${inline.length} inline block${inline.length === 1 ? "" : "s"}${external.length > MAX_SCRIPTS ? ` (analysing first ${MAX_SCRIPTS})` : ""}`);
  onProgress(15);

  const sources: { where: string; text: string }[] = inline.map((t, i) => ({ where: `${pageUrl} (inline script #${i + 1})`, text: t }));
  const mapCandidates = new Set<string>();

  let done = 0;
  const queue = [...scripts];
  await Promise.all(
    Array.from({ length: Math.min(5, queue.length) }, async () => {
      for (let url = queue.shift(); url; url = queue.shift()) {
        const js = await fetchText(url);
        if (js) {
          sources.push({ where: url, text: js.text });
          const mapRef = js.text.match(/\/\/[#@]\s*sourceMappingURL=([^\s'"]+)\s*$/m)?.[1];
          if (mapRef && !mapRef.startsWith("data:")) {
            try {
              mapCandidates.add(new URL(mapRef, url).toString());
            } catch {
              /* ignore */
            }
          }
        }
        done++;
        onProgress(15 + Math.round((done / scripts.length) * 60));
      }
    }),
  );

  const kb = Math.round(sources.reduce((n, s) => n + s.text.length, 0) / 1024);
  log(`Scanning ${kb} KB of JavaScript against ${SECRET_RULES.length} secret formats`);

  const reported = new Set<string>();
  for (const s of sources) {
    for (const hit of findSecrets(s.text)) {
      const key = `${hit.rule.id}:${hit.redacted}`;
      if (reported.has(key)) continue;
      reported.add(key);
      log(`[+] ${hit.rule.name} in ${s.where} (line ${hit.line}): ${hit.redacted}`);
      findings.push({
        id: `find-secret-${hit.rule.id}-${findings.length}`,
        agent: "js-secrets",
        kind: "content",
        severity: hit.rule.severity,
        title: `${hit.rule.name} exposed in client-side JavaScript`,
        detail: `A value matching the ${hit.rule.name} format is shipped to every visitor in ${s.where} (line ${hit.line}). ${hit.rule.advice}`,
        evidence: `${hit.redacted} (redacted by Flibo)`,
        references: [{ label: "Source", url: s.where.replace(/ \(inline script #\d+\)$/, "") }],
        tags: ["secret", "javascript", hit.rule.id],
        note: "Flibo stores only a redacted form of the value. Confirm whether it is live before rotating.",
        confidence: hit.rule.severity === "low" ? 70 : 90,
        compliance: { owasp: "A02:2021 Cryptographic Failures" },
      });
    }
  }
  onProgress(85);

  // Source maps: original source code, comments and sometimes secrets stripped from the bundle.
  for (const mapUrl of [...mapCandidates].slice(0, 5)) {
    const map = await fetchText(mapUrl, 5000);
    if (map && /"sources"\s*:/.test(map.text.slice(0, 5000))) {
      const count = (() => {
        try {
          return (JSON.parse(map.text).sources as unknown[]).length;
        } catch {
          return undefined;
        }
      })();
      log(`[+] Public source map: ${mapUrl}${count ? ` (${count} original files)` : ""}`);
      findings.push({
        id: `find-sourcemap-${findings.length}`,
        agent: "js-secrets",
        kind: "content",
        severity: "medium",
        title: "JavaScript source map publicly downloadable",
        detail: `${mapUrl} exposes the original, unminified source${count ? ` (${count} files)` : ""}, including comments and internal paths. Stop deploying .map files to production or restrict access to them.`,
        references: [{ label: "Source map", url: mapUrl }],
        tags: ["sourcemap", "javascript", "information-disclosure"],
        note: "Useful to attackers for finding hidden endpoints and logic flaws.",
        confidence: 95,
        compliance: { owasp: "A05:2021 Security Misconfiguration" },
      });
    }
  }

  log(`Done: ${findings.length} finding${findings.length === 1 ? "" : "s"} across ${sources.length} script source${sources.length === 1 ? "" : "s"}`);
  onProgress(100);
  return { findings };
}
