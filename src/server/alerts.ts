import { createHmac } from "node:crypto";
import { serverConfig } from "./config";
import { scanFetch } from "./net";
import { computeRiskScore } from "./scanner/synthesis";
import type { AppSettings, Finding, Monitor, Scan, ScanAlertResult, Severity } from "./types";

/**
 * Alert delivery for scheduled monitors: Slack, Discord and a signed generic
 * JSON webhook.
 *
 * Webhook URLs are user input, so they are a server-side request vector. Slack
 * and Discord URLs must point at those services. The generic webhook must be
 * https in public mode, and every delivery goes through the same egress guard
 * as the scanners (no private, loopback or metadata addresses, on any hop).
 */

const RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const MAX_LISTED = 10;
const TIMEOUT_MS = 8000;

export type AlertChannel = "slack" | "discord" | "webhook";

export interface AlertPayload {
  event: "scan.changed" | "test";
  scan: { id: string; name: string; target: string; status: string; finishedAt?: number | undefined; url: string };
  monitor?: { id: string; name: string } | undefined;
  riskScore: number;
  /** True on a monitor's first run: there was no earlier scan to compare with. */
  baseline: boolean;
  newFindings: { title: string; severity: Severity; cveId?: string | undefined; detail?: string | undefined }[];
  newCount: number;
  resolvedCount: number;
  resolved: { title: string; severity: Severity }[];
}

// ---------- URL validation ----------

export function validateSlackUrl(url: string): string | null {
  if (!url) return null;
  return /^https:\/\/hooks\.slack\.com\/(services|workflows|triggers)\/[A-Za-z0-9/_-]+$/.test(url)
    ? null
    : "Slack URLs look like https://hooks.slack.com/services/…";
}

export function validateDiscordUrl(url: string): string | null {
  if (!url) return null;
  return /^https:\/\/(?:(?:ptb|canary)\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+$/.test(
    url,
  )
    ? null
    : "Discord URLs look like https://discord.com/api/webhooks/…";
}

export function validateWebhookUrl(url: string): string | null {
  if (!url) return null;
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return "Enter a full URL, e.g. https://example.com/hooks/flibo";
  }
  if (u.username || u.password) return "Put credentials in a header-free URL path, not user:pass@";
  if (u.protocol === "https:") return null;
  if (u.protocol === "http:" && !serverConfig.publicMode) return null;
  return serverConfig.publicMode ? "The webhook URL must use https" : "Use an http(s) URL";
}

// ---------- payload ----------

/** What changed in a finished monitor scan, filtered by the monitor's threshold. */
export function buildAlertPayload(
  scan: Scan,
  monitor: Pick<Monitor, "id" | "name" | "alertMinSeverity">,
  appUrl: string,
): AlertPayload {
  const min = RANK[monitor.alertMinSeverity];
  const baseline = !scan.diff;
  // Without a diff (first run) every finding is new.
  const fresh = scan.findings
    .filter((f) => (baseline || f.delta === "new") && RANK[f.severity] >= min)
    .filter((f) => f.triageStatus !== "false_positive")
    .sort((a, b) => RANK[b.severity] - RANK[a.severity]);
  const resolved = (scan.diff?.resolved ?? []).filter((f) => RANK[f.severity] >= min);
  return {
    event: "scan.changed",
    scan: {
      id: scan.id,
      name: scan.name,
      target: scan.target,
      status: scan.status,
      finishedAt: scan.finishedAt,
      url: `${appUrl}/scan/${encodeURIComponent(scan.id)}`,
    },
    monitor: { id: monitor.id, name: monitor.name },
    riskScore: computeRiskScore(scan.findings),
    baseline,
    newFindings: fresh.slice(0, MAX_LISTED).map(brief),
    newCount: fresh.length,
    resolvedCount: resolved.length,
    resolved: resolved.slice(0, MAX_LISTED).map((f) => ({ title: f.title, severity: f.severity })),
  };
}

function brief(f: Finding): AlertPayload["newFindings"][number] {
  return {
    title: f.title.slice(0, 200),
    severity: f.severity,
    ...(f.cveId ? { cveId: f.cveId } : {}),
    ...(f.detail ? { detail: f.detail.slice(0, 300) } : {}),
  };
}

/** Should this payload be sent at all? */
export function isWorthSending(p: AlertPayload, alertOnResolved: boolean): boolean {
  return p.newCount > 0 || (alertOnResolved && p.resolvedCount > 0);
}

// ---------- formatting ----------

const EMOJI: Record<Severity, string> = {
  critical: "🟥",
  high: "🟧",
  medium: "🟨",
  low: "🟦",
  info: "⬜",
};

/** Slack and Discord render user text as markup: neutralise mentions and links. */
function plain(s: string): string {
  return s.replace(/[<>&]/g, (c) => ({ "<": "‹", ">": "›", "&": "＆" })[c]!).replace(/@/g, "@\u200b");
}

function headline(p: AlertPayload): string {
  if (p.event === "test") return "Flibo test alert — your alert channel works";
  const parts: string[] = [];
  if (p.newCount) parts.push(`${p.newCount} new finding${p.newCount === 1 ? "" : "s"}`);
  if (p.resolvedCount) parts.push(`${p.resolvedCount} resolved`);
  const what = parts.join(", ") || "no changes";
  return p.baseline
    ? `First scan of ${p.scan.target}: ${what}`
    : `${p.scan.target}: ${what}`;
}

function lines(p: AlertPayload): string[] {
  const out = p.newFindings.map(
    (f) => `${EMOJI[f.severity]} *${f.severity.toUpperCase()}* ${plain(f.title)}${f.cveId ? ` (${f.cveId})` : ""}`,
  );
  if (p.newCount > p.newFindings.length) out.push(`…and ${p.newCount - p.newFindings.length} more`);
  if (p.resolved.length) {
    out.push("Resolved:");
    for (const r of p.resolved) out.push(`✅ ${plain(r.title)}`);
  }
  return out;
}

export function formatSlack(p: AlertPayload): unknown {
  const title = headline(p);
  const body = lines(p).join("\n");
  const context = [
    p.monitor ? `Monitor: ${plain(p.monitor.name)}` : null,
    `Risk score: ${p.riskScore}/100`,
  ].filter(Boolean).join("  ·  ");
  return {
    text: title,
    blocks: [
      { type: "header", text: { type: "plain_text", text: title.slice(0, 150), emoji: true } },
      ...(body ? [{ type: "section", text: { type: "mrkdwn", text: body.slice(0, 2900) } }] : []),
      { type: "context", elements: [{ type: "mrkdwn", text: context }] },
      {
        type: "actions",
        elements: [{ type: "button", text: { type: "plain_text", text: "Open scan" }, url: p.scan.url }],
      },
    ],
  };
}

export function formatDiscord(p: AlertPayload): unknown {
  const top = p.newFindings[0]?.severity ?? (p.resolvedCount ? "info" : "low");
  const color = { critical: 0xdc2626, high: 0xea580c, medium: 0xca8a04, low: 0x2563eb, info: 0x16a34a }[top];
  return {
    username: "Flibo",
    allowed_mentions: { parse: [] },
    embeds: [
      {
        title: headline(p).slice(0, 256),
        url: p.scan.url,
        color,
        description: lines(p).join("\n").replace(/\*/g, "**").slice(0, 4000) || undefined,
        footer: {
          text: [p.monitor ? `Monitor: ${p.monitor.name}` : null, `Risk ${p.riskScore}/100`]
            .filter(Boolean)
            .join(" · ")
            .slice(0, 2048),
        },
        ...(p.scan.finishedAt ? { timestamp: new Date(p.scan.finishedAt).toISOString() } : {}),
      },
    ],
  };
}

/** `sha256=<hex>` of the exact request body, keyed with the user's webhook secret. */
export function signBody(body: string, secret: string): string {
  return `sha256=${createHmac("sha256", secret).update(body).digest("hex")}`;
}

// ---------- delivery ----------

async function post(url: string, body: string, headers: Record<string, string> = {}): Promise<void> {
  let lastErr = "";
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const res = await scanFetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json", "User-Agent": "Flibo-Alerts/1.0", ...headers },
        body,
        redirect: "error",
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      if (res.ok) return;
      lastErr = `HTTP ${res.status}`;
      // Only transient failures are worth a second try.
      if (res.status !== 429 && res.status < 500) break;
    } catch (err) {
      lastErr = err instanceof Error ? err.message : String(err);
    }
    if (attempt === 0) await new Promise((r) => setTimeout(r, 1500));
  }
  throw new Error(lastErr || "delivery failed");
}

export function configuredChannels(settings: AppSettings): AlertChannel[] {
  const out: AlertChannel[] = [];
  if (settings.slackWebhookUrl) out.push("slack");
  if (settings.discordWebhookUrl) out.push("discord");
  if (settings.webhookUrl) out.push("webhook");
  return out;
}

/** Send a payload to every configured channel. Never throws. */
export async function deliver(settings: AppSettings, p: AlertPayload): Promise<ScanAlertResult> {
  const result: ScanAlertResult = { at: Date.now(), sent: [], failed: {} };
  const jobs: [AlertChannel, () => Promise<void>][] = [];

  if (settings.slackWebhookUrl) {
    const url = settings.slackWebhookUrl;
    const bad = validateSlackUrl(url);
    jobs.push(["slack", () => (bad ? Promise.reject(new Error(bad)) : post(url, JSON.stringify(formatSlack(p))))]);
  }
  if (settings.discordWebhookUrl) {
    const url = settings.discordWebhookUrl;
    const bad = validateDiscordUrl(url);
    jobs.push(["discord", () => (bad ? Promise.reject(new Error(bad)) : post(url, JSON.stringify(formatDiscord(p))))]);
  }
  if (settings.webhookUrl) {
    const url = settings.webhookUrl;
    const bad = validateWebhookUrl(url);
    jobs.push([
      "webhook",
      () => {
        if (bad) return Promise.reject(new Error(bad));
        const body = JSON.stringify({ ...p, sentAt: new Date().toISOString() });
        return post(url, body, {
          "X-Flibo-Event": p.event,
          ...(settings.webhookSecret ? { "X-Flibo-Signature": signBody(body, settings.webhookSecret) } : {}),
        });
      },
    ]);
  }

  await Promise.all(
    jobs.map(async ([channel, run]) => {
      try {
        await run();
        result.sent.push(channel);
      } catch (err) {
        result.failed[channel] = (err instanceof Error ? err.message : String(err)).slice(0, 200);
      }
    }),
  );
  result.sent.sort();
  return result;
}

/** A sample payload for the "Send test alert" button. */
export function testPayload(appUrl: string): AlertPayload {
  return {
    event: "test",
    scan: { id: "test", name: "Test alert", target: "example.com", status: "complete", url: `${appUrl}/monitors` },
    riskScore: 0,
    baseline: false,
    newFindings: [{ title: "This is what a new finding will look like", severity: "high" }],
    newCount: 1,
    resolvedCount: 0,
    resolved: [],
  };
}
