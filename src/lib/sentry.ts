/**
 * Minimal Sentry reporter, shared by the browser and the server.
 *
 * Why not the official SDK: Flibo's server runs as bundled serverless
 * functions, where the Node SDK's OpenTelemetry auto-instrumentation is fragile
 * and heavy, and errors here are few and already funnelled through a handful
 * of catch blocks. This sends one event per error to Sentry's envelope
 * endpoint with a parsed stack trace, and nothing else: no breadcrumbs, no
 * request bodies, no cookies, no user data. Messages are scrubbed of anything
 * that looks like a credential before they leave the process.
 *
 * Does nothing unless a DSN is configured.
 */

export interface Dsn {
  /** Envelope endpoint, with the public key as a query parameter (works from browsers, no CORS preflight). */
  url: string;
  raw: string;
}

export interface SentryOptions {
  dsn: string | undefined;
  platform: "javascript" | "node";
  environment?: string | undefined;
  release?: string | undefined;
}

export interface CaptureContext {
  tags?: Record<string, string | number | boolean | undefined> | undefined;
  extra?: Record<string, unknown> | undefined;
  /** Request URL; the query string is dropped. */
  url?: string | undefined;
  method?: string | undefined;
  level?: "fatal" | "error" | "warning" | undefined;
}

export interface StackFrame {
  filename: string;
  function: string;
  lineno?: number | undefined;
  colno?: number | undefined;
  in_app: boolean;
}

export function parseDsn(dsn: string | undefined): Dsn | null {
  if (!dsn) return null;
  try {
    const u = new URL(dsn);
    const projectId = u.pathname.split("/").filter(Boolean).pop();
    if (!u.username || !projectId || !/^\d+$/.test(projectId)) return null;
    const prefix = u.pathname.slice(0, u.pathname.lastIndexOf(`/${projectId}`));
    const url = `${u.protocol}//${u.host}${prefix}/api/${projectId}/envelope/?sentry_key=${encodeURIComponent(u.username)}&sentry_version=7&sentry_client=flibo%2F1.0`;
    return { url, raw: dsn };
  } catch {
    return null;
  }
}

/** Strip credentials from free text: URL queries and userinfo, bearer tokens, known key formats, JWTs. */
export function scrub(text: string): string {
  return (
    text
      .replace(/(https?:\/\/)[^/\s:@]+:[^/\s@]+@/gi, "$1[redacted]@")
      .replace(/(https?:\/\/[^\s?#"']+)\?[^\s#"']*/gi, "$1?[redacted]")
      // Bearer first: otherwise "Authorization: Bearer x" would redact the word Bearer and keep x.
      .replace(/\b(Bearer)\s+[A-Za-z0-9._~+/=-]{8,}/g, "$1 [redacted]")
      .replace(
        /\b(bearer|token|apikey|api_key|api-key|secret|password|authorization)(["']?\s*[:=]\s*["']?)[^\s"',;]+/gi,
        "$1$2[redacted]",
      )
      .replace(
        /\b(flb_|sb_secret_|sb_publishable_|gsk_|sk-|xox[abpr]-|ghp_|github_pat_|AKIA)[A-Za-z0-9_-]{6,}/g,
        "$1[redacted]",
      )
      .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, "[redacted-jwt]")
  );
}

// V8: "    at fn (file:line:col)" or "    at file:line:col"
const V8 = /^\s*at (?:(.+?) \()?(.+?):(\d+):(\d+)\)?\s*$/;
// Firefox / Safari: "fn@file:line:col"
const GECKO = /^\s*(.*?)@(.+?):(\d+):(\d+)\s*$/;

/** Frames oldest-first, as Sentry expects. */
export function parseStack(stack: string | undefined): StackFrame[] {
  if (!stack) return [];
  const frames: StackFrame[] = [];
  for (const line of stack.split("\n").slice(0, 60)) {
    const m = line.match(V8) ?? line.match(GECKO);
    if (!m) continue;
    const filename = scrub(m[2]!.replace(/^file:\/\//, ""));
    frames.push({
      filename,
      function: m[1] || "?",
      lineno: Number(m[3]),
      colno: Number(m[4]),
      in_app: !/node_modules|^node:|^internal\//.test(filename),
    });
  }
  return frames.reverse();
}

function eventId(): string {
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function exceptionValues(error: unknown): Record<string, unknown>[] {
  const out: Record<string, unknown>[] = [];
  let current: unknown = error;
  for (let depth = 0; depth < 5 && current != null; depth++) {
    if (current instanceof Error) {
      out.push({
        type: current.name || "Error",
        value: scrub(current.message).slice(0, 2000),
        stacktrace: { frames: parseStack(current.stack) },
      });
      current = (current as { cause?: unknown }).cause;
    } else {
      out.push({
        type: "Error",
        value: scrub(typeof current === "string" ? current : safeJson(current)).slice(0, 2000),
      });
      break;
    }
  }
  // Sentry lists chained exceptions innermost-last; the cause comes first.
  return out.reverse();
}

function safeJson(v: unknown): string {
  try {
    return JSON.stringify(v) ?? String(v);
  } catch {
    return String(v);
  }
}

export function buildEvent(
  error: unknown,
  opts: SentryOptions,
  ctx: CaptureContext = {},
): Record<string, unknown> {
  const tags: Record<string, string> = {};
  for (const [k, v] of Object.entries(ctx.tags ?? {}))
    if (v !== undefined) tags[k] = scrub(String(v)).slice(0, 200);
  const extra: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(ctx.extra ?? {}))
    extra[k] = scrub(typeof v === "string" ? v : safeJson(v)).slice(0, 2000);
  return {
    event_id: eventId(),
    timestamp: Date.now() / 1000,
    platform: opts.platform,
    level: ctx.level ?? "error",
    logger: "flibo",
    ...(opts.environment ? { environment: opts.environment } : {}),
    ...(opts.release ? { release: opts.release } : {}),
    exception: { values: exceptionValues(error) },
    tags,
    ...(Object.keys(extra).length ? { extra } : {}),
    ...(ctx.url
      ? {
          request: {
            url: scrub(ctx.url.split(/[?#]/)[0]!),
            ...(ctx.method ? { method: ctx.method } : {}),
          },
        }
      : {}),
  };
}

export function toEnvelope(event: Record<string, unknown>, dsn: Dsn): string {
  const header = { event_id: event["event_id"], sent_at: new Date().toISOString(), dsn: dsn.raw };
  return `${JSON.stringify(header)}\n${JSON.stringify({ type: "event" })}\n${JSON.stringify(event)}\n`;
}

/** At most this many events per minute per process, so an error loop can't flood the project. */
const MAX_PER_MINUTE = 30;

export function createReporter(
  opts: SentryOptions,
  send?: (url: string, body: string) => Promise<unknown>,
) {
  const dsn = parseDsn(opts.dsn);
  let windowStart = 0;
  let sentInWindow = 0;
  const post =
    send ??
    ((url: string, body: string) =>
      fetch(url, {
        method: "POST",
        body,
        headers: { "Content-Type": "text/plain;charset=UTF-8" },
        keepalive: true,
        signal: AbortSignal.timeout(3000),
      }));

  return {
    enabled: !!dsn,
    /** Report an error. Never throws; resolves when the send finished (or failed). */
    async capture(error: unknown, ctx?: CaptureContext): Promise<string | null> {
      if (!dsn) return null;
      const now = Date.now();
      if (now - windowStart > 60_000) {
        windowStart = now;
        sentInWindow = 0;
      }
      if (sentInWindow >= MAX_PER_MINUTE) return null;
      sentInWindow++;
      try {
        const event = buildEvent(error, opts, ctx);
        await post(dsn.url, toEnvelope(event, dsn));
        return event["event_id"] as string;
      } catch {
        return null; // reporting must never break the app
      }
    },
  };
}
