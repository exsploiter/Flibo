import { waitUntil } from "@vercel/functions";
import { createReporter, type CaptureContext } from "../lib/sentry";

/**
 * Server-side error reporting to Sentry. Off unless SENTRY_DSN is set.
 *
 * Environment and release come from Vercel's own variables when present, so a
 * deploy needs nothing beyond the DSN.
 */

type Reporter = ReturnType<typeof createReporter>;
let cached: { key: string; reporter: Reporter } | undefined;

function env(name: string): string | undefined {
  const v = process.env[name];
  return v && v.trim() ? v.trim() : undefined;
}

function reporter(): Reporter {
  const dsn = env("SENTRY_DSN");
  const environment =
    env("SENTRY_ENVIRONMENT") ??
    env("VERCEL_ENV") ??
    (env("NODE_ENV") === "production" ? "production" : "development");
  const release = env("SENTRY_RELEASE") ?? env("VERCEL_GIT_COMMIT_SHA");
  // Re-read the environment each call (tests and cold starts), but build the reporter once per config.
  const key = `${dsn}|${environment}|${release}`;
  if (!cached || cached.key !== key) {
    cached = { key, reporter: createReporter({ dsn, platform: "node", environment, release }) };
  }
  return cached.reporter;
}

export function monitoringEnabled(): boolean {
  return reporter().enabled;
}

/** Report and wait for the send (up to its 3 s timeout). Use where the response can wait. */
export function captureError(error: unknown, ctx?: CaptureContext): Promise<string | null> {
  return reporter().capture(error, { ...ctx, tags: { runtime: "server", ...ctx?.tags } });
}

/** Report in the background; on Vercel the function stays alive until the send finishes. */
export function reportError(error: unknown, ctx?: CaptureContext): void {
  if (!monitoringEnabled()) return;
  const p = captureError(error, ctx);
  try {
    waitUntil(p);
  } catch {
    // outside a request context the promise still runs
  }
}
