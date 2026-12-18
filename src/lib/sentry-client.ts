import { createReporter, type CaptureContext } from "./sentry";

/**
 * Browser error reporting. Off unless VITE_SENTRY_DSN is set at build time.
 * A Sentry DSN is designed to be public; it only allows sending events.
 */

const env = import.meta.env as Record<string, string | undefined>;

const reporter = createReporter({
  dsn: env["VITE_SENTRY_DSN"]?.trim() || undefined,
  platform: "javascript",
  environment: env["VITE_SENTRY_ENVIRONMENT"] || env["VITE_VERCEL_ENV"] || env["MODE"],
  release: env["VITE_SENTRY_RELEASE"] || env["VITE_VERCEL_GIT_COMMIT_SHA"] || undefined,
});

/** Errors from browser extensions or cancelled navigations, not from Flibo. */
const NOISE =
  /ResizeObserver loop|Non-Error promise rejection captured|AbortError|chrome-extension:|moz-extension:/i;

export function reportClientError(error: unknown, ctx: CaptureContext = {}): void {
  if (!reporter.enabled || typeof window === "undefined") return;
  const text =
    error instanceof Error
      ? `${error.name}: ${error.message}\n${error.stack ?? ""}`
      : String(error);
  if (NOISE.test(text)) return;
  void reporter.capture(error, {
    ...ctx,
    url: window.location.href,
    tags: { runtime: "browser", ...ctx.tags },
  });
}

let installed = false;

/** Catch errors React never sees: event handlers, timers, rejected promises. */
export function installClientErrorReporting(): void {
  if (installed || !reporter.enabled || typeof window === "undefined") return;
  installed = true;
  window.addEventListener("error", (e) =>
    reportClientError(e.error ?? e.message, { tags: { mechanism: "onerror" } }),
  );
  window.addEventListener("unhandledrejection", (e) =>
    reportClientError(e.reason, { tags: { mechanism: "unhandledrejection" } }),
  );
}
