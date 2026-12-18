import { createHash, randomBytes } from "node:crypto";
import { serverConfig } from "./config";

/**
 * Personal access tokens for the public API.
 *
 * - Format: `flb_` + 43 base64url characters (32 random bytes).
 * - Only a SHA-256 hash is stored; the token is shown once, at creation. A
 *   database leak therefore doesn't leak usable tokens (and the tokens are
 *   high-entropy, so a plain hash is enough — no slow KDF needed).
 * - Tokens reach an allowlist of endpoints only: never settings, alert
 *   channels, domain verification or token management, so a leaked token
 *   can't mint new tokens, redirect alerts or change what may be scanned.
 * - Scope `read` allows GET requests; `write` also allows changes.
 */

export type TokenScope = "read" | "write";
export const TOKEN_PREFIX = "flb_";
const TOKEN_RE = /^flb_[A-Za-z0-9_-]{43}$/;

export interface ApiToken {
  id: string;
  name: string;
  /** First characters of the token, to recognise it in the list. */
  prefix: string;
  scopes: TokenScope[];
  createdAt: number;
  lastUsedAt?: number | undefined;
  /** null = never expires. */
  expiresAt: number | null;
}

export interface StoredApiToken extends ApiToken {
  userId: string;
  hash: string;
}

export function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

export function looksLikeToken(value: string): boolean {
  return TOKEN_RE.test(value);
}

export function generateToken(): { token: string; prefix: string; hash: string } {
  const token = `${TOKEN_PREFIX}${randomBytes(32).toString("base64url")}`;
  return { token, prefix: token.slice(0, 12), hash: hashToken(token) };
}

export function publicToken(t: StoredApiToken): ApiToken {
  const { userId: _u, hash: _h, ...rest } = t;
  return rest;
}

// ---------- what a token may call ----------

const SEG = "[^/]+";
const RULES: { method: string; re: RegExp }[] = [
  ["GET", "/api/me"],
  ["GET", "/api/targets/history"],
  ["GET", "/api/assets"],
  ["GET", "/api/compliance"],
  ["GET", "/api/scans"],
  ["POST", "/api/scans"],
  ["GET", `/api/scans/${SEG}`],
  ["PATCH", `/api/scans/${SEG}`],
  ["DELETE", `/api/scans/${SEG}`],
  ["GET", `/api/scans/${SEG}/events`],
  ["GET", `/api/scans/${SEG}/export`],
  ["GET", `/api/scans/${SEG}/compliance`],
  ["POST", `/api/scans/${SEG}/(cancel|pause|resume)`],
  ["POST", `/api/scans/${SEG}/agents/${SEG}/retry`],
  ["POST", `/api/scans/${SEG}/ai/summary`],
  ["POST", `/api/scans/${SEG}/findings/.+/explain`],
  ["PATCH", `/api/scans/${SEG}/findings/${SEG}`],
  ["GET", "/api/monitors"],
  ["POST", "/api/monitors"],
  ["PATCH", `/api/monitors/${SEG}`],
  ["DELETE", `/api/monitors/${SEG}`],
  ["POST", `/api/monitors/${SEG}/run`],
].map(([method, path]) => ({ method: method!, re: new RegExp(`^${path}$`) }));

/** Why a token can't make this request, or null if it can. */
export function tokenDenial(method: string, pathname: string, scopes: TokenScope[]): string | null {
  const m = method.toUpperCase();
  if (!RULES.some((r) => r.method === m && r.re.test(pathname)))
    return "This endpoint isn't available to API tokens — use the Flibo app";
  if (m !== "GET" && !scopes.includes("write")) return "This token is read-only";
  return null;
}

// ---------- rate limiting ----------

/**
 * Per-token request budget (fixed one-minute windows). Kept in memory, so on
 * serverless it applies per instance; scan creation is separately capped by
 * the daily scan quota in the database, which is what protects real resources.
 */
const windows = new Map<string, { start: number; count: number }>();

export function rateLimitPerMinute(): number {
  return serverConfig.publicMode ? serverConfig.limits.apiRequestsPerMinute : 1000;
}

/** Returns seconds to wait when over the limit, otherwise null. */
export function consumeRequest(tokenId: string, now = Date.now()): number | null {
  const limit = rateLimitPerMinute();
  const w = windows.get(tokenId);
  if (!w || now - w.start >= 60_000) {
    if (windows.size > 10_000) windows.clear();
    windows.set(tokenId, { start: now, count: 1 });
    return null;
  }
  if (w.count >= limit) return Math.max(1, Math.ceil((w.start + 60_000 - now) / 1000));
  w.count++;
  return null;
}

/** Test hook. */
export function resetRateLimits(): void {
  windows.clear();
}
