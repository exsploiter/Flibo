import { randomBytes, timingSafeEqual } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { serverConfig, serverMode } from "./config";
import { ApiError, forgetToken, requireUser, type AuthUser } from "./auth";
import {
  assertWithinLimits,
  checkDomainTxt,
  isValidDomain,
  newVerificationToken,
  normalizeHost,
  verificationRecordName,
  VERIFY_RECORD_PREFIX,
} from "./guard";
import { getStore, type StoredScan } from "./store";
import { background, kickIfStalled, promoteQueued, runScanStep, scheduleStep } from "./worker";
import { createScans } from "./launch";
import { scanToSarif } from "./reports/sarif";
import { scanToPdf } from "./reports/pdf";
import { buildInventory } from "./assets";
import { buildCompliance } from "../lib/compliance";
import { reportError } from "./monitoring";
import { openApiSpec } from "./openapi";
import {
  consumeRequest,
  generateToken,
  publicToken,
  rateLimitPerMinute,
  tokenDenial,
  type StoredApiToken,
  type TokenScope,
} from "./tokens";
import { aiEnabled, explainFinding, summarizeScan } from "./ai";
import {
  configuredChannels,
  deliver,
  testPayload,
  validateDiscordUrl,
  validateSlackUrl,
  validateWebhookUrl,
} from "./alerts";
import {
  allowedIntervals,
  createMonitor,
  launchMonitorRun,
  publicMonitor,
  runDueMonitors,
  updateMonitor,
  type MonitorInput,
} from "./monitors";
import {
  computeRiskScore,
  countFindingsBySeverity,
  synthesizeAttackVectors,
} from "./scanner/synthesis";
import type { AppSettings, Scan, ScanAgent } from "./types";
import { parseTargets } from "../lib/detect";
import { scanToCsv, scanToJson, scanToMarkdown } from "../lib/export";
import { AGENTS } from "../lib/agents";

const startTime = Date.now();

const BASE_HEADERS: Record<string, string> = {
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
};

function json(data: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...BASE_HEADERS, ...headers },
  });
}

function text(body: string, contentType: string, headers: Record<string, string> = {}): Response {
  return new Response(body, {
    status: 200,
    headers: { "Content-Type": contentType, ...BASE_HEADERS, ...headers },
  });
}

async function readJson<T>(request: Request): Promise<T> {
  try {
    return (await request.json()) as T;
  } catch {
    throw new ApiError(400, "Invalid JSON body", "bad_request");
  }
}

/**
 * AI calls in the public demo, so a public URL can't drain the operator's LLM
 * quota: each user gets `maxAiPerWindow` calls per window, and all users
 * together get `maxAiGlobalPerWindow` (guest accounts are free to create).
 * A window starts at the first call after the previous one ended. Counters
 * live in the shared cache; a lost increment under heavy concurrency only lets
 * one or two extra calls through.
 */
interface AiWindow {
  count: number;
  resetAt: number;
}

async function consumeAiQuota(userId: string): Promise<void> {
  if (!aiEnabled()) throw new ApiError(503, "AI analysis isn't configured on this server", "ai_disabled");
  if (!serverConfig.publicMode) return;
  const store = getStore();
  const { maxAiPerWindow, maxAiGlobalPerWindow, aiWindowHours } = serverConfig.limits;
  const windowMs = aiWindowHours * 3_600_000;
  const now = Date.now();

  const read = async (key: string): Promise<AiWindow> => {
    const w = await store.getCache<AiWindow>(key);
    return w && typeof w.count === "number" && w.resetAt > now ? w : { count: 0, resetAt: now + windowMs };
  };
  const userKey = `ai-window:${userId}`;
  const globalKey = "ai-window:__global__";
  const [mine, all] = await Promise.all([read(userKey), read(globalKey)]);

  const refuse = (w: AiWindow, message: string): never => {
    const retryAfter = Math.max(1, Math.ceil((w.resetAt - now) / 1000));
    throw new RateLimitedError(retryAfter, `${message} Try again in ${formatWait(retryAfter)}.`);
  };
  if (mine.count >= maxAiPerWindow)
    refuse(mine, `AI limit reached: ${maxAiPerWindow} uses every ${aiWindowHours} hours in the public demo.`);
  if (all.count >= maxAiGlobalPerWindow) refuse(all, "The demo's shared AI allowance is used up for now.");

  await Promise.all([
    store.setCache(userKey, { count: mine.count + 1, resetAt: mine.resetAt }, mine.resetAt - now),
    store.setCache(globalKey, { count: all.count + 1, resetAt: all.resetAt }, all.resetAt - now),
  ]);
}

function formatWait(seconds: number): string {
  const h = Math.floor(seconds / 3600);
  const m = Math.ceil((seconds % 3600) / 60);
  if (h === 0) return `${Math.max(1, m)} min`;
  return m === 0 || m === 60 ? `${m === 60 ? h + 1 : h} h` : `${h} h ${m} min`;
}

function publicScan(s: StoredScan): Scan {
  const { userId: _u, leaseOwner: _o, leaseUntil: _l, ...rest } = s;
  return rest;
}

const MASK = "••••";

/** Anyone holding a Slack or Discord webhook URL can post to that channel: keep only a hint. */
function maskUrl(url: string | undefined): string {
  if (!url) return "";
  const u = url.replace(/^(https:\/\/[^/]+\/[^/]+\/[^/]+\/).*$/, "$1");
  return `${u}${MASK}${url.slice(-4)}`;
}

/** Mask secrets before they leave the server. */
function maskSettings(s: AppSettings): AppSettings {
  const key = s.cveApiKey;
  return {
    ...s,
    cveApiKey: key ? `${MASK}${key.slice(-4)}` : "",
    slackWebhookUrl: maskUrl(s.slackWebhookUrl),
    discordWebhookUrl: maskUrl(s.discordWebhookUrl),
    webhookSecret: s.webhookSecret ? "set" : "",
  };
}

/** A masked value echoed back means "unchanged". */
const isMasked = (v: string) => v.includes(MASK);

function cleanSettingsInput(body: Partial<AppSettings>): Partial<AppSettings> {
  const out: Partial<AppSettings> = {};
  const str = (v: unknown, max = 200) => (typeof v === "string" ? v.slice(0, max) : undefined);
  const bool = (v: unknown) => (typeof v === "boolean" ? v : undefined);
  if (typeof body.cveApiKey === "string" && !isMasked(body.cveApiKey))
    out.cveApiKey = body.cveApiKey.slice(0, 200);
  for (const k of [
    "notifyEmailTo",
    "defaultProfile",
    "retentionDays",
    "operatorName",
    "clientName",
    "engagementName",
  ] as const) {
    const v = str(body[k]);
    if (v !== undefined) out[k] = v;
  }
  for (const k of ["notifyInApp", "notifyEmail"] as const) {
    const v = bool(body[k]);
    if (v !== undefined) out[k] = v;
  }
  // The nmap backend receives scan requests from the server: local operators only.
  if (!serverConfig.publicMode) {
    const n = str(body.nmapBackendUrl, 500);
    if (n !== undefined) out.nmapBackendUrl = n;
  }
  // Alert URLs are validated here and delivered through the egress guard (see alerts.ts).
  const urls = [
    ["slackWebhookUrl", validateSlackUrl],
    ["discordWebhookUrl", validateDiscordUrl],
    ["webhookUrl", validateWebhookUrl],
  ] as const;
  for (const [k, validate] of urls) {
    const v = str(body[k], 500)?.trim();
    if (v === undefined || isMasked(v)) continue;
    const problem = validate(v);
    if (problem) throw new ApiError(400, problem, "invalid_url");
    out[k] = v;
  }
  return out;
}

const newWebhookSecret = () => `whsec_${randomBytes(24).toString("base64url")}`;

/** Accept the scheduler's credentials: CRON_SECRET (Vercel Cron, pg_cron) or the worker secret. */
function isSchedulerRequest(request: Request): boolean {
  const auth = request.headers.get("authorization") ?? "";
  const bearer = auth.toLowerCase().startsWith("bearer ") ? auth.slice(7).trim() : "";
  const cron = serverConfig.cronSecret;
  if (cron && bearer && safeEqual(bearer, cron)) return true;
  const worker = request.headers.get("x-flibo-worker") ?? "";
  return !!worker && safeEqual(worker, serverConfig.workerSecret);
}

function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

class RateLimitedError extends ApiError {
  constructor(
    public retryAfter: number,
    message = `Too many requests for this API token (limit ${rateLimitPerMinute()} per minute)`,
  ) {
    super(429, message, "rate_limited");
  }
}

/** Token requests: endpoint allowlist, scope, and per-token rate limit. */
function checkTokenAccess(user: AuthUser, method: string, pathname: string): void {
  if (user.via !== "token") return;
  const denied = tokenDenial(method, pathname, user.scopes ?? []);
  if (denied) throw new ApiError(403, denied, "token_forbidden");
  const wait = consumeRequest(user.tokenId!);
  if (wait !== null) throw new RateLimitedError(wait);
}

const TOKEN_EXPIRY_DAYS = [7, 30, 90, 365];

async function createApiToken(user: AuthUser, body: { name?: unknown; scopes?: unknown; expiresInDays?: unknown }) {
  const store = getStore();
  const name = String(body.name ?? "").trim().slice(0, 60);
  if (!name) throw new ApiError(400, "Give the token a name, e.g. \"CI pipeline\"", "invalid_request");
  const scopes: TokenScope[] = Array.isArray(body.scopes) && body.scopes.includes("write") ? ["read", "write"] : ["read"];
  // Public deployments: tokens must expire. Locally, "never" is allowed.
  const days = body.expiresInDays === null || body.expiresInDays === undefined ? null : Number(body.expiresInDays);
  if (days === null ? serverConfig.publicMode : !TOKEN_EXPIRY_DAYS.includes(days))
    throw new ApiError(
      400,
      `Choose an expiry of ${TOKEN_EXPIRY_DAYS.join(", ")} days${serverConfig.publicMode ? "" : ", or never"}`,
      "invalid_request",
    );
  const existing = await store.listTokens(user.id);
  const max = serverConfig.limits.maxTokensPerUser;
  if (existing.length >= max) throw new ApiError(400, `You can have up to ${max} API tokens`, "too_many_tokens");

  const now = Date.now();
  const { token, prefix, hash } = generateToken();
  const stored: StoredApiToken = {
    id: `tok-${now.toString(36)}-${randomBytes(3).toString("hex")}`,
    userId: user.id,
    name,
    prefix,
    hash,
    scopes,
    createdAt: now,
    expiresAt: days === null ? null : now + days * 86_400_000,
  };
  await store.insertToken(stored);
  return { ...publicToken(stored), token };
}

async function ownedScan(user: AuthUser, id: string): Promise<StoredScan> {
  const scan = await getStore().getScan(id);
  // Same response for "missing" and "not yours" — don't leak existence.
  if (!scan || scan.userId !== user.id) throw new ApiError(404, "Scan not found", "not_found");
  return scan;
}

export async function handleApiRequest(request: Request): Promise<Response> {
  try {
    return await route(request);
  } catch (err) {
    if (err instanceof RateLimitedError)
      return json({ error: err.message, code: err.code }, 429, { "Retry-After": String(err.retryAfter) });
    if (err instanceof ApiError) return json({ error: err.message, code: err.code }, err.status);
    console.error("[api] unhandled error:", err);
    reportError(err, {
      url: request.url,
      method: request.method,
      tags: { source: "api", route: routeLabel(new URL(request.url).pathname) },
    });
    return json({ error: "Internal server error", code: "internal" }, 500);
  }
}

/** Path with ids replaced, so Sentry groups "/api/scans/abc/export" and "/api/scans/def/export" together. */
export function routeLabel(pathname: string): string {
  return pathname
    .split("/")
    .map((seg, i, all) => {
      const parent = all[i - 1];
      if (i >= 3 && ["scans", "monitors", "tokens", "domains", "findings", "agents"].includes(parent ?? "")) return ":id";
      return seg;
    })
    .join("/");
}

async function route(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const { pathname } = url;
  const method = request.method.toUpperCase();
  const origin = url.origin;
  const store = getStore();

  if (method === "OPTIONS") return new Response(null, { status: 204 });

  // ---------- public, unauthenticated ----------

  if (pathname === "/api/health" && method === "GET") {
    return json({
      status: "ok",
      mode: serverMode(),
      store: store.kind,
      uptime: Math.round((Date.now() - startTime) / 1000),
      activeScans: await store.countRunning().catch(() => -1),
    });
  }

  if (pathname === "/api/config" && method === "GET") {
    return json({
      mode: serverMode(),
      demoTargets: serverConfig.publicMode ? serverConfig.demoTargets : [],
      limits: serverConfig.publicMode ? serverConfig.limits : null,
      verifyRecordPrefix: VERIFY_RECORD_PREFIX,
      agents: AGENTS,
      ai: aiEnabled(),
      monitorIntervals: allowedIntervals(),
    });
  }

  if (pathname === "/api/openapi.json" && method === "GET") {
    return json(openApiSpec(origin), 200, { "Cache-Control": "public, max-age=300" });
  }

  if (pathname === "/api/targets/parse" && method === "POST") {
    const body = await readJson<{ text?: string }>(request);
    return json({ targets: parseTargets(String(body.text ?? "").slice(0, 20_000)) });
  }

  // Internal step-chaining endpoint (called by the worker itself).
  const stepMatch = pathname.match(/^\/api\/internal\/scans\/([^/]+)\/step$/);
  if (stepMatch && method === "POST") {
    const secret = request.headers.get("x-flibo-worker") ?? "";
    if (!safeEqual(secret, serverConfig.workerSecret))
      throw new ApiError(403, "Forbidden", "forbidden");
    background(runScanStep(decodeURIComponent(stepMatch[1] ?? ""), origin));
    return json({ accepted: true }, 202);
  }

  // Scheduler tick: launch every due monitor. GET for Vercel Cron, POST for pg_net and others.
  if (pathname === "/api/internal/cron" && (method === "GET" || method === "POST")) {
    if (!isSchedulerRequest(request)) throw new ApiError(401, "Unauthorized", "unauthorized");
    return json(await runDueMonitors(origin));
  }

  // ---------- authenticated ----------

  const user = await requireUser(request);
  checkTokenAccess(user, method, pathname);

  if (pathname === "/api/me" && method === "GET") {
    return json({
      id: user.id,
      isAnonymous: user.isAnonymous,
      email: user.email ?? null,
      mode: serverMode(),
      auth: user.via ?? "session",
      ...(user.via === "token" ? { scopes: user.scopes } : {}),
    });
  }

  // ---------- API tokens (browser session only: tokens can't manage tokens) ----------

  if (pathname === "/api/tokens") {
    if (method === "GET") return json((await store.listTokens(user.id)).map(publicToken));
    if (method === "POST") return json(await createApiToken(user, await readJson(request)), 201);
  }
  const tokenMatch = pathname.match(/^\/api\/tokens\/([^/]+)$/);
  if (tokenMatch && method === "DELETE") {
    const removed = await store.deleteToken(user.id, decodeURIComponent(tokenMatch[1] ?? ""));
    if (!removed) throw new ApiError(404, "Token not found", "not_found");
    forgetToken(removed.hash);
    return json({ success: true });
  }

  if (pathname === "/api/settings") {
    if (method === "GET") return json(maskSettings(await store.getSettings(user.id)));
    if (method === "PUT" || method === "PATCH") {
      const body = await readJson<Partial<AppSettings>>(request);
      const clean = cleanSettingsInput(body);
      // A generic webhook gets a signing secret the first time one is configured.
      if (clean.webhookUrl && !(await store.getSettings(user.id)).webhookSecret)
        clean.webhookSecret = newWebhookSecret();
      return json(maskSettings(await store.updateSettings(user.id, clean)));
    }
  }

  // ---------- alerts ----------

  // Rotate the generic webhook's signing secret. The only time it is shown in full.
  if (pathname === "/api/alerts/secret" && method === "POST") {
    const secret = newWebhookSecret();
    await store.updateSettings(user.id, { webhookSecret: secret });
    return json({ webhookSecret: secret });
  }

  if (pathname === "/api/alerts/test" && method === "POST") {
    const settings = await store.getSettings(user.id);
    if (!configuredChannels(settings).length)
      throw new ApiError(400, "Add a Slack, Discord or webhook URL first", "no_channels");
    // Shares the AI counter's shape: a small per-day cap so the button can't be used to spam.
    if (serverConfig.publicMode) {
      const key = `alert-test:${user.id}:${new Date().toISOString().slice(0, 10)}`;
      const used = (await store.getCache<number>(key)) ?? 0;
      if (used >= 20) throw new ApiError(429, "Daily test-alert limit reached", "rate_limited");
      await store.setCache(key, used + 1, 26 * 3_600_000);
    }
    return json(await deliver(settings, testPayload(serverConfig.publicUrl ?? origin)));
  }

  // ---------- asset inventory ----------

  if (pathname === "/api/assets" && method === "GET") {
    // Built from the most recent scans; finished ones only.
    return json(buildInventory(await store.listScans(user.id, { limit: 200 })));
  }

  // ---------- compliance ----------

  if (pathname === "/api/compliance" && method === "GET") {
    // Latest finished scan of each host, mapped to framework controls.
    return json(buildCompliance(await store.listScans(user.id, { limit: 200 })));
  }

  // ---------- monitors ----------

  if (pathname === "/api/monitors") {
    if (method === "GET") return json((await store.listMonitors(user.id)).map(publicMonitor));
    if (method === "POST") {
      const body = await readJson<MonitorInput>(request);
      return json(publicMonitor(await createMonitor(user.id, body)), 201);
    }
  }

  const monitorMatch = pathname.match(/^\/api\/monitors\/([^/]+)(\/run)?$/);
  if (monitorMatch) {
    const monitor = await store.getMonitor(decodeURIComponent(monitorMatch[1] ?? ""));
    if (!monitor || monitor.userId !== user.id) throw new ApiError(404, "Monitor not found", "not_found");
    if (monitorMatch[2] && method === "POST") {
      const scans = await launchMonitorRun(monitor, origin);
      return json({ scanIds: scans.map((s) => s.id) }, 201);
    }
    if (!monitorMatch[2] && method === "PATCH") {
      const body = await readJson<MonitorInput>(request);
      return json(publicMonitor(await updateMonitor(monitor, body)));
    }
    if (!monitorMatch[2] && method === "DELETE") {
      await store.deleteMonitor(monitor.id);
      return json({ success: true });
    }
  }

  if (pathname === "/api/targets/history" && method === "GET") {
    const scans = await store.listScans(user.id, { limit: 50 });
    return json(
      Array.from(new Set(scans.flatMap((s) => (s.targets?.length ? s.targets : [s.target])))).slice(
        0,
        30,
      ),
    );
  }

  if (pathname === "/api/retention/cleanup" && method === "POST") {
    const settings = await store.getSettings(user.id);
    const days = parseInt(settings.retentionDays, 10);
    if (!Number.isFinite(days) || days <= 0) return json({ prunedCount: 0 });
    return json({
      prunedCount: await store.deleteScansBefore(user.id, Date.now() - days * 86_400_000),
    });
  }

  // ---------- verified domains ----------

  if (pathname === "/api/domains") {
    if (method === "GET") {
      const domains = await store.listDomains(user.id);
      return json(domains.map((d) => ({ ...d, recordName: verificationRecordName(d.domain) })));
    }
    if (method === "POST") {
      const body = await readJson<{ domain?: string }>(request);
      const domain = normalizeHost(String(body.domain ?? ""));
      if (!isValidDomain(domain))
        throw new ApiError(400, "Enter a valid domain, e.g. example.com", "invalid_domain");
      if (serverConfig.demoTargets.includes(domain))
        throw new ApiError(400, "Demo targets don't need verification", "invalid_domain");
      const existing = await store.listDomains(user.id);
      if (existing.length >= 10 && !existing.some((d) => d.domain === domain)) {
        throw new ApiError(400, "You can register up to 10 domains", "too_many_domains");
      }
      const d = await store.upsertDomain(user.id, domain, newVerificationToken());
      return json({ ...d, recordName: verificationRecordName(d.domain) }, 201);
    }
  }

  const domainMatch = pathname.match(/^\/api\/domains\/([^/]+)(\/verify)?$/);
  if (domainMatch) {
    const domain = normalizeHost(decodeURIComponent(domainMatch[1] ?? ""));
    const d = (await store.listDomains(user.id)).find((x) => x.domain === domain);
    if (!d) throw new ApiError(404, "Domain not found", "not_found");
    if (domainMatch[2] && method === "POST") {
      const ok = await checkDomainTxt(d.domain, d.token);
      if (!ok) {
        throw new ApiError(
          422,
          `TXT record not found yet at ${verificationRecordName(d.domain)} — DNS changes can take a few minutes`,
          "verification_failed",
        );
      }
      await store.markDomainVerified(user.id, d.domain);
      return json({ ...d, verifiedAt: Date.now(), recordName: verificationRecordName(d.domain) });
    }
    if (!domainMatch[2] && method === "DELETE") {
      await store.deleteDomain(user.id, d.domain);
      return json({ success: true });
    }
  }

  // ---------- scans ----------

  if (pathname === "/api/scans") {
    if (method === "GET") {
      const num = (k: string) => {
        const v = url.searchParams.get(k);
        const n = v ? parseInt(v, 10) : NaN;
        return Number.isFinite(n) && n >= 0 ? n : undefined;
      };
      // Self-healing for multi-target launches whose hand-off was lost, and a
      // fallback scheduler: the user's own due monitors run when they visit.
      background(
        runDueMonitors(origin, { userId: user.id, limit: 5 }).then(() => promoteQueued(user.id, origin)),
      );
      return json(
        await store.listScans(user.id, {
          search: url.searchParams.get("search") ?? undefined,
          status: url.searchParams.get("status") ?? undefined,
          limit: num("limit"),
          offset: num("offset"),
        }),
      );
    }

    if (method === "POST") {
      const body = await readJson<Partial<Scan>>(request);
      const scans = await createScans(
        user.id,
        {
          targets: body.targets?.length ? body.targets : [body.target ?? ""],
          config: body.config,
          name: body.name,
          tags: body.tags,
        },
        { queued: false },
      );
      const first = scans[0]!;
      background(runScanStep(first.id, origin));
      return json(publicScan(first), 201);
    }
  }

  const scanMatch = pathname.match(/^\/api\/scans\/([^/]+)(.*)$/);
  if (scanMatch) {
    const scanId = decodeURIComponent(scanMatch[1] ?? "");
    const sub = scanMatch[2] ?? "";
    const scan = await ownedScan(user, scanId);

    // Incremental event feed (polled by the client while a scan runs).
    if (sub === "/events" && method === "GET") {
      const after = parseInt(url.searchParams.get("after") ?? "0", 10) || 0;
      const events = await store.listEvents(scanId, after);
      kickIfStalled(scan, origin);
      if (scan.status === "queued") background(promoteQueued(user.id, origin));
      return json({
        events,
        status: scan.status,
        paused: !!scan.paused,
        cursor: events.length ? events[events.length - 1]!.seq : after,
      });
    }

    if (sub === "/cancel" && method === "POST") {
      // ?group=1 also cancels the launch's hosts that haven't started yet.
      if (url.searchParams.get("group") === "1" && scan.groupId) {
        const queued = await store.listScans(user.id, { status: "queued", limit: 500 });
        for (const q of queued.filter((s) => s.groupId === scan.groupId && s.id !== scanId)) {
          await store.patchScan(
            q.id,
            { status: "cancelled", finishedAt: Date.now() },
            { onlyIfStatus: "queued" },
          );
        }
      }
      if (scan.status === "queued") {
        await store.patchScan(
          scanId,
          { status: "cancelled", finishedAt: Date.now() },
          { onlyIfStatus: "queued" },
        );
        await store.appendEvents(scanId, [
          { type: "status", data: { status: "cancelled", paused: false }, at: Date.now() },
        ]);
      }
      if (scan.status === "running") {
        await store.patchScan(
          scanId,
          {
            status: "cancelled",
            paused: false,
            finishedAt: Date.now(),
            agents: scan.agents.map((a) =>
              a.status === "running" || a.status === "queued"
                ? { ...a, status: "failed", error: "Cancelled by operator" }
                : a,
            ),
          },
          { onlyIfStatus: "running" },
        );
        await store.appendEvents(scanId, [
          { type: "status", data: { status: "cancelled", paused: false }, at: Date.now() },
        ]);
        background(promoteQueued(user.id, origin));
      }
      return json(publicScan((await store.getScan(scanId)) ?? scan));
    }

    if ((sub === "/pause" || sub === "/resume") && method === "POST") {
      const paused = sub === "/pause";
      if (scan.status !== "running")
        throw new ApiError(409, "Only running scans can be paused or resumed", "conflict");
      await store.patchScan(scanId, { paused });
      await store.appendEvents(scanId, [
        { type: "status", data: { status: "running", paused }, at: Date.now() },
      ]);
      if (!paused) scheduleStep(scanId, origin);
      return json({ paused });
    }

    const retryMatch = sub.match(/^\/agents\/([^/]+)\/retry$/);
    if (retryMatch && method === "POST") {
      const agentId = decodeURIComponent(retryMatch[1] ?? "");
      if (scan.status === "running" || scan.status === "queued")
        throw new ApiError(409, "Wait for the scan to finish before retrying an agent", "conflict");
      if (!scan.agents.some((a) => a.id === agentId))
        throw new ApiError(404, "Agent not found", "not_found");
      await assertWithinLimits(user.id);
      const stamp = `[${new Date().toTimeString().slice(0, 8)}] Operator requested retry — agent queued`;
      const updated = await store.patchScan(scanId, {
        status: "running",
        paused: false,
        finishedAt: undefined,
        agents: scan.agents.map((a) =>
          a.id === agentId
            ? { ...a, status: "queued", progress: 0, error: undefined, logs: [...a.logs, stamp] }
            : a,
        ),
      });
      background(runScanStep(scanId, origin));
      return json(updated);
    }

    // AI analyst: executive summary + fix plan for the whole scan.
    if (sub === "/ai/summary" && method === "POST") {
      if (scan.status === "running" || scan.status === "queued")
        throw new ApiError(409, "Wait for the scan to finish before summarizing it", "conflict");
      await consumeAiQuota(user.id);
      const ai = await summarizeScan(scan);
      const updated = await store.patchScan(scanId, { ai });
      return json(publicScan({ ...scan, ...(updated ?? { ai }) }));
    }

    // AI analyst: plain-language explanation and fix for one finding (cached on the finding).
    const explainMatch = sub.match(/^\/findings\/(.+)\/explain$/);
    if (explainMatch && method === "POST") {
      const findingId = decodeURIComponent(explainMatch[1] ?? "");
      const finding = scan.findings.find((f) => f.id === findingId);
      if (!finding) throw new ApiError(404, "Finding not found", "not_found");
      if (finding.explanation) return json(finding.explanation);
      if (scan.status === "running" || scan.status === "queued")
        throw new ApiError(409, "Wait for the scan to finish", "conflict");
      await consumeAiQuota(user.id);
      const exp = { ...(await explainFinding(scan, finding)), at: Date.now() };
      const fresh = (await store.getScan(scanId)) ?? scan;
      await store.patchScan(
        scanId,
        { findings: fresh.findings.map((f) => (f.id === findingId ? { ...f, explanation: exp } : f)) },
        { onlyIfStatus: fresh.status },
      );
      return json(exp);
    }

    // Triage: status, note and the "investigate" flag of one finding.
    const findingMatch = sub.match(/^\/findings\/([^/]+)$/);
    if (findingMatch && method === "PATCH") {
      if (scan.status === "running" || scan.status === "queued")
        throw new ApiError(409, "Triage findings once the scan has finished", "conflict");
      const findingId = decodeURIComponent(findingMatch[1] ?? "");
      if (!scan.findings.some((f) => f.id === findingId))
        throw new ApiError(404, "Finding not found", "not_found");
      const body = await readJson<{ triageStatus?: string; triageNote?: string; investigate?: boolean }>(request);
      const statuses = ["new", "confirmed", "false_positive", "remediated"] as const;
      if (body.triageStatus !== undefined && !statuses.includes(body.triageStatus as never))
        throw new ApiError(400, "Unknown triage status", "invalid_request");

      const findings = scan.findings.map((f) => {
        if (f.id !== findingId) return f;
        const next = { ...f };
        if (body.triageStatus !== undefined) {
          next.triageStatus = body.triageStatus as (typeof statuses)[number];
          next.triagedAt = Date.now();
        }
        if (typeof body.triageNote === "string") next.triageNote = body.triageNote.slice(0, 2000);
        if (typeof body.investigate === "boolean") {
          next.tags = body.investigate
            ? [...new Set([...f.tags, "investigate"])]
            : f.tags.filter((t) => t !== "investigate");
        }
        return next;
      });
      // Conditional on the status we read, so a retry started meanwhile isn't clobbered.
      const updated = await store.patchScan(scanId, { findings }, { onlyIfStatus: scan.status });
      if (!updated) throw new ApiError(409, "The scan changed; reload and try again", "conflict");
      return json(publicScan({ ...scan, ...updated }));
    }

    if (sub === "/compliance" && method === "GET") {
      if (scan.status !== "complete" && scan.status !== "partial")
        throw new ApiError(409, "Compliance mapping is available once the scan finishes", "conflict");
      return json(buildCompliance([scan]));
    }

    if (sub === "/export" && method === "GET") {
      const format = url.searchParams.get("format") || "json";
      const pub = publicScan(scan);
      const safeId = scan.id.replace(/[^a-zA-Z0-9_-]/g, "");
      if (format === "csv") {
        return text(scanToCsv(pub), "text/csv; charset=utf-8", {
          "Content-Disposition": `attachment; filename="${safeId}.csv"`,
        });
      }
      if (format === "sarif") {
        return text(scanToSarif(pub), "application/sarif+json; charset=utf-8", {
          "Content-Disposition": `attachment; filename="${safeId}.sarif"`,
        });
      }
      if (format === "pdf") {
        if (scan.status === "running" || scan.status === "queued")
          throw new ApiError(409, "Wait for the scan to finish before generating a report", "conflict");
        const bytes = await scanToPdf(pub, { settings: await store.getSettings(user.id) });
        return new Response(bytes as unknown as BodyInit, {
          status: 200,
          headers: {
            "Content-Type": "application/pdf",
            "Content-Disposition": `attachment; filename="${safeId}.pdf"`,
            ...BASE_HEADERS,
          },
        });
      }
      if (format === "markdown" || format === "md") {
        return text(scanToMarkdown(pub), "text/markdown; charset=utf-8", {
          "Content-Disposition": `attachment; filename="${safeId}.md"`,
        });
      }
      return text(scanToJson(pub), "application/json; charset=utf-8", {
        "Content-Disposition": `attachment; filename="${safeId}.json"`,
      });
    }

    if (sub === "" && method === "GET") {
      kickIfStalled(scan, origin);
      return json({
        ...publicScan(scan),
        synthesis: {
          counts: countFindingsBySeverity(scan.findings),
          riskScore: computeRiskScore(scan.findings),
          vectors: synthesizeAttackVectors(scan.findings),
        },
      });
    }

    if (sub === "" && method === "PATCH") {
      const body = await readJson<Partial<Scan>>(request);
      const updated = await store.patchScan(scanId, {
        ...(typeof body.name === "string"
          ? { name: body.name.trim().slice(0, 120) || scan.name }
          : {}),
        ...(typeof body.pinned === "boolean" ? { pinned: body.pinned } : {}),
        ...(Array.isArray(body.tags)
          ? { tags: body.tags.map((t) => String(t).slice(0, 40)).slice(0, 10) }
          : {}),
      });
      return json(updated);
    }

    if (sub === "" && method === "DELETE") {
      await store.deleteScan(scanId);
      return json({ success: true });
    }
  }

  return json({ error: "Not found", code: "not_found" }, 404);
}

/**
 * Node HTTP adapter for the Vite dev server middleware.
 */
export function handleNodeApi(req: IncomingMessage, res: ServerResponse): void {
  const host = req.headers.host || "localhost:3000";
  const url = `http://${host}${req.url}`;
  const hasBody = ["POST", "PUT", "PATCH"].includes((req.method || "").toUpperCase());

  const execute = async (body?: string) => {
    try {
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (v === undefined) continue;
        if (Array.isArray(v)) v.forEach((val) => headers.append(k, val));
        else headers.set(k, v);
      }
      const init: RequestInit = { method: req.method || "GET", headers };
      if (hasBody && body) init.body = body;
      const webResponse = await handleApiRequest(new Request(url, init));

      res.statusCode = webResponse.status;
      webResponse.headers.forEach((val, key) => res.setHeader(key, val));
      if (webResponse.body) {
        const reader = webResponse.body.getReader();
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          res.write(value);
        }
      }
      res.end();
    } catch (err) {
      console.error("[API Adapter Error]", err);
      if (!res.headersSent) {
        res.statusCode = 500;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "Internal server error" }));
      }
    }
  };

  if (hasBody) {
    let data = "";
    req.on("data", (chunk) => {
      data += chunk;
      if (data.length > 1_000_000) req.destroy();
    });
    req.on("end", () => void execute(data));
  } else {
    void execute();
  }
}

/** Test hook for the AI quota. */
export const consumeAiQuotaForTest = consumeAiQuota;
/** Test hook for token creation rules. */
export const createApiTokenForTest = (userId: string, body: Parameters<typeof createApiToken>[1]) =>
  createApiToken({ id: userId, isAnonymous: false, via: "session" }, body);
