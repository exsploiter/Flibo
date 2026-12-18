import { randomBytes } from "node:crypto";
import { serverConfig } from "./config";
import { ApiError } from "./auth";
import { getStore, type StoredMonitor, type StoredScan } from "./store";
import { createScans, resolveLaunchTargets } from "./launch";
import { normalizeConfig } from "./guard";
import { buildAlertPayload, configuredChannels, deliver, isWorthSending } from "./alerts";
import { promoteQueued } from "./worker";
import type { Monitor, MonitorInterval, ScanConfig, Severity } from "./types";

/**
 * Scheduled monitors: recurring scans of fixed targets.
 *
 * Nothing here runs on a timer by itself. Something calls runDueMonitors():
 *  - on Vercel, POST /api/internal/cron (from Supabase pg_cron, Vercel Cron or
 *    any external pinger),
 *  - locally, a one-minute ticker in the dev server,
 *  - and opportunistically, a user's own due monitors whenever they load their
 *    scan list, so a missing scheduler degrades to "runs when you visit".
 *
 * Each due slot is claimed atomically (claimMonitorRun), so overlapping ticks
 * never launch the same run twice. Monitor scans are created "queued" and go
 * through promoteQueued, so they respect the same concurrency limits as
 * anything else.
 */

export const INTERVAL_MS: Record<MonitorInterval, number> = {
  hourly: 3_600_000,
  "6h": 6 * 3_600_000,
  daily: 24 * 3_600_000,
  weekly: 7 * 24 * 3_600_000,
};

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

/** Hourly monitors would exceed the public demo's daily scan quota on their own. */
export function allowedIntervals(): MonitorInterval[] {
  return serverConfig.publicMode ? ["6h", "daily", "weekly"] : ["hourly", "6h", "daily", "weekly"];
}

/** The next slot after `now`, keeping the monitor's original cadence where possible. */
export function nextRunAfter(interval: MonitorInterval, previousSlot: number, now: number): number {
  const step = INTERVAL_MS[interval];
  if (previousSlot > now) return previousSlot;
  // Skip slots missed while no scheduler was running instead of firing them all.
  const missed = Math.floor((now - previousSlot) / step) + 1;
  return previousSlot + missed * step;
}

export interface MonitorInput {
  name?: unknown;
  targets?: unknown;
  config?: Partial<ScanConfig> | undefined;
  interval?: unknown;
  enabled?: unknown;
  alertMinSeverity?: unknown;
  alertOnResolved?: unknown;
}

function cleanInterval(v: unknown): MonitorInterval {
  const allowed = allowedIntervals();
  if (typeof v === "string" && (allowed as string[]).includes(v)) return v as MonitorInterval;
  throw new ApiError(400, `Choose an interval: ${allowed.join(", ")}`, "invalid_request");
}

function cleanSeverity(v: unknown): Severity {
  if (typeof v === "string" && (SEVERITIES as string[]).includes(v)) return v as Severity;
  throw new ApiError(400, "Unknown alert severity", "invalid_request");
}

/** Validate and create a monitor. Targets are checked now, and again at every run. */
export async function createMonitor(userId: string, input: MonitorInput): Promise<StoredMonitor> {
  const store = getStore();
  if (serverConfig.publicMode) {
    const max = serverConfig.limits.maxMonitorsPerUser;
    if ((await store.listMonitors(userId)).length >= max)
      throw new ApiError(400, `You can have up to ${max} monitors in the public demo`, "too_many_monitors");
  }
  const raw = Array.isArray(input.targets) ? input.targets.map(String) : [];
  const targets = await resolveLaunchTargets(userId, raw);
  const interval = cleanInterval(input.interval ?? "daily");
  const now = Date.now();
  const monitor: StoredMonitor = {
    id: `mon-${now.toString(36)}-${randomBytes(4).toString("hex")}`,
    userId,
    name: String(input.name ?? "").trim().slice(0, 120) || `Monitor — ${targets[0]}${targets.length > 1 ? ` +${targets.length - 1}` : ""}`,
    targets,
    config: normalizeConfig(input.config),
    interval,
    enabled: input.enabled === undefined ? true : !!input.enabled,
    alertMinSeverity: input.alertMinSeverity === undefined ? "high" : cleanSeverity(input.alertMinSeverity),
    alertOnResolved: !!input.alertOnResolved,
    // First run on the next scheduler tick, so the user sees a baseline quickly.
    nextRunAt: now,
    createdAt: now,
  };
  await store.insertMonitor(monitor);
  return monitor;
}

export async function updateMonitor(
  monitor: StoredMonitor,
  input: MonitorInput,
): Promise<StoredMonitor> {
  const patch: Parameters<ReturnType<typeof getStore>["patchMonitor"]>[1] = {};
  if (typeof input.name === "string") patch.name = input.name.trim().slice(0, 120) || monitor.name;
  if (Array.isArray(input.targets))
    patch.targets = await resolveLaunchTargets(monitor.userId, input.targets.map(String));
  if (input.config !== undefined) patch.config = normalizeConfig(input.config);
  if (input.interval !== undefined) {
    patch.interval = cleanInterval(input.interval);
    if (patch.interval !== monitor.interval)
      patch.nextRunAt = (monitor.lastRunAt ?? Date.now()) + INTERVAL_MS[patch.interval];
  }
  if (input.alertMinSeverity !== undefined) patch.alertMinSeverity = cleanSeverity(input.alertMinSeverity);
  if (typeof input.alertOnResolved === "boolean") patch.alertOnResolved = input.alertOnResolved;
  if (typeof input.enabled === "boolean") {
    patch.enabled = input.enabled;
    // Re-enabling after a long pause shouldn't fire a stale slot immediately.
    if (input.enabled && !monitor.enabled)
      patch.nextRunAt = Math.max(patch.nextRunAt ?? monitor.nextRunAt, Date.now());
  }
  if (Object.keys(patch).length) patch.lastError = undefined;
  return (await getStore().patchMonitor(monitor.id, patch)) ?? monitor;
}

export function publicMonitor(m: StoredMonitor): Monitor {
  const { userId: _u, ...rest } = m;
  return rest;
}

/** Are the monitor's previous scans still waiting or running? */
async function previousRunActive(m: StoredMonitor): Promise<boolean> {
  if (!m.lastScanIds?.length) return false;
  const store = getStore();
  for (const id of m.lastScanIds) {
    const s = await store.getScan(id);
    if (s && (s.status === "running" || s.status === "queued")) return true;
  }
  return false;
}

/**
 * Launch one run of a monitor now. Returns the created scans. Errors (target
 * no longer verified, daily quota spent...) are recorded on the monitor so the
 * user can see why a run didn't happen.
 */
export async function launchMonitorRun(m: StoredMonitor, origin: string): Promise<StoredScan[]> {
  const store = getStore();
  try {
    const scans = await createScans(
      m.userId,
      { targets: m.targets, config: m.config, name: m.name, tags: ["monitor"], monitorId: m.id },
      { queued: true },
    );
    await store.patchMonitor(m.id, {
      lastRunAt: Date.now(),
      lastScanIds: scans.map((s) => s.id),
      lastError: undefined,
    });
    await promoteQueued(m.userId, origin);
    return scans;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    await store.patchMonitor(m.id, { lastRunAt: Date.now(), lastError: message.slice(0, 300) });
    throw err;
  }
}

export interface TickResult {
  due: number;
  launched: number;
  skipped: number;
  failed: number;
}

/** Run every monitor whose slot is due. Safe to call from several places at once. */
export async function runDueMonitors(
  origin: string,
  opts: { userId?: string; limit?: number } = {},
): Promise<TickResult> {
  const store = getStore();
  const now = Date.now();
  const due = await store.listDueMonitors(now, opts.limit ?? 25, opts.userId);
  const result: TickResult = { due: due.length, launched: 0, skipped: 0, failed: 0 };

  for (const m of due) {
    const next = nextRunAfter(m.interval, m.nextRunAt, now);
    if (!(await store.claimMonitorRun(m.id, m.nextRunAt, next))) continue; // another tick has it
    try {
      // Don't pile up runs behind a slow or stuck one; just wait for the next slot.
      if (await previousRunActive(m)) {
        result.skipped++;
        continue;
      }
      await launchMonitorRun(m, origin);
      result.launched++;
    } catch (err) {
      result.failed++;
      if (!(err instanceof ApiError)) console.error(`[monitors] run of ${m.id} failed:`, err);
    }
  }
  return result;
}

/**
 * Called once a monitor's scan has finished: send an alert if something at or
 * above the monitor's threshold changed. Never throws.
 */
export async function alertForScan(scan: StoredScan, origin: string): Promise<void> {
  if (!scan.monitorId) return;
  const store = getStore();
  try {
    const monitor = await store.getMonitor(scan.monitorId);
    if (!monitor || monitor.userId !== scan.userId) return;
    const settings = await store.getSettings(scan.userId);
    if (!configuredChannels(settings).length) return;

    const payload = buildAlertPayload(scan, monitor, serverConfig.publicUrl ?? origin);
    if (!isWorthSending(payload, monitor.alertOnResolved)) {
      await store.patchScan(scan.id, { alert: { at: Date.now(), sent: [], failed: {}, skipped: true } });
      return;
    }
    const alert = await deliver(settings, payload);
    await store.patchScan(scan.id, { alert });
  } catch (err) {
    console.error(`[monitors] alert for ${scan.id} failed:`, err);
  }
}
