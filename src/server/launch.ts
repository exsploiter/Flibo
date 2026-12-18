import { randomBytes } from "node:crypto";
import { serverConfig } from "./config";
import { ApiError } from "./auth";
import { assertTargetAllowed, assertWithinLimits, normalizeConfig } from "./guard";
import { getStore, type StoredScan } from "./store";
import { expandTargets, MAX_LOCAL_TARGETS } from "./targets";
import { AGENTS } from "../lib/agents";
import type { ScanConfig } from "./types";

export interface LaunchInput {
  targets: string[];
  config?: Partial<ScanConfig> | undefined;
  name?: string | undefined;
  tags?: unknown[] | undefined;
  monitorId?: string | undefined;
}

/**
 * Validate a launch and expand it into the hosts it will scan, without
 * creating anything. Used both when a scan starts and when a monitor is saved,
 * so a monitor can't be created for targets it would never be allowed to scan.
 */
export async function resolveLaunchTargets(userId: string, raw: string[]): Promise<string[]> {
  const maxTargets = serverConfig.publicMode
    ? serverConfig.limits.maxTargetsPerLaunch
    : MAX_LOCAL_TARGETS;
  const hosts = expandTargets(raw.slice(0, 1000), maxTargets);
  if (!hosts.length) throw new ApiError(400, "Enter a target to scan", "invalid_target");
  // Validate every host before creating anything: a launch is all or nothing.
  const targets: string[] = [];
  for (const h of hosts) {
    const t = await assertTargetAllowed(userId, h);
    if (!targets.includes(t)) targets.push(t);
  }
  return targets;
}

/**
 * Create one scan per host. Interactive launches (`queued: false`) start the
 * first host immediately and are refused while the user is at their concurrency
 * limit. Scheduled launches (`queued: true`) only count against the daily quota
 * and wait in "queued" until promoteQueued gives them a slot.
 */
export async function createScans(
  userId: string,
  input: LaunchInput,
  opts: { queued: boolean },
): Promise<StoredScan[]> {
  const store = getStore();
  const targets = await resolveLaunchTargets(userId, input.targets);
  const config = normalizeConfig(input.config);
  await assertWithinLimits(userId, targets.length, { queued: opts.queued });

  const now = Date.now();
  const multi = targets.length > 1;
  const groupId = multi ? `grp-${now.toString(36)}-${randomBytes(3).toString("hex")}` : undefined;
  const baseName = String(input.name ?? "").trim().slice(0, 120);
  const tags = (Array.isArray(input.tags) ? input.tags : [])
    .map((t) => String(t).slice(0, 40))
    .slice(0, 10);

  const scans: StoredScan[] = targets.map((target, i) => {
    const at = now + i; // stable creation order = run order
    return {
      id: `scan-${at.toString(36)}-${randomBytes(4).toString("hex")}`,
      userId,
      name: baseName ? (multi ? `${baseName} — ${target}` : baseName) : `Recon — ${target}`,
      target,
      targets: [target],
      tags,
      config,
      status: i === 0 && !opts.queued ? "running" : "queued",
      paused: false,
      createdAt: at,
      agents: AGENTS.filter((a) => config.agents.includes(a.id)).map((a) => ({
        id: a.id,
        name: a.name,
        status: "queued" as const,
        progress: 0,
        logs: [`[${new Date(at).toTimeString().slice(0, 8)}] Agent ${a.name} registered`],
      })),
      findings: [],
      pinned: false,
      ...(groupId ? { groupId, groupIndex: i, groupSize: targets.length } : {}),
      ...(input.monitorId ? { monitorId: input.monitorId } : {}),
    };
  });

  for (const s of scans) await store.insertScan(s);
  return scans;
}
