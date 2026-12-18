import { randomBytes } from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";
import { serverConfig } from "./config";
import { ApiError } from "./auth";
import { BlockedAddressError, resolvePublic } from "./net";
import { getStore } from "./store";
import { isPortPreset, parsePortList } from "./scanner/ports";
import { AGENTS } from "../lib/agents";
import type { ScanConfig } from "./types";

/**
 * Authorization rules for what a user may scan.
 *
 * Local mode: anything (you are scanning from your own machine).
 * Public mode: a hostname that is either on the demo allow-list (hosts whose
 * owners invite scanning) or under a domain the user has proven they control
 * via a DNS TXT record. Raw IPs, CIDR ranges and anything resolving to a
 * non-public address are refused.
 */

const HOSTNAME_RE = /^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$/;

export const VERIFY_RECORD_PREFIX = "_flibo-challenge";

/** Extract a lowercase hostname from a domain, URL or host:port string. */
export function normalizeHost(target: string): string {
  let t = target.trim().toLowerCase();
  if (/^[a-z][a-z0-9+.-]*:\/\//.test(t)) {
    try {
      t = new URL(t).hostname;
    } catch {
      // fall through to manual cleanup
    }
  }
  t = t.split("/")[0] ?? t;
  if (!t.startsWith("[") && (t.match(/:/g)?.length ?? 0) === 1) t = t.split(":")[0] ?? t;
  return t.replace(/^\[|\]$/g, "").replace(/\.$/, "");
}

export function isValidDomain(host: string): boolean {
  return HOSTNAME_RE.test(host);
}

function coveredBy(host: string, domain: string): boolean {
  return host === domain || host.endsWith(`.${domain}`);
}

export async function assertTargetAllowed(userId: string, rawTarget: string): Promise<string> {
  const host = normalizeHost(rawTarget);
  if (!host) throw new ApiError(400, "Enter a target to scan", "invalid_target");
  if (!serverConfig.publicMode) return rawTarget.trim();

  if (rawTarget.includes("/") && /\/\d{1,3}$/.test(rawTarget.trim())) {
    throw new ApiError(
      400,
      "CIDR ranges can't be scanned in the public demo",
      "target_not_allowed",
    );
  }
  if (net.isIP(host)) {
    throw new ApiError(
      400,
      "Scan by domain name in the public demo — raw IP addresses aren't allowed",
      "target_not_allowed",
    );
  }
  if (!isValidDomain(host))
    throw new ApiError(400, `"${rawTarget}" isn't a valid domain name`, "invalid_target");

  const demo = serverConfig.demoTargets.some((d) => host === d);
  if (!demo) {
    const domains = await getStore().listDomains(userId);
    const ok = domains.some((d) => d.verifiedAt && coveredBy(host, d.domain));
    if (!ok) {
      throw new ApiError(
        403,
        `You can scan the demo targets, or verify that you own ${host} first (Settings → Verified domains)`,
        "target_not_verified",
      );
    }
  }

  try {
    await resolvePublic(host);
  } catch (err) {
    if (err instanceof BlockedAddressError) {
      throw new ApiError(
        403,
        `${host} resolves to a private or reserved address`,
        "target_not_allowed",
      );
    }
    throw new ApiError(400, `${host} doesn't resolve — check the spelling`, "target_unresolvable");
  }
  return host;
}

/** Clamp a requested scan config to what this deployment allows. */
export function normalizeConfig(input: Partial<ScanConfig> | undefined): ScanConfig {
  const known = new Set(AGENTS.map((a) => a.id));
  const agents = (input?.agents?.length ? input.agents : AGENTS.map((a) => a.id)).filter((id) =>
    known.has(id),
  );
  let intensity: ScanConfig["intensity"] = input?.intensity ?? "standard";
  let ports = input?.ports || "top-1000";
  if (ports === "all-65k") ports = "top-1000"; // retired preset: never scanned 65k ports

  if (serverConfig.publicMode) {
    if (intensity === "deep") intensity = "standard";
    if (!isPortPreset(ports)) {
      const list = parsePortList(ports, intensity);
      if (list.length > serverConfig.limits.maxCustomPorts) {
        throw new ApiError(
          400,
          `The public demo allows up to ${serverConfig.limits.maxCustomPorts} custom ports per scan`,
          "too_many_ports",
        );
      }
    }
  }

  return {
    intensity,
    agents: agents.length ? agents : AGENTS.map((a) => a.id),
    ports,
    stealth: !!input?.stealth,
    scheduled: null,
  };
}

/** Enforce per-user and global concurrency / daily limits. */
/**
 * `count`: how many scans the request would create (multi-target launches create several).
 * `queued`: the scans will wait for a free slot (scheduled monitors), so only the
 * daily quota applies, not the concurrency limits.
 */
export async function assertWithinLimits(
  userId: string,
  count = 1,
  opts: { queued?: boolean } = {},
): Promise<void> {
  if (!serverConfig.publicMode) return;
  const store = getStore();
  const { maxActivePerUser, maxScansPerDay, maxActiveGlobal } = serverConfig.limits;
  const [mine, today, global] = await Promise.all([
    store.countRunning(userId),
    store.countScansSince(userId, Date.now() - 24 * 60 * 60 * 1000),
    store.countRunning(),
  ]);
  if (!opts.queued && mine >= maxActivePerUser) {
    throw new ApiError(
      429,
      `You already have ${mine} scan${mine === 1 ? "" : "s"} running — wait for it to finish`,
      "rate_limited",
    );
  }
  if (today + count > maxScansPerDay) {
    const left = Math.max(0, maxScansPerDay - today);
    throw new ApiError(
      429,
      count > 1 && left > 0
        ? `That launch needs ${count} scans but only ${left} remain today (${maxScansPerDay} per 24h in the public demo)`
        : `Daily limit reached (${maxScansPerDay} scans per 24h in the public demo)`,
      "rate_limited",
    );
  }
  if (!opts.queued && global >= maxActiveGlobal) {
    throw new ApiError(503, "The scan engine is busy right now — try again in a minute", "busy");
  }
}

// ---------- domain ownership verification ----------

export function newVerificationToken(): string {
  return `flibo-verify=${randomBytes(18).toString("base64url")}`;
}

export function verificationRecordName(domain: string): string {
  return `${VERIFY_RECORD_PREFIX}.${domain}`;
}

export async function checkDomainTxt(domain: string, token: string): Promise<boolean> {
  try {
    const records = await dns.resolveTxt(verificationRecordName(domain));
    return records.some((chunks) => chunks.join("").trim() === token);
  } catch {
    return false;
  }
}
