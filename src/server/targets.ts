import { detectInput } from "../lib/detect";
import { ApiError } from "./auth";

/** Largest CIDR range expanded into individual hosts (a /24 = 254 hosts). */
export const MIN_CIDR_PREFIX = 24;
/** Hard ceiling on hosts per launch in local mode. */
export const MAX_LOCAL_TARGETS = 256;

function ipToInt(ip: string): number {
  return ip.split(".").reduce((n, o) => (n << 8) + parseInt(o, 10), 0) >>> 0;
}

function intToIp(n: number): string {
  return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
}

/** Hosts in a CIDR block, excluding network and broadcast addresses below /31. */
export function expandCidr(cidr: string): string[] {
  const [ip, maskStr] = cidr.split("/");
  const mask = parseInt(maskStr ?? "", 10);
  if (!ip || !Number.isInteger(mask) || mask < 0 || mask > 32) {
    throw new ApiError(400, `"${cidr}" isn't a valid CIDR range`, "invalid_target");
  }
  if (mask < MIN_CIDR_PREFIX) {
    throw new ApiError(
      400,
      `${cidr} has ${2 ** (32 - mask)} addresses. Ranges up to /${MIN_CIDR_PREFIX} (256 addresses) are supported`,
      "too_many_targets",
    );
  }
  const size = 2 ** (32 - mask);
  const base = (ipToInt(ip) & (mask === 0 ? 0 : (~0 << (32 - mask)) >>> 0)) >>> 0;
  const out: string[] = [];
  const [first, last] = size <= 2 ? [0, size - 1] : [1, size - 2];
  for (let i = first; i <= last; i++) out.push(intToIp((base + i) >>> 0));
  return out;
}

/**
 * Turn the user's raw target list into the hosts to scan: trims, expands CIDR
 * ranges, removes duplicates and enforces the per-launch cap. Validation of
 * each host (verified domain, public IP, ...) happens later, per host.
 */
export function expandTargets(raw: string[], maxTargets: number): string[] {
  const out = new Set<string>();
  for (const entry of raw.map((t) => String(t).trim()).filter(Boolean)) {
    const hosts = detectInput(entry) === "cidr" ? expandCidr(entry) : [entry];
    for (const h of hosts) {
      out.add(h);
      if (out.size > maxTargets) {
        throw new ApiError(
          400,
          `Too many targets: up to ${maxTargets} hosts per launch`,
          "too_many_targets",
        );
      }
    }
  }
  return [...out];
}
