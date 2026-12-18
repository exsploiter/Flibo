import net from "node:net";
import { resolveIPv4, scanFetch } from "../net";
import type { Finding } from "../types";

export interface NetworkOsResult {
  findings: Finding[];
  logs: string[];
}

/**
 * Network ownership: resolves the target and looks up the ASN / hosting
 * organisation of its address, so operators can confirm scope (e.g. that the
 * IP belongs to the client and not to a shared CDN) before deeper probing.
 */
export async function runNetworkOsScan(
  target: string,
  onLog?: (line: string) => void,
  onProgress: (pct: number) => void = () => {},
): Promise<NetworkOsResult> {
  const findings: Finding[] = [];
  const logs: string[] = [];

  function emit(msg: string) {
    logs.push(msg);
    if (onLog) onLog(msg);
  }

  const host = target.replace(/^https?:\/\//i, "").split(/[/:]/)[0] ?? target;
  emit(`[os_network] Resolving ${host} for ASN / routing ownership lookup`);

  let ip = host;
  if (!net.isIP(host)) {
    try {
      const addrs = await resolveIPv4(host);
      ip = addrs[0] ?? "";
    } catch {
      emit(`[os_network] Could not resolve an IPv4 address for ${host} — skipping ASN lookup`);
      return { findings, logs };
    }
  }
  if (!ip) return { findings, logs };

  try {
    onProgress(35);
    const ipRes = await scanFetch(`https://ipapi.co/${ip}/json/`, {
      headers: { "User-Agent": "Flibo-SecOps/2.0" },
      signal: AbortSignal.timeout(4000),
    }).catch(() => null);
    if (ipRes && ipRes.status === 200) {
      const geo = (await ipRes.json().catch(() => null)) as {
        org?: string;
        asn?: string;
        city?: string;
        country_name?: string;
      } | null;
      if (geo && geo.org) {
        emit(
          `[os_network] ${ip} → ASN ${geo.asn || "N/A"} (${geo.org}), ${geo.country_name || "unknown country"}`,
        );
        findings.push({
          id: `net-asn-${ip}-${Date.now()}`,
          agent: "os-network",
          kind: "os",
          severity: "info",
          title: `Network Infrastructure (${geo.org})`,
          detail: `${host} resolves to ${ip}, announced by ${geo.asn || "an unknown ASN"} (${geo.org}). Location: ${geo.city || "Unknown"}, ${geo.country_name || ""}.`,
          tags: ["network", "asn", "routing"],
          confidence: 90,
          evidence: `${ip} → ${geo.asn || "?"} ${geo.org}`,
          note: "Confirm scope boundary against ASN ownership before broad port sweep.",
        });
      }
    } else {
      emit(`[os_network] ASN lookup service unavailable (HTTP ${ipRes?.status ?? "error"})`);
    }
  } catch {
    emit(`[os_network] ASN lookup failed`);
  }

  return { findings, logs };
}
