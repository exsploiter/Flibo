import net from "node:net";
import type { Finding, Severity } from "../types";
import { egressGuardEnabled, isPublicIp, resolveIPv4 } from "../net";
import { CLOUD_EXTRA_PORTS, TOP_TCP_PORTS } from "./top-ports";

export interface PortScanOptions {
  target: string;
  portsConfig: string;
  intensity: "quick" | "standard" | "deep";
  stealth: boolean;
  onProgress: (pct: number) => void;
  onLog: (line: string) => void;
  shouldStop: () => boolean;
  /** Epoch ms: stop starting new probes after this, so the agent finishes inside its budget. */
  deadline?: number | undefined;
}

export interface DiscoveredPort {
  port: number;
  protocol: "tcp";
  service: string;
  banner?: string;
  latencyMs: number;
  severity: Severity;
}

const KNOWN_SERVICES: Record<number, { service: string; severity: Severity; note?: string }> = {
  21: { service: "ftp", severity: "medium", note: "Cleartext file transfer protocol" },
  22: { service: "ssh", severity: "low", note: "Encrypted remote terminal" },
  23: { service: "telnet", severity: "critical", note: "Unencrypted legacy management protocol" },
  25: { service: "smtp", severity: "medium", note: "Mail transfer agent" },
  53: { service: "domain", severity: "info", note: "DNS resolver / server" },
  80: { service: "http", severity: "info", note: "Standard plaintext web server" },
  110: { service: "pop3", severity: "medium", note: "Cleartext mail retrieval" },
  111: { service: "rpcbind", severity: "medium", note: "Sun RPC portmapper" },
  135: { service: "msrpc", severity: "medium", note: "Microsoft RPC endpoint mapper" },
  139: { service: "netbios-ssn", severity: "medium", note: "NetBIOS Session Service" },
  143: { service: "imap", severity: "medium", note: "Cleartext IMAP mail service" },
  443: { service: "https", severity: "info", note: "Encrypted web server (TLS)" },
  445: { service: "microsoft-ds", severity: "high", note: "SMB file and printer sharing" },
  993: { service: "imaps", severity: "low", note: "Secure IMAP over TLS" },
  995: { service: "pop3s", severity: "low", note: "Secure POP3 over TLS" },
  1433: { service: "ms-sql-s", severity: "high", note: "Microsoft SQL Server database" },
  1521: { service: "oracle", severity: "high", note: "Oracle database listener" },
  2049: { service: "nfs", severity: "high", note: "Network File System export" },
  3000: { service: "dev-web", severity: "low", note: "Development web application" },
  3306: { service: "mysql", severity: "high", note: "MySQL/MariaDB database port" },
  3389: { service: "ms-wbt-server", severity: "high", note: "Microsoft Remote Desktop (RDP)" },
  5000: { service: "upnp/dev", severity: "low", note: "Docker Registry or Dev server" },
  5432: { service: "postgresql", severity: "high", note: "PostgreSQL relational database" },
  5900: { service: "vnc", severity: "high", note: "VNC remote framebuffer session" },
  6379: { service: "redis", severity: "critical", note: "Redis in-memory store (potential unauthenticated RCE)" },
  8000: { service: "http-alt", severity: "info", note: "Alternative HTTP server" },
  8080: { service: "http-proxy", severity: "low", note: "HTTP proxy or alternative web port" },
  8443: { service: "https-alt", severity: "low", note: "Alternative HTTPS web service" },
  8888: { service: "jupyter/http", severity: "medium", note: "Jupyter notebook or HTTP admin" },
  9000: { service: "php-fpm/minio", severity: "medium", note: "PHP-FPM FastCGI or MinIO S3" },
  9200: { service: "elasticsearch", severity: "high", note: "Elasticsearch REST API (unauthenticated data exposure)" },
  11211: { service: "memcached", severity: "high", note: "Memcached distributed cache" },
  27017: { service: "mongodb", severity: "critical", note: "MongoDB NoSQL database port" },
};

export const PORT_PRESETS = ["top-100", "top-1000"] as const;

/** Old preset names that may still be stored on saved scans. */
const LEGACY_PRESETS: Record<string, (typeof PORT_PRESETS)[number]> = {
  "all-65k": "top-1000",
};

export function isPortPreset(config: string): boolean {
  return (PORT_PRESETS as readonly string[]).includes(config) || config in LEGACY_PRESETS;
}

/** Hard cap for custom lists; serverless time budgets make more than this impractical. */
export const MAX_CUSTOM_PORTS = 2000;

/**
 * Resolve a port configuration to the exact list probed.
 *  - "top-100" / "top-1000": Nmap's most frequently open TCP ports, plus a
 *    small set of high-impact cloud service ports (see top-ports.ts).
 *  - anything else: a custom list such as "22,80,8000-8100".
 * Intensity changes timeouts, never which ports are scanned.
 */
export function parsePortList(config: string, _intensity?: "quick" | "standard" | "deep"): number[] {
  const preset = LEGACY_PRESETS[config] ?? config;
  if (preset === "top-100") return [...new Set([...TOP_TCP_PORTS.slice(0, 100), ...CLOUD_EXTRA_PORTS])];
  if (preset === "top-1000") return [...new Set([...TOP_TCP_PORTS, ...CLOUD_EXTRA_PORTS])];

  const list = new Set<number>();
  for (const part of (config || "").split(/[,;\s]+/)) {
    if (!part) continue;
    const range = part.match(/^(\d+)-(\d+)$/);
    if (range) {
      const lo = Math.max(1, Math.min(+range[1]!, +range[2]!));
      const hi = Math.min(65535, Math.max(+range[1]!, +range[2]!));
      for (let p = lo; p <= hi && list.size < MAX_CUSTOM_PORTS; p++) list.add(p);
    } else if (/^\d+$/.test(part)) {
      const p = parseInt(part, 10);
      if (p > 0 && p <= 65535 && list.size < MAX_CUSTOM_PORTS) list.add(p);
    }
  }
  // An empty or unparseable custom list falls back to the default preset.
  return list.size ? [...list] : parsePortList("top-1000");
}

function cleanHost(target: string): string {
  let host = target.trim();
  if (host.startsWith("http://") || host.startsWith("https://")) {
    try {
      const parsed = new URL(host);
      host = parsed.hostname;
    } catch {
      // fallback
    }
  }
  if (host.includes("/")) {
    host = host.split("/")[0] || host;
  }
  return host;
}

function probePort(
  host: string,
  port: number,
  timeoutMs: number
): Promise<{ open: boolean; latencyMs: number; banner?: string }> {
  return new Promise((resolve) => {
    const start = Date.now();
    let banner = "";
    let resolved = false;

    const socket = new net.Socket();
    socket.setTimeout(timeoutMs);

    const finish = (open: boolean) => {
      if (resolved) return;
      resolved = true;
      socket.removeAllListeners();
      socket.destroy();
      if (banner.trim()) {
        resolve({ open, latencyMs: Date.now() - start, banner: banner.trim() });
      } else {
        resolve({ open, latencyMs: Date.now() - start });
      }
    };

    socket.connect(port, host, () => {
      // Connected! Now attempt banner grabbing
      if (port === 80 || port === 8080 || port === 8000) {
        try {
          socket.write("HEAD / HTTP/1.0\r\nHost: " + host + "\r\n\r\n");
        } catch {
          // ignore write error
        }
      } else {
        try {
          socket.write("\r\n");
        } catch {
          // ignore
        }
      }

      // Wait briefly for banner data
      const bannerTimer = setTimeout(() => {
        finish(true);
      }, 400);

      socket.on("data", (data) => {
        clearTimeout(bannerTimer);
        const chunk = data.toString("utf-8", 0, Math.min(data.length, 512));
        banner += chunk;
        finish(true);
      });
    });

    socket.on("timeout", () => finish(false));
    socket.on("error", () => finish(false));
  });
}

export async function runPortScan(options: PortScanOptions): Promise<Finding[]> {
  const host = cleanHost(options.target);
  const ports = parsePortList(options.portsConfig, options.intensity);
  const findings: Finding[] = [];

  options.onLog(`[PortScan] Initiating TCP port probe against ${host} (${ports.length} target ports)`);
  options.onLog(`[PortScan] Intensity: ${options.intensity} · Stealth: ${options.stealth ? "ENABLED" : "DISABLED"}`);

  // Resolve hostname to IP once to eliminate redundant DNS overhead per socket
  let targetIp = host;
  try {
    const addresses = await resolveIPv4(host);
    if (addresses && addresses[0]) {
      targetIp = addresses[0];
      options.onLog(`[PortScan] Resolved ${host} -> ${targetIp}`);
    }
  } catch {
    // Keep raw host if lookup fails (e.g. localhost or IP)
  }

  // Public deployments must never be used to probe loopback, cloud metadata or private networks.
  if (egressGuardEnabled() && !isPublicIp(targetIp)) {
    throw new Error(`Refusing to scan non-public address ${targetIp} (${host})`);
  }

  // Full TCP connect probes from a worker pool: a slow port never holds up the others.
  const concurrency = options.stealth ? 8 : 150;
  const timeoutMs = options.intensity === "quick" ? 700 : options.intensity === "deep" ? 1500 : 1000;
  const stealthDelayMs = options.stealth ? 120 : 0;
  let completed = 0;
  let next = 0;
  let lastPct = 0;
  let stoppedReason: string | null = null;

  options.onProgress(6);

  const record = (port: number, r: { open: boolean; latencyMs: number; banner?: string }) => {
    if (!r.open) return;
    const meta = KNOWN_SERVICES[port] ?? { service: `port-${port}`, severity: "info" as Severity };
    const cleanBanner = r.banner ? r.banner.replace(/[\r\n]+/g, " ").slice(0, 100) : undefined;
    options.onLog(
      `[PortScan] DISCOVERED OPEN: ${port}/tcp (${meta.service}) - ${r.latencyMs}ms${cleanBanner ? ` - [${cleanBanner}]` : ""}`,
    );
    findings.push({
      id: `find-port-${port}`,
      agent: "port-scan",
      kind: "port",
      severity: meta.severity,
      title: `Open Port ${port}/TCP (${meta.service.toUpperCase()})`,
      port,
      protocol: "tcp",
      service: meta.service,
      banner: cleanBanner || `${meta.service} on port ${port}`,
      detail: `Port ${port}/tcp accepted a TCP connection. Response latency: ${r.latencyMs}ms. ${meta.note || ""}`,
      tags: ["network", "tcp", meta.service],
      note: `Found by TCP connect probe. RTT ${r.latencyMs}ms.`,
    });
  };

  const worker = async () => {
    while (next < ports.length) {
      if (options.shouldStop()) {
        stoppedReason ??= "cancelled by operator";
        return;
      }
      if (options.deadline && Date.now() > options.deadline) {
        stoppedReason ??= "time budget reached";
        return;
      }
      const port = ports[next++]!;
      record(port, await probePort(targetIp, port, timeoutMs));
      completed++;
      const pct = Math.min(96, Math.max(8, Math.round((completed / ports.length) * 100)));
      if (pct > lastPct) {
        lastPct = pct;
        options.onProgress(pct);
      }
      if (stealthDelayMs) await new Promise((r) => setTimeout(r, stealthDelayMs));
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, ports.length) }, worker));

  findings.sort((a, b) => (a.port ?? 0) - (b.port ?? 0));
  if (stoppedReason) {
    options.onLog(`[PortScan] [!] Stopped early (${stoppedReason}): ${ports.length - completed} of ${ports.length} ports not probed`);
  }

  options.onProgress(100);
  options.onLog(
    `[PortScan] Completed sweep: ${completed} of ${ports.length} ports probed, ${findings.length} open`
  );
  return findings;
}
