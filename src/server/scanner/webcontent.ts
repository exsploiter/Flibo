import { scanFetch } from "../net";
import type { Finding } from "../types";

export interface ContentDiscoveryResult {
  findings: Finding[];
  logs: string[];
}

const COMMON_PROBES = [
  {
    path: "/.env",
    severity: "critical" as const,
    title: "Exposed Environment File (.env)",
    note: "Sensitive secrets, database credentials or API keys exposed publicly.",
  },
  {
    path: "/.git/HEAD",
    severity: "high" as const,
    title: "Exposed Git Repository Root (.git/HEAD)",
    note: "Source code history, commits, and internal credentials can be dumped.",
  },
  {
    path: "/wp-config.php.bak",
    severity: "critical" as const,
    title: "Exposed Backup Configuration File",
    note: "Contains raw plaintext database credentials.",
  },
  {
    path: "/backup.sql",
    severity: "high" as const,
    title: "Publicly Accessible Database Dump (.sql)",
    note: "Full database schema and user records potentially exposed.",
  },
  {
    path: "/phpinfo.php",
    severity: "medium" as const,
    title: "PHP Configuration Diagnostic Exposed (phpinfo)",
    note: "Exposes environment variables, server architecture, and PHP module versions.",
  },
  {
    path: "/admin",
    severity: "low" as const,
    title: "Exposed Administrative Portal (/admin)",
    note: "Review access control, MFA enforcement, and rate limiting.",
  },
  {
    path: "/actuator/health",
    severity: "low" as const,
    title: "Spring Boot Actuator Endpoint Exposed",
    note: "Monitor if actuators leak heap dumps, env vars, or metrics.",
  },
  {
    path: "/swagger-ui.html",
    severity: "low" as const,
    title: "Interactive Swagger UI Documentation Exposed",
    note: "Enables public enumeration of internal API routes and schemas.",
  },
];

export async function runContentDiscovery(
  target: string,
  onLog?: (line: string) => void,
  onProgress: (pct: number) => void = () => {},
): Promise<ContentDiscoveryResult> {
  const findings: Finding[] = [];
  const logs: string[] = [];

  function emit(msg: string) {
    logs.push(msg);
    if (onLog) onLog(msg);
  }

  const host = target.replace(/^https?:\/\//i, "").split(/[/:]/)[0];
  const baseUrl = `https://${host}`;

  emit(`[webcontent] Starting directory & sensitive path discovery on ${baseUrl}`);

  // 1. Establish baseline index page and random 404 response to detect SPA catch-all & custom error pages
  let indexBody = "";
  let notFoundBody = "";
  try {
    const [indexRes, randRes] = await Promise.all([
      scanFetch(baseUrl, {
        headers: { "User-Agent": "Flibo-SecOps/2.0" },
        signal: AbortSignal.timeout(3000),
      }),
      scanFetch(`${baseUrl}/flibo-nonexistent-baseline-${Date.now()}`, {
        headers: { "User-Agent": "Flibo-SecOps/2.0" },
        signal: AbortSignal.timeout(3000),
      }),
    ]);
    if (indexRes.ok) indexBody = await indexRes.text();
    if (randRes.ok) notFoundBody = await randRes.text();
  } catch {
    // ignore
  }

  // Helper to validate signature of actual files vs SPA fallback / HTML error pages
  function isGenuineFileContent(path: string, contentType: string, body: string): boolean {
    const trimmed = body.trim();
    const isHtml =
      trimmed.startsWith("<!DOCTYPE") ||
      trimmed.startsWith("<html") ||
      contentType.includes("text/html");

    // SPA Catch-all detection: matches index.html or arbitrary 404 test response
    if (
      indexBody &&
      Math.abs(body.length - indexBody.length) < 50 &&
      body.slice(0, 300) === indexBody.slice(0, 300)
    ) {
      return false;
    }
    if (
      notFoundBody &&
      Math.abs(body.length - notFoundBody.length) < 50 &&
      body.slice(0, 300) === notFoundBody.slice(0, 300)
    ) {
      return false;
    }

    if (path === "/.env") {
      if (isHtml) return false;
      return (
        body.includes("=") ||
        body.includes("PORT") ||
        body.includes("SECRET") ||
        body.includes("DB_")
      );
    }
    if (path === "/.git/HEAD") {
      if (isHtml) return false;
      return body.startsWith("ref: refs/") || /^[a-f0-9]{40}/i.test(trimmed);
    }
    if (path.endsWith(".bak") || path.endsWith(".php")) {
      if (isHtml && !body.includes("<?php")) return false;
      return body.includes("<?php") || body.includes("DB_PASSWORD") || body.includes("define(");
    }
    if (path.endsWith(".sql")) {
      if (isHtml) return false;
      return body.includes("CREATE TABLE") || body.includes("INSERT INTO");
    }
    return !isHtml;
  }

  // Run all probes in parallel for speed (each has its own 2s timeout)
  let probed = 0;
  const results = await Promise.allSettled(
    COMMON_PROBES.map(async (probe) => {
      try {
        const url = `${baseUrl}${probe.path}`;
        const res = await scanFetch(url, {
          method: "GET",
          headers: { "User-Agent": "Flibo-SecOps/2.0" },
          signal: AbortSignal.timeout(2000),
        });
        if (res.status !== 200) return null;
        const contentType = res.headers.get("content-type") || "";
        const text = await res.text();
        const isSoft404 =
          text.includes("404 Not Found") || text.includes("Page Not Found") || text.length < 20;
        if (isSoft404) return null;

        if (!isGenuineFileContent(probe.path, contentType, text)) {
          return null;
        }

        return { probe, url, text };
      } finally {
        probed++;
        onProgress(15 + Math.round((probed / COMMON_PROBES.length) * 80));
      }
    }),
  );

  for (const r of results) {
    if (r.status === "fulfilled" && r.value) {
      const { probe, url: probeUrl, text } = r.value;
      emit(`[webcontent] Found accessible path: ${probe.path} [HTTP 200, ${text.length} bytes]`);
      findings.push({
        id: `content-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        agent: "webcontent",
        kind: "content",
        severity: probe.severity,
        title: probe.title,
        detail: `Path ${probe.path} responded with HTTP 200 OK (${text.length} bytes).`,
        evidence: text.slice(0, 300),
        mitreTechnique: probe.path.includes(".env")
          ? "T1552.001 - Credentials In Files"
          : "T1596 - Search Open Technical Databases",
        compliance: { owasp: "A01:2021-Broken Access Control" },
        confidence: 90,
        tags: ["content", "path", "exposure"],
        note: probe.note,
      });
      void probeUrl; // suppress unused warning
    }
  }

  emit(`[webcontent] Completed path sweeps. Total exposure findings: ${findings.length}`);
  return { findings, logs };
}
