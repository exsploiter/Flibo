import type { AppSettings, Finding, Scan } from "./types";
import { serverConfig } from "./config";
import { runPortScan } from "./scanner/ports";
import { runDnsScan } from "./scanner/dns";
import { runHttpScan } from "./scanner/http";
import { runCveScan } from "./scanner/cve";
import { runOsScan } from "./scanner/os";
import { runSslAudit } from "./scanner/ssl_deep";
import { runWafCdnAudit } from "./scanner/waf_cdn";
import { runContentDiscovery } from "./scanner/webcontent";
import { runApiDiscovery } from "./scanner/api_discovery";
import { runCloudRecon } from "./scanner/cloud_recon";
import { runSubdomainTakeover } from "./scanner/takeover";
import { runCmsFingerprint } from "./scanner/cms_fingerprint";
import { runAuthSurfaceScan } from "./scanner/auth_surface";
import { runOsintAudit } from "./scanner/osint";
import { runNetworkOsScan } from "./scanner/os_network";
import { runExposureIntel } from "./scanner/exposure";
import { runJsSecrets } from "./scanner/js_secrets";

export interface AgentContext {
  scan: Scan;
  /** Findings produced by agents that already ran in this scan. */
  priorFindings: Finding[];
  settings: AppSettings;
  onLog: (line: string) => void;
  onProgress: (pct: number) => void;
  shouldStop: () => boolean;
}

export type AgentRunner = (ctx: AgentContext) => Promise<Finding[]>;

/** Adapt a target-only scanner; it reports its own progress through `onProgress`. */
function simple(
  fn: (
    target: string,
    onLog: (l: string) => void,
    onProgress: (pct: number) => void,
  ) => Promise<{ findings: Finding[] }>,
): AgentRunner {
  return async ({ scan, onLog, onProgress }) => {
    onProgress(5);
    const res = await fn(scan.target, onLog, onProgress);
    return res.findings;
  };
}

export const AGENT_RUNNERS: Record<string, AgentRunner> = {
  "port-scan": ({ scan, onLog, onProgress, shouldStop }) =>
    runPortScan({
      target: scan.target,
      portsConfig: scan.config.ports,
      intensity: scan.config.intensity,
      stealth: scan.config.stealth,
      deadline: Date.now() + agentTimeoutMs(scan.config.intensity) * 0.8,
      onProgress,
      onLog,
      shouldStop,
    }),
  "subdomain-enum": ({ scan, onLog, onProgress, shouldStop }) =>
    runDnsScan({
      target: scan.target,
      intensity: scan.config.intensity,
      onProgress,
      onLog,
      shouldStop,
    }),
  "tech-fingerprint": ({ scan, onLog, onProgress, shouldStop }) =>
    runHttpScan({
      target: scan.target,
      intensity: scan.config.intensity,
      onProgress,
      onLog,
      shouldStop,
    }),
  "cve-matcher": ({ scan, priorFindings, settings, onLog, onProgress, shouldStop }) =>
    runCveScan({
      target: scan.target,
      previousFindings: priorFindings,
      cveApiKey: settings.cveApiKey || serverConfig.nvdApiKey,
      perProductLimit: scan.config.intensity === "quick" ? 5 : scan.config.intensity === "deep" ? 25 : 10,
      // Leave headroom inside the agent's time budget for the last lookup to finish.
      deadline: Date.now() + agentTimeoutMs(scan.config.intensity) * 0.6,
      onProgress,
      onLog,
      shouldStop,
    }),
  "os-detection": ({ scan, priorFindings, onLog, onProgress, shouldStop }) =>
    runOsScan({
      target: scan.target,
      previousFindings: priorFindings,
      onProgress,
      onLog,
      shouldStop,
    }),
  "ssl-deep": simple(runSslAudit),
  "waf-cdn": simple(runWafCdnAudit),
  webcontent: simple(runContentDiscovery),
  "api-discovery": simple(runApiDiscovery),
  "cloud-recon": simple(runCloudRecon),
  "takeover-audit": async ({ scan, priorFindings, onLog, onProgress }) => {
    onProgress(10);
    const subdomains = priorFindings
      .filter((f) => f.kind === "subdomain")
      .map((f) => f.title.replace(/^Discovered Subdomain:\s*/i, "").trim());
    const res = await runSubdomainTakeover([scan.target, ...subdomains], onLog, onProgress);
    return res.findings;
  },
  "cms-fingerprint": simple(runCmsFingerprint),
  "exposure-intel": simple(runExposureIntel),
  "js-secrets": simple(runJsSecrets),
  "auth-surface": simple(runAuthSurfaceScan),
  "osint-recon": simple(runOsintAudit),
  "os-network": simple(runNetworkOsScan),
};

/**
 * Hard per-agent time budget. Each agent runs in its own serverless invocation,
 * so this must stay well under the platform's function duration limit.
 */
export function agentTimeoutMs(intensity: Scan["config"]["intensity"]): number {
  return intensity === "quick" ? 45_000 : intensity === "deep" ? 150_000 : 90_000;
}
