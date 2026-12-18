export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type AgentStatus = "queued" | "running" | "complete" | "failed";

export type ScanStatus =
  | "queued"
  | "running"
  | "complete"
  | "partial"
  | "failed"
  | "cancelled";

export type FindingKind =
  | "port"
  | "cve"
  | "subdomain"
  | "tech"
  | "os"
  | "content"
  | "api"
  | "waf"
  | "cloud"
  | "takeover"
  | "tls"
  | "cms"
  | "auth"
  | "osint";

export type TriageStatus = "new" | "confirmed" | "false_positive" | "remediated";

export interface LogLine {
  id: number;
  text: string;
}

export interface ScanAgent {
  id: string;
  name: string;
  status: AgentStatus;
  progress: number;
  logs: string[];
  error?: string | undefined;
}

export interface Finding {
  id: string;
  agent: string;
  kind: FindingKind;
  severity: Severity;
  title: string;
  detail?: string;
  port?: number;
  protocol?: "tcp" | "udp";
  service?: string;
  version?: string;
  banner?: string;
  cveId?: string;
  cvss?: number;
  epss?: number;
  cisaKev?: boolean;
  mitreTechnique?: string;
  exploitAvailable?: boolean;
  confidence?: number;
  triageStatus?: TriageStatus;
  /** Operator's own note (the agent's text lives in `note`). */
  triageNote?: string | undefined;
  triagedAt?: number | undefined;
  /** AI explanation, generated on request. */
  explanation?:
    | {
        whatItMeans: string;
        attackerView: string;
        howToFix: string;
        howToVerify: string;
        model: string;
        at: number;
      }
    | undefined;
  evidence?: string;
  compliance?: {
    owasp?: string;
    cis?: string;
  };
  delta?: "new" | "resolved" | "persisting";
  description?: string;
  references?: { label: string; url: string }[];
  tags: string[];
  note: string;
}

export interface AttackChainNode {
  id: string;
  label: string;
  kind: string;
  severity?: Severity;
}

export interface AttackChainEdge {
  source: string;
  target: string;
  label?: string;
}

export interface AttackChainGraph {
  nodes: AttackChainNode[];
  edges: AttackChainEdge[];
}

export interface AttackVector {
  id: string;
  title: string;
  severity: Severity;
  description: string;
  findings: Finding[];
  remediation: string;
  mitreTechnique?: string;
  cisaKev?: boolean;
  epss?: number;
}

export interface ScanConfig {
  intensity: "quick" | "standard" | "deep";
  timing?: "passive" | "stealth" | "normal" | "aggressive";
  agents: string[];
  ports: string;
  stealth: boolean;
  scheduled: string | null;
  workspace?: string;
}

export interface Scan {
  id: string;
  name: string;
  target: string;
  targets: string[];
  tags: string[];
  config: ScanConfig;
  status: ScanStatus;
  paused?: boolean | undefined;
  createdAt: number;
  finishedAt?: number | undefined;
  agents: ScanAgent[];
  findings: Finding[];
  pinned?: boolean | undefined;
  graph?: AttackChainGraph | undefined;
  /** Multi-target launches create one scan per host, linked by a group id and run in order. */
  groupId?: string | undefined;
  groupIndex?: number | undefined;
  groupSize?: number | undefined;
  /** Comparison with the previous finished scan of the same target. */
  diff?: ScanDiff | undefined;
  /** AI-written executive summary and fix plan (generated on request). */
  ai?: ScanAiSummary | undefined;
  /** Set when the scan was launched by a scheduled monitor. */
  monitorId?: string | undefined;
  /** Result of the alert sent when this scan finished (monitor scans only). */
  alert?: ScanAlertResult | undefined;
}

export type MonitorInterval = "hourly" | "6h" | "daily" | "weekly";

/** A recurring scan of fixed targets, with alerts when something changes. */
export interface Monitor {
  id: string;
  name: string;
  targets: string[];
  config: ScanConfig;
  interval: MonitorInterval;
  enabled: boolean;
  /** Alert on new findings at or above this severity. */
  alertMinSeverity: Severity;
  /** Also alert when findings are resolved. */
  alertOnResolved: boolean;
  nextRunAt: number;
  lastRunAt?: number | undefined;
  lastScanIds?: string[] | undefined;
  /** Why the last run could not start (target no longer verified, limits...). */
  lastError?: string | undefined;
  createdAt: number;
}

export interface ScanAlertResult {
  at: number;
  /** Channels that accepted the alert. */
  sent: string[];
  /** Channel → error message. */
  failed: Record<string, string>;
  /** True when nothing met the alert threshold, so nothing was sent. */
  skipped?: boolean;
}

export interface ScanAiSummary {
  headline: string;
  posture: "critical" | "poor" | "fair" | "good";
  summary: string;
  topRisks: { title: string; why: string; findingIds: string[] }[];
  fixPlan: {
    action: string;
    priority: "now" | "this-week" | "this-month";
    effort: "low" | "medium" | "high";
    findingIds: string[];
  }[];
  quickWins: string[];
  model: string;
  generatedAt: number;
  /** Number of findings when generated, to tell the user when it's out of date. */
  findingsCount: number;
}

export interface ScanDiff {
  baselineScanId: string;
  baselineAt: number;
  newCount: number;
  persistingCount: number;
  resolvedCount: number;
  /** Findings present in the baseline but gone now (only from agents that ran cleanly in both scans). */
  resolved: Finding[];
  /** Agents whose results couldn't be compared (failed or not run in one of the scans). */
  notCompared: string[];
}

export interface AppSettings {
  cveApiKey: string;
  nmapBackendUrl: string;
  notifyInApp: boolean;
  notifyEmail: boolean;
  notifyEmailTo: string;
  webhookUrl?: string;
  /** Slack incoming-webhook URL (https://hooks.slack.com/...). */
  slackWebhookUrl?: string;
  /** Discord webhook URL (https://discord.com/api/webhooks/...). */
  discordWebhookUrl?: string;
  /** HMAC-SHA256 key for the generic webhook's X-Flibo-Signature header (server-generated). */
  webhookSecret?: string;
  defaultProfile: string;
  retentionDays: string;
  operatorName?: string;
  clientName?: string;
  engagementName?: string;
}

export interface SystemHealth {
  status: "ok" | "degraded" | "error";
  uptime: number;
  activeScans: number;
  totalScans: number;
  memoryUsageMb: number;
  nodeVersion: string;
  dbType: string;
}
