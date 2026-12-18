import type { AppSettings, Monitor, Scan, ScanStatus } from "../types";
import type { StoredApiToken } from "../tokens";

export interface StoredScan extends Scan {
  userId: string;
  leaseOwner?: string | null;
  leaseUntil?: number | null;
}

export interface ScanEvent {
  seq: number;
  type: "log" | "progress" | "agent" | "findings" | "status";
  data: unknown;
  at: number;
}

export interface ScanQuery {
  search?: string | undefined;
  status?: string | undefined;
  limit?: number | undefined;
  offset?: number | undefined;
}

/** Fields a caller may patch. The worker owns `agents`, `findings` and `graph`. */
export type ScanPatch = Partial<
  Pick<
    Scan,
    | "name"
    | "tags"
    | "pinned"
    | "paused"
    | "status"
    | "finishedAt"
    | "agents"
    | "findings"
    | "graph"
    | "diff"
    | "ai"
    | "alert"
  >
>;

export interface StoredMonitor extends Monitor {
  userId: string;
}

export type MonitorPatch = Partial<
  Pick<
    Monitor,
    | "name"
    | "targets"
    | "config"
    | "interval"
    | "enabled"
    | "alertMinSeverity"
    | "alertOnResolved"
    | "nextRunAt"
    | "lastRunAt"
    | "lastScanIds"
    | "lastError"
  >
>;

export interface VerifiedDomain {
  domain: string;
  token: string;
  verifiedAt: number | null;
  createdAt: number;
}

export interface Store {
  readonly kind: "json" | "supabase";

  listScans(userId: string, query?: ScanQuery): Promise<Scan[]>;
  /** Unscoped read; callers must check `userId` before returning it to a user. */
  getScan(id: string): Promise<StoredScan | undefined>;
  insertScan(scan: StoredScan): Promise<void>;
  /**
   * Column-level update. With `onlyIfStatus`, the update applies only while the
   * scan is still in that status (so a worker never overwrites a cancellation).
   */
  patchScan(
    id: string,
    patch: ScanPatch,
    opts?: { onlyIfStatus?: ScanStatus },
  ): Promise<Scan | undefined>;
  deleteScan(id: string): Promise<void>;

  /**
   * Atomically take the scan's execution lease if it is running, not paused and
   * no live lease exists. Returns the scan when claimed, undefined otherwise.
   */
  claimScan(id: string, owner: string, leaseMs: number): Promise<StoredScan | undefined>;
  releaseScan(id: string, owner: string): Promise<void>;

  appendEvents(scanId: string, events: Omit<ScanEvent, "seq">[]): Promise<void>;
  listEvents(scanId: string, afterSeq: number, limit?: number): Promise<ScanEvent[]>;

  getSettings(userId: string): Promise<AppSettings>;
  updateSettings(userId: string, partial: Partial<AppSettings>): Promise<AppSettings>;

  /** Number of scans the user created since `sinceMs`. */
  countScansSince(userId: string, sinceMs: number): Promise<number>;
  /** Number of running scans, for one user or globally. */
  countRunning(userId?: string): Promise<number>;
  /** Delete the user's unpinned scans created before `beforeMs`. Returns deleted count. */
  deleteScansBefore(userId: string, beforeMs: number): Promise<number>;

  listDomains(userId: string): Promise<VerifiedDomain[]>;
  upsertDomain(userId: string, domain: string, token: string): Promise<VerifiedDomain>;
  markDomainVerified(userId: string, domain: string): Promise<void>;
  deleteDomain(userId: string, domain: string): Promise<void>;

  /**
   * Shared cache for public threat-intel feeds (NVD, CISA KEV, EPSS), so every
   * serverless instance doesn't refetch them. Returns undefined when missing or
   * expired. Values must be JSON-serialisable; keep them small (trimmed).
   */
  getCache<T>(key: string): Promise<T | undefined>;
  setCache(key: string, value: unknown, ttlMs: number): Promise<void>;

  // ---------- scheduled monitors ----------
  listMonitors(userId: string): Promise<StoredMonitor[]>;
  getMonitor(id: string): Promise<StoredMonitor | undefined>;
  insertMonitor(monitor: StoredMonitor): Promise<void>;
  patchMonitor(id: string, patch: MonitorPatch): Promise<StoredMonitor | undefined>;
  deleteMonitor(id: string): Promise<void>;
  /** Enabled monitors whose next run is due, oldest first (any user, or one user). */
  listDueMonitors(now: number, limit: number, userId?: string): Promise<StoredMonitor[]>;
  /**
   * Atomically move a due monitor's next run from `expectedNextRunAt` to
   * `nextRunAt`. Only one caller wins, so a monitor never fires twice for the
   * same slot even when several schedulers tick at once.
   */
  claimMonitorRun(id: string, expectedNextRunAt: number, nextRunAt: number): Promise<boolean>;

  // ---------- API tokens (hashes only) ----------
  listTokens(userId: string): Promise<StoredApiToken[]>;
  insertToken(token: StoredApiToken): Promise<void>;
  /** Returns the deleted token, if it belonged to the user. */
  deleteToken(userId: string, id: string): Promise<StoredApiToken | undefined>;
  findTokenByHash(hash: string): Promise<StoredApiToken | undefined>;
  touchToken(id: string, at: number): Promise<void>;
}

export const DEFAULT_SETTINGS: AppSettings = {
  cveApiKey: "",
  nmapBackendUrl: "",
  notifyInApp: true,
  notifyEmail: false,
  notifyEmailTo: "",
  webhookUrl: "",
  slackWebhookUrl: "",
  discordWebhookUrl: "",
  webhookSecret: "",
  defaultProfile: "standard",
  retentionDays: "90",
  operatorName: "",
  clientName: "",
  engagementName: "",
};
