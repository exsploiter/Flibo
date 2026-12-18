import type {
  Finding,
  Monitor,
  MonitorInterval,
  Scan,
  ScanAlertResult,
  ScanConfig,
  Severity,
  TriageStatus,
} from "./types";
import type { AppSettings } from "./store";
import { getAccessToken } from "./supabase";
import type { Inventory } from "../server/assets";
import type { ComplianceReport } from "./compliance";
import type { ApiToken } from "../server/tokens";
export type { ApiToken } from "../server/tokens";

// Type-only: the inventory shape is defined once, next to the code that builds it.
export type { HostAsset, Inventory, ServiceAsset, TechAsset } from "../server/assets";
export type { ComplianceReport, ControlResult, FrameworkResult, FindingRef } from "./compliance";

const BASE_URL = typeof window !== "undefined" ? "" : "http://localhost:3000";

export class ApiRequestError extends Error {
  constructor(
    public status: number,
    message: string,
    public code: string,
  ) {
    super(message);
  }
}

async function send(path: string, options?: RequestInit): Promise<Response> {
  const token = await getAccessToken();
  const res = await fetch(`${BASE_URL}${path}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...options?.headers,
    },
  });

  if (!res.ok) {
    let message = res.statusText || `Request failed (${res.status})`;
    let code = "error";
    try {
      const body = (await res.json()) as { error?: string; code?: string };
      if (body.error) message = body.error;
      if (body.code) code = body.code;
    } catch {
      // non-JSON error body
    }
    throw new ApiRequestError(res.status, message, code);
  }
  return res;
}

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  return (await (await send(path, options)).json()) as T;
}

export interface ServerConfig {
  mode: "local" | "public";
  demoTargets: string[];
  limits: {
    maxActivePerUser: number;
    maxScansPerDay: number;
    maxActiveGlobal: number;
    maxCustomPorts: number;
    maxTargetsPerLaunch: number;
    maxAiPerWindow?: number;
    maxAiGlobalPerWindow?: number;
    aiWindowHours?: number;
    maxMonitorsPerUser?: number;
    maxTokensPerUser?: number;
    apiRequestsPerMinute?: number;
  } | null;
  verifyRecordPrefix: string;
  /** AI summaries are available (an LLM key is configured on the server). */
  ai?: boolean;
  /** Monitor intervals this deployment allows. */
  monitorIntervals?: MonitorInterval[];
}

export interface OpenApiDoc {
  info: { title: string; version: string; description: string };
  paths: Record<string, Record<string, { summary: string; tags: string[]; "x-scope": "read" | "write" }>>;
}

export interface MonitorInput {
  name?: string | undefined;
  targets?: string[];
  config?: Partial<ScanConfig>;
  interval?: MonitorInterval;
  enabled?: boolean;
  alertMinSeverity?: Severity;
  alertOnResolved?: boolean;
}

export interface ScanEvent {
  seq: number;
  type: "log" | "progress" | "agent" | "findings" | "status";
  data: {
    agentId?: string;
    line?: string;
    progress?: number;
    status?: string;
    error?: string;
    paused?: boolean;
    count?: number;
  };
  at: number;
}

export interface EventsResponse {
  events: ScanEvent[];
  status: Scan["status"];
  paused: boolean;
  cursor: number;
}

export interface VerifiedDomain {
  domain: string;
  token: string;
  recordName: string;
  verifiedAt: number | null;
  createdAt: number;
}

export interface CreateScanInput {
  name?: string | undefined;
  targets: string[];
  tags?: string[];
  config: Partial<ScanConfig>;
}

const enc = encodeURIComponent;

export const api = {
  getConfig: () => request<ServerConfig>("/api/config"),
  getHealth: () => request<{ status: string; mode: string; activeScans: number }>("/api/health"),

  listScans(query?: {
    search?: string;
    status?: string;
    limit?: number;
    offset?: number;
  }): Promise<Scan[]> {
    const params = new URLSearchParams();
    if (query?.search) params.set("search", query.search);
    if (query?.status && query.status !== "all") params.set("status", query.status);
    if (query?.limit) params.set("limit", String(query.limit));
    if (query?.offset) params.set("offset", String(query.offset));
    const qs = params.toString();
    return request<Scan[]>(`/api/scans${qs ? `?${qs}` : ""}`);
  },

  getScan: (id: string) => request<Scan>(`/api/scans/${enc(id)}`),
  /** A server-rendered export (pdf, sarif, ...) as a file. */
  async exportScan(id: string, format: "pdf" | "sarif"): Promise<{ blob: Blob; filename: string }> {
    const res = await send(`/api/scans/${enc(id)}/export?format=${format}`);
    const name = res.headers.get("Content-Disposition")?.match(/filename="([^"]+)"/)?.[1];
    return { blob: await res.blob(), filename: name ?? `${id}.${format}` };
  },
  getScanEvents: (id: string, after: number) =>
    request<EventsResponse>(`/api/scans/${enc(id)}/events?after=${after}`),

  createScan: (input: CreateScanInput) =>
    request<Scan>("/api/scans", {
      method: "POST",
      body: JSON.stringify({ ...input, target: input.targets[0] }),
    }),

  summarizeScan: (id: string) => request<Scan>(`/api/scans/${enc(id)}/ai/summary`, { method: "POST" }),
  explainFinding: (id: string, findingId: string) =>
    request<NonNullable<Finding["explanation"]>>(
      `/api/scans/${enc(id)}/findings/${enc(findingId)}/explain`,
      { method: "POST" },
    ),
  triageFinding: (
    id: string,
    findingId: string,
    patch: { triageStatus?: TriageStatus; triageNote?: string; investigate?: boolean },
  ) =>
    request<Scan>(`/api/scans/${enc(id)}/findings/${enc(findingId)}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),
  updateScan: (id: string, patch: Partial<Pick<Scan, "name" | "tags" | "pinned">>) =>
    request<Scan>(`/api/scans/${enc(id)}`, { method: "PATCH", body: JSON.stringify(patch) }),

  deleteScan: (id: string) =>
    request<{ success: boolean }>(`/api/scans/${enc(id)}`, { method: "DELETE" }),
  cancelScan: (id: string, withQueued = false) =>
    request<Scan>(`/api/scans/${enc(id)}/cancel${withQueued ? "?group=1" : ""}`, { method: "POST" }),
  pauseScan: (id: string) =>
    request<{ paused: boolean }>(`/api/scans/${enc(id)}/pause`, { method: "POST" }),
  resumeScan: (id: string) =>
    request<{ paused: boolean }>(`/api/scans/${enc(id)}/resume`, { method: "POST" }),
  retryAgent: (scanId: string, agentId: string) =>
    request<Scan>(`/api/scans/${enc(scanId)}/agents/${enc(agentId)}/retry`, { method: "POST" }),

  getSettings: () => request<AppSettings>("/api/settings"),
  saveSettings: (settings: Partial<AppSettings>) =>
    request<AppSettings>("/api/settings", { method: "PUT", body: JSON.stringify(settings) }),

  cleanupRetention: () =>
    request<{ prunedCount: number }>("/api/retention/cleanup", { method: "POST" }),

  getTargetHistory: () => request<string[]>("/api/targets/history"),

  getAssets: () => request<Inventory>("/api/assets"),

  getCompliance: () => request<ComplianceReport>("/api/compliance"),

  listTokens: () => request<ApiToken[]>("/api/tokens"),
  createToken: (input: { name: string; scopes: ("read" | "write")[]; expiresInDays: number | null }) =>
    request<ApiToken & { token: string }>("/api/tokens", { method: "POST", body: JSON.stringify(input) }),
  deleteToken: (id: string) => request<{ success: boolean }>(`/api/tokens/${enc(id)}`, { method: "DELETE" }),
  getOpenApi: () => request<OpenApiDoc>("/api/openapi.json"),

  listMonitors: () => request<Monitor[]>("/api/monitors"),
  createMonitor: (input: MonitorInput) =>
    request<Monitor>("/api/monitors", { method: "POST", body: JSON.stringify(input) }),
  updateMonitor: (id: string, input: MonitorInput) =>
    request<Monitor>(`/api/monitors/${enc(id)}`, { method: "PATCH", body: JSON.stringify(input) }),
  deleteMonitor: (id: string) =>
    request<{ success: boolean }>(`/api/monitors/${enc(id)}`, { method: "DELETE" }),
  runMonitor: (id: string) =>
    request<{ scanIds: string[] }>(`/api/monitors/${enc(id)}/run`, { method: "POST" }),

  testAlert: () => request<ScanAlertResult>("/api/alerts/test", { method: "POST" }),
  rotateWebhookSecret: () =>
    request<{ webhookSecret: string }>("/api/alerts/secret", { method: "POST" }),

  listDomains: () => request<VerifiedDomain[]>("/api/domains"),
  addDomain: (domain: string) =>
    request<VerifiedDomain>("/api/domains", { method: "POST", body: JSON.stringify({ domain }) }),
  verifyDomain: (domain: string) =>
    request<VerifiedDomain>(`/api/domains/${enc(domain)}/verify`, { method: "POST" }),
  deleteDomain: (domain: string) =>
    request<{ success: boolean }>(`/api/domains/${enc(domain)}`, { method: "DELETE" }),
};
