import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import type { AppSettings, Monitor, Scan } from "../types";
import {
  DEFAULT_SETTINGS,
  type MonitorPatch,
  type ScanEvent,
  type ScanPatch,
  type ScanQuery,
  type Store,
  type StoredMonitor,
  type StoredScan,
  type VerifiedDomain,
} from "./types";
import type { StoredApiToken, TokenScope } from "../tokens";

interface TokenRow {
  id: string;
  user_id: string;
  name: string;
  prefix: string;
  token_hash: string;
  scopes: TokenScope[];
  created_at: string;
  last_used_at: string | null;
  expires_at: string | null;
}

/**
 * Postgres-backed store (Supabase). Used in public deployments. Runs with the
 * service-role key on the server only; ownership is enforced in the API layer
 * and, as a second line of defence, by row-level security for any client that
 * talks to Supabase directly. Schema: supabase/migrations/0001_flibo.sql
 */

interface ScanRow {
  id: string;
  user_id: string;
  name: string;
  target: string;
  targets: string[];
  tags: string[];
  config: Scan["config"];
  status: Scan["status"];
  paused: boolean;
  pinned: boolean;
  agents: Scan["agents"];
  findings: Scan["findings"];
  graph: Scan["graph"] | null;
  created_at: string;
  finished_at: string | null;
  lease_owner: string | null;
  lease_until: string | null;
  group_id: string | null;
  group_index: number | null;
  group_size: number | null;
  diff?: Scan["diff"] | null;
  ai?: Scan["ai"] | null;
  monitor_id?: string | null;
  alert?: Scan["alert"] | null;
}

interface MonitorRow {
  id: string;
  user_id: string;
  name: string;
  targets: string[];
  config: Monitor["config"];
  interval: Monitor["interval"];
  enabled: boolean;
  alert_min_severity: Monitor["alertMinSeverity"];
  alert_on_resolved: boolean;
  next_run_at: string;
  last_run_at: string | null;
  last_scan_ids: string[] | null;
  last_error: string | null;
  created_at: string;
}

const ms = (iso: string | null | undefined) => (iso ? new Date(iso).getTime() : undefined);
const iso = (n: number | null | undefined) => (n ? new Date(n).toISOString() : null);

function fromRow(r: ScanRow): StoredScan {
  return {
    id: r.id,
    userId: r.user_id,
    name: r.name,
    target: r.target,
    targets: r.targets ?? [],
    tags: r.tags ?? [],
    config: r.config,
    status: r.status,
    paused: r.paused,
    pinned: r.pinned,
    agents: r.agents ?? [],
    findings: r.findings ?? [],
    graph: r.graph ?? undefined,
    createdAt: ms(r.created_at) ?? Date.now(),
    finishedAt: ms(r.finished_at),
    groupId: r.group_id ?? undefined,
    groupIndex: r.group_index ?? undefined,
    groupSize: r.group_size ?? undefined,
    diff: r.diff ?? undefined,
    ai: r.ai ?? undefined,
    monitorId: r.monitor_id ?? undefined,
    alert: r.alert ?? undefined,
    leaseOwner: r.lease_owner,
    leaseUntil: ms(r.lease_until) ?? null,
  };
}

function toPublic(s: StoredScan): Scan {
  const { userId: _u, leaseOwner: _o, leaseUntil: _l, ...rest } = s;
  return rest;
}

function patchToRow(p: ScanPatch): Partial<ScanRow> {
  const row: Partial<ScanRow> = {};
  if (p.name !== undefined) row.name = p.name;
  if (p.tags !== undefined) row.tags = p.tags;
  if (p.pinned !== undefined) row.pinned = !!p.pinned;
  if (p.paused !== undefined) row.paused = !!p.paused;
  if (p.status !== undefined) row.status = p.status;
  // `key in p` so an explicit `undefined` clears the column (e.g. retry resets finishedAt).
  if ("finishedAt" in p) row.finished_at = iso(p.finishedAt);
  if (p.agents !== undefined) row.agents = p.agents;
  if (p.findings !== undefined) row.findings = p.findings;
  if ("graph" in p) row.graph = p.graph ?? null;
  if ("diff" in p) row.diff = p.diff ?? null;
  if ("ai" in p) row.ai = p.ai ?? null;
  if ("alert" in p) row.alert = p.alert ?? null;
  return row;
}

function monitorFromRow(r: MonitorRow): StoredMonitor {
  return {
    id: r.id,
    userId: r.user_id,
    name: r.name,
    targets: r.targets ?? [],
    config: r.config,
    interval: r.interval,
    enabled: r.enabled,
    alertMinSeverity: r.alert_min_severity,
    alertOnResolved: r.alert_on_resolved,
    nextRunAt: ms(r.next_run_at) ?? Date.now(),
    lastRunAt: ms(r.last_run_at),
    lastScanIds: r.last_scan_ids ?? undefined,
    lastError: r.last_error ?? undefined,
    createdAt: ms(r.created_at) ?? Date.now(),
  };
}

function monitorPatchToRow(p: MonitorPatch): Partial<MonitorRow> {
  const row: Partial<MonitorRow> = {};
  if (p.name !== undefined) row.name = p.name;
  if (p.targets !== undefined) row.targets = p.targets;
  if (p.config !== undefined) row.config = p.config;
  if (p.interval !== undefined) row.interval = p.interval;
  if (p.enabled !== undefined) row.enabled = p.enabled;
  if (p.alertMinSeverity !== undefined) row.alert_min_severity = p.alertMinSeverity;
  if (p.alertOnResolved !== undefined) row.alert_on_resolved = p.alertOnResolved;
  if (p.nextRunAt !== undefined) row.next_run_at = new Date(p.nextRunAt).toISOString();
  if ("lastRunAt" in p) row.last_run_at = iso(p.lastRunAt);
  if ("lastScanIds" in p) row.last_scan_ids = p.lastScanIds ?? null;
  if ("lastError" in p) row.last_error = p.lastError ?? null;
  return row;
}

function check<T>(res: { data: T; error: { message: string } | null }, what: string): T {
  if (res.error) throw new Error(`[SupabaseStore] ${what}: ${res.error.message}`);
  return res.data;
}

/** Strip characters that carry meaning in PostgREST filter syntax. */
function sanitizeSearch(q: string): string {
  return q
    .replace(/[,()%*\\"]/g, " ")
    .trim()
    .slice(0, 100);
}

export class SupabaseStore implements Store {
  readonly kind = "supabase" as const;
  readonly client: SupabaseClient;

  constructor(url: string, serviceKey: string) {
    this.client = createClient(url, serviceKey, {
      auth: { persistSession: false, autoRefreshToken: false },
    });
  }

  async listScans(userId: string, query?: ScanQuery): Promise<Scan[]> {
    const limit = Math.min(query?.limit ?? 100, 200);
    const offset = query?.offset ?? 0;
    let q = this.client
      .from("scans")
      .select("*")
      .eq("user_id", userId)
      .order("pinned", { ascending: false })
      .order("created_at", { ascending: false })
      .range(offset, offset + limit - 1);
    if (query?.status && query.status !== "all") q = q.eq("status", query.status);
    if (query?.search) {
      const s = sanitizeSearch(query.search);
      if (s) q = q.or(`name.ilike.*${s}*,target.ilike.*${s}*`);
    }
    const rows = check(await q, "listScans") as ScanRow[];
    return rows.map((r) => toPublic(fromRow(r)));
  }

  async getScan(id: string): Promise<StoredScan | undefined> {
    const row = check(
      await this.client.from("scans").select("*").eq("id", id).maybeSingle(),
      "getScan",
    ) as ScanRow | null;
    return row ? fromRow(row) : undefined;
  }

  async insertScan(scan: StoredScan): Promise<void> {
    const row: ScanRow = {
      id: scan.id,
      user_id: scan.userId,
      name: scan.name,
      target: scan.target,
      targets: scan.targets,
      tags: scan.tags,
      config: scan.config,
      status: scan.status,
      paused: !!scan.paused,
      pinned: !!scan.pinned,
      agents: scan.agents,
      findings: scan.findings,
      graph: scan.graph ?? null,
      created_at: new Date(scan.createdAt).toISOString(),
      finished_at: iso(scan.finishedAt),
      lease_owner: null,
      lease_until: null,
      group_id: scan.groupId ?? null,
      group_index: scan.groupIndex ?? null,
      group_size: scan.groupSize ?? null,
      monitor_id: scan.monitorId ?? null,
    };
    check(await this.client.from("scans").insert(row), "insertScan");
  }

  async patchScan(
    id: string,
    patch: ScanPatch,
    opts?: { onlyIfStatus?: Scan["status"] },
  ): Promise<Scan | undefined> {
    let q = this.client.from("scans").update(patchToRow(patch)).eq("id", id);
    if (opts?.onlyIfStatus) q = q.eq("status", opts.onlyIfStatus);
    const row = check(await q.select("*").maybeSingle(), "patchScan") as ScanRow | null;
    return row ? toPublic(fromRow(row)) : undefined;
  }

  async deleteScan(id: string): Promise<void> {
    check(await this.client.from("scans").delete().eq("id", id), "deleteScan");
  }

  async claimScan(id: string, owner: string, leaseMs: number): Promise<StoredScan | undefined> {
    const now = new Date().toISOString();
    const row = check(
      await this.client
        .from("scans")
        .update({ lease_owner: owner, lease_until: new Date(Date.now() + leaseMs).toISOString() })
        .eq("id", id)
        .eq("status", "running")
        .eq("paused", false)
        .or(`lease_until.is.null,lease_until.lt."${now}"`)
        .select("*")
        .maybeSingle(),
      "claimScan",
    ) as ScanRow | null;
    return row ? fromRow(row) : undefined;
  }

  async releaseScan(id: string, owner: string): Promise<void> {
    check(
      await this.client
        .from("scans")
        .update({ lease_owner: null, lease_until: null })
        .eq("id", id)
        .eq("lease_owner", owner),
      "releaseScan",
    );
  }

  async appendEvents(scanId: string, events: Omit<ScanEvent, "seq">[]): Promise<void> {
    if (!events.length) return;
    check(
      await this.client.from("scan_events").insert(
        events.map((e) => ({
          scan_id: scanId,
          type: e.type,
          data: e.data,
          created_at: new Date(e.at).toISOString(),
        })),
      ),
      "appendEvents",
    );
  }

  async listEvents(scanId: string, afterSeq: number, limit = 500): Promise<ScanEvent[]> {
    const rows = check(
      await this.client
        .from("scan_events")
        .select("seq,type,data,created_at")
        .eq("scan_id", scanId)
        .gt("seq", afterSeq)
        .order("seq", { ascending: true })
        .limit(limit),
      "listEvents",
    ) as { seq: number; type: ScanEvent["type"]; data: unknown; created_at: string }[];
    return rows.map((r) => ({
      seq: Number(r.seq),
      type: r.type,
      data: r.data,
      at: ms(r.created_at) ?? 0,
    }));
  }

  async getSettings(userId: string): Promise<AppSettings> {
    const row = check(
      await this.client
        .from("user_settings")
        .select("settings")
        .eq("user_id", userId)
        .maybeSingle(),
      "getSettings",
    ) as { settings: Partial<AppSettings> } | null;
    return { ...DEFAULT_SETTINGS, ...(row?.settings ?? {}) };
  }

  async updateSettings(userId: string, partial: Partial<AppSettings>): Promise<AppSettings> {
    const next = { ...(await this.getSettings(userId)), ...partial };
    check(
      await this.client
        .from("user_settings")
        .upsert({ user_id: userId, settings: next, updated_at: new Date().toISOString() }),
      "updateSettings",
    );
    return next;
  }

  async countScansSince(userId: string, sinceMs: number): Promise<number> {
    const res = await this.client
      .from("scans")
      .select("id", { count: "exact", head: true })
      .eq("user_id", userId)
      .gte("created_at", new Date(sinceMs).toISOString());
    check(res, "countScansSince");
    return res.count ?? 0;
  }

  async countRunning(userId?: string): Promise<number> {
    let q = this.client
      .from("scans")
      .select("id", { count: "exact", head: true })
      .eq("status", "running");
    if (userId) q = q.eq("user_id", userId);
    const res = await q;
    check(res, "countRunning");
    return res.count ?? 0;
  }

  async deleteScansBefore(userId: string, beforeMs: number): Promise<number> {
    const rows = check(
      await this.client
        .from("scans")
        .delete()
        .eq("user_id", userId)
        .eq("pinned", false)
        .lt("created_at", new Date(beforeMs).toISOString())
        .select("id"),
      "deleteScansBefore",
    ) as { id: string }[];
    return rows.length;
  }

  async listDomains(userId: string): Promise<VerifiedDomain[]> {
    const rows = check(
      await this.client
        .from("verified_domains")
        .select("*")
        .eq("user_id", userId)
        .order("created_at"),
      "listDomains",
    ) as { domain: string; token: string; verified_at: string | null; created_at: string }[];
    return rows.map((r) => ({
      domain: r.domain,
      token: r.token,
      verifiedAt: ms(r.verified_at) ?? null,
      createdAt: ms(r.created_at) ?? 0,
    }));
  }

  async upsertDomain(userId: string, domain: string, token: string): Promise<VerifiedDomain> {
    const existing = (await this.listDomains(userId)).find((d) => d.domain === domain);
    if (existing) return existing;
    check(
      await this.client.from("verified_domains").insert({ user_id: userId, domain, token }),
      "upsertDomain",
    );
    return { domain, token, verifiedAt: null, createdAt: Date.now() };
  }

  async markDomainVerified(userId: string, domain: string): Promise<void> {
    check(
      await this.client
        .from("verified_domains")
        .update({ verified_at: new Date().toISOString() })
        .eq("user_id", userId)
        .eq("domain", domain),
      "markDomainVerified",
    );
  }

  async deleteDomain(userId: string, domain: string): Promise<void> {
    check(
      await this.client
        .from("verified_domains")
        .delete()
        .eq("user_id", userId)
        .eq("domain", domain),
      "deleteDomain",
    );
  }

  async listMonitors(userId: string): Promise<StoredMonitor[]> {
    const rows = check(
      await this.client
        .from("monitors")
        .select("*")
        .eq("user_id", userId)
        .order("created_at", { ascending: false }),
      "listMonitors",
    ) as MonitorRow[];
    return rows.map(monitorFromRow);
  }

  async getMonitor(id: string): Promise<StoredMonitor | undefined> {
    const row = check(
      await this.client.from("monitors").select("*").eq("id", id).maybeSingle(),
      "getMonitor",
    ) as MonitorRow | null;
    return row ? monitorFromRow(row) : undefined;
  }

  async insertMonitor(m: StoredMonitor): Promise<void> {
    const row: MonitorRow = {
      id: m.id,
      user_id: m.userId,
      name: m.name,
      targets: m.targets,
      config: m.config,
      interval: m.interval,
      enabled: m.enabled,
      alert_min_severity: m.alertMinSeverity,
      alert_on_resolved: m.alertOnResolved,
      next_run_at: new Date(m.nextRunAt).toISOString(),
      last_run_at: iso(m.lastRunAt),
      last_scan_ids: m.lastScanIds ?? null,
      last_error: m.lastError ?? null,
      created_at: new Date(m.createdAt).toISOString(),
    };
    check(await this.client.from("monitors").insert(row), "insertMonitor");
  }

  async patchMonitor(id: string, patch: MonitorPatch): Promise<StoredMonitor | undefined> {
    const row = check(
      await this.client
        .from("monitors")
        .update(monitorPatchToRow(patch))
        .eq("id", id)
        .select("*")
        .maybeSingle(),
      "patchMonitor",
    ) as MonitorRow | null;
    return row ? monitorFromRow(row) : undefined;
  }

  async deleteMonitor(id: string): Promise<void> {
    check(await this.client.from("monitors").delete().eq("id", id), "deleteMonitor");
  }

  async listDueMonitors(now: number, limit: number, userId?: string): Promise<StoredMonitor[]> {
    let q = this.client
      .from("monitors")
      .select("*")
      .eq("enabled", true)
      .lte("next_run_at", new Date(now).toISOString())
      .order("next_run_at", { ascending: true })
      .limit(limit);
    if (userId) q = q.eq("user_id", userId);
    return (check(await q, "listDueMonitors") as MonitorRow[]).map(monitorFromRow);
  }

  async claimMonitorRun(id: string, expectedNextRunAt: number, nextRunAt: number): Promise<boolean> {
    const row = check(
      await this.client
        .from("monitors")
        .update({ next_run_at: new Date(nextRunAt).toISOString() })
        .eq("id", id)
        .eq("enabled", true)
        .eq("next_run_at", new Date(expectedNextRunAt).toISOString())
        .select("id")
        .maybeSingle(),
      "claimMonitorRun",
    ) as { id: string } | null;
    return !!row;
  }

  private tokenFromRow(r: TokenRow): StoredApiToken {
    return {
      id: r.id,
      userId: r.user_id,
      name: r.name,
      prefix: r.prefix,
      hash: r.token_hash,
      scopes: r.scopes ?? ["read"],
      createdAt: ms(r.created_at) ?? 0,
      lastUsedAt: ms(r.last_used_at),
      expiresAt: ms(r.expires_at) ?? null,
    };
  }

  async listTokens(userId: string): Promise<StoredApiToken[]> {
    const rows = check(
      await this.client
        .from("api_tokens")
        .select("*")
        .eq("user_id", userId)
        .order("created_at", { ascending: false }),
      "listTokens",
    ) as TokenRow[];
    return rows.map((r) => this.tokenFromRow(r));
  }

  async insertToken(t: StoredApiToken): Promise<void> {
    check(
      await this.client.from("api_tokens").insert({
        id: t.id,
        user_id: t.userId,
        name: t.name,
        prefix: t.prefix,
        token_hash: t.hash,
        scopes: t.scopes,
        created_at: new Date(t.createdAt).toISOString(),
        expires_at: iso(t.expiresAt),
      }),
      "insertToken",
    );
  }

  async deleteToken(userId: string, id: string): Promise<StoredApiToken | undefined> {
    const row = check(
      await this.client
        .from("api_tokens")
        .delete()
        .eq("id", id)
        .eq("user_id", userId)
        .select("*")
        .maybeSingle(),
      "deleteToken",
    ) as TokenRow | null;
    return row ? this.tokenFromRow(row) : undefined;
  }

  async findTokenByHash(hash: string): Promise<StoredApiToken | undefined> {
    const row = check(
      await this.client.from("api_tokens").select("*").eq("token_hash", hash).maybeSingle(),
      "findTokenByHash",
    ) as TokenRow | null;
    return row ? this.tokenFromRow(row) : undefined;
  }

  async touchToken(id: string, at: number): Promise<void> {
    const { error } = await this.client
      .from("api_tokens")
      .update({ last_used_at: new Date(at).toISOString() })
      .eq("id", id);
    if (error) console.error(`[SupabaseStore] touchToken: ${error.message}`);
  }

  async getCache<T>(key: string): Promise<T | undefined> {
    const { data, error } = await this.client
      .from("intel_cache")
      .select("value")
      .eq("key", key)
      .gt("expires_at", new Date().toISOString())
      .maybeSingle();
    // A cache must never break a scan: treat errors (e.g. table missing) as a miss.
    if (error || !data) return undefined;
    return (data as { value: T }).value;
  }

  async setCache(key: string, value: unknown, ttlMs: number): Promise<void> {
    const { error } = await this.client.from("intel_cache").upsert({
      key,
      value,
      expires_at: new Date(Date.now() + ttlMs).toISOString(),
    });
    if (error) console.error(`[SupabaseStore] setCache ${key}: ${error.message}`);
  }
}
