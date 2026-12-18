import fs from "node:fs";
import path from "node:path";
import type { AppSettings, Scan } from "../types";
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
import type { StoredApiToken } from "../tokens";

/**
 * Single-process JSON file store for local use (`npm run dev` on your own
 * machine). Atomic write-then-rename, debounced. Not suitable for serverless:
 * the filesystem there is ephemeral and not shared between instances.
 */

interface DatabaseSchema {
  version: number;
  scans: StoredScan[];
  settings: Record<string, AppSettings>;
  domains: Record<string, VerifiedDomain[]>;
  monitors: StoredMonitor[];
  tokens: StoredApiToken[];
  updatedAt: number;
}

const EVENT_BUFFER_PER_SCAN = 2000;

export function applyQuery(list: Scan[], query?: ScanQuery): Scan[] {
  let out = [...list];
  if (query?.status && query.status !== "all") out = out.filter((s) => s.status === query.status);
  if (query?.search) {
    const q = query.search.toLowerCase();
    out = out.filter(
      (s) =>
        s.name.toLowerCase().includes(q) ||
        s.target.toLowerCase().includes(q) ||
        s.tags.some((t) => t.toLowerCase().includes(q)),
    );
  }
  out.sort((a, b) => (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0) || b.createdAt - a.createdAt);
  const offset = query?.offset ?? 0;
  const limit = query?.limit ?? 100;
  return out.slice(offset, offset + limit);
}

function toPublic(s: StoredScan): Scan {
  const { userId: _u, leaseOwner: _o, leaseUntil: _l, ...rest } = s;
  return rest;
}

export class JsonStore implements Store {
  readonly kind = "json" as const;
  private db: DatabaseSchema | null = null;
  private writeTimer: NodeJS.Timeout | null = null;
  private events = new Map<string, ScanEvent[]>();
  private seq = 0;
  private readonly file: string;

  constructor(
    dataDir = path.resolve(process.cwd(), ".data"),
    private readonly persist = true,
  ) {
    this.file = path.join(dataDir, "flibo_db.json");
  }

  private load(): DatabaseSchema {
    if (this.db) return this.db;
    let loaded: DatabaseSchema | null = null;
    if (this.persist && fs.existsSync(this.file)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(this.file, "utf-8"));
        if (parsed && Array.isArray(parsed.scans)) {
          // v1 files had a single `settings` object and scans without owners.
          const legacySettings = parsed.settings && "cveApiKey" in parsed.settings;
          loaded = {
            version: 2,
            scans: parsed.scans.map((s: StoredScan) => ({ ...s, userId: s.userId ?? "local" })),
            settings: legacySettings
              ? { local: { ...DEFAULT_SETTINGS, ...parsed.settings } }
              : (parsed.settings ?? {}),
            domains: parsed.domains ?? {},
            monitors: Array.isArray(parsed.monitors) ? parsed.monitors : [],
            tokens: Array.isArray(parsed.tokens) ? parsed.tokens : [],
            updatedAt: parsed.updatedAt ?? Date.now(),
          };
        }
      } catch (err) {
        console.error("[JsonStore] Corrupt database file — starting fresh:", err);
      }
    }
    this.db = loaded ?? {
      version: 2,
      scans: [],
      settings: {},
      domains: {},
      monitors: [],
      tokens: [],
      updatedAt: Date.now(),
    };
    return this.db;
  }

  private scheduleSave(): void {
    if (!this.persist || this.writeTimer) return;
    this.writeTimer = setTimeout(() => {
      this.writeTimer = null;
      this.saveNow();
    }, 250);
  }

  saveNow(): void {
    if (!this.persist || !this.db) return;
    try {
      fs.mkdirSync(path.dirname(this.file), { recursive: true });
      this.db.updatedAt = Date.now();
      const tmp = `${this.file}.tmp.${process.pid}`;
      fs.writeFileSync(tmp, JSON.stringify(this.db), "utf-8");
      fs.renameSync(tmp, this.file);
    } catch (err) {
      console.error("[JsonStore] Failed to persist database:", err);
    }
  }

  async listScans(userId: string, query?: ScanQuery): Promise<Scan[]> {
    return applyQuery(
      this.load()
        .scans.filter((s) => s.userId === userId)
        .map(toPublic),
      query,
    );
  }

  async getScan(id: string): Promise<StoredScan | undefined> {
    const s = this.load().scans.find((x) => x.id === id);
    return s ? { ...s } : undefined;
  }

  async insertScan(scan: StoredScan): Promise<void> {
    const db = this.load();
    db.scans = [scan, ...db.scans.filter((s) => s.id !== scan.id)];
    this.scheduleSave();
  }

  async patchScan(
    id: string,
    patch: ScanPatch,
    opts?: { onlyIfStatus?: Scan["status"] },
  ): Promise<Scan | undefined> {
    const db = this.load();
    const idx = db.scans.findIndex((s) => s.id === id);
    const current = db.scans[idx];
    if (!current) return undefined;
    if (opts?.onlyIfStatus && current.status !== opts.onlyIfStatus) return undefined;
    const next = { ...current, ...patch };
    db.scans[idx] = next;
    this.scheduleSave();
    return toPublic(next);
  }

  async deleteScan(id: string): Promise<void> {
    const db = this.load();
    db.scans = db.scans.filter((s) => s.id !== id);
    this.events.delete(id);
    this.scheduleSave();
  }

  async claimScan(id: string, owner: string, leaseMs: number): Promise<StoredScan | undefined> {
    const s = this.load().scans.find((x) => x.id === id);
    if (!s || s.status !== "running" || s.paused) return undefined;
    if (s.leaseUntil && s.leaseUntil > Date.now()) return undefined;
    s.leaseOwner = owner;
    s.leaseUntil = Date.now() + leaseMs;
    return { ...s };
  }

  async releaseScan(id: string, owner: string): Promise<void> {
    const s = this.load().scans.find((x) => x.id === id);
    if (s && s.leaseOwner === owner) {
      s.leaseOwner = null;
      s.leaseUntil = null;
    }
  }

  async appendEvents(scanId: string, events: Omit<ScanEvent, "seq">[]): Promise<void> {
    const list = this.events.get(scanId) ?? [];
    for (const e of events) list.push({ ...e, seq: ++this.seq });
    this.events.set(scanId, list.slice(-EVENT_BUFFER_PER_SCAN));
  }

  async listEvents(scanId: string, afterSeq: number, limit = 500): Promise<ScanEvent[]> {
    return (this.events.get(scanId) ?? []).filter((e) => e.seq > afterSeq).slice(0, limit);
  }

  async getSettings(userId: string): Promise<AppSettings> {
    return { ...DEFAULT_SETTINGS, ...this.load().settings[userId] };
  }

  async updateSettings(userId: string, partial: Partial<AppSettings>): Promise<AppSettings> {
    const db = this.load();
    db.settings[userId] = { ...DEFAULT_SETTINGS, ...db.settings[userId], ...partial };
    this.scheduleSave();
    return { ...db.settings[userId]! };
  }

  async countScansSince(userId: string, sinceMs: number): Promise<number> {
    return this.load().scans.filter((s) => s.userId === userId && s.createdAt >= sinceMs).length;
  }

  async countRunning(userId?: string): Promise<number> {
    return this.load().scans.filter(
      (s) => s.status === "running" && (!userId || s.userId === userId),
    ).length;
  }

  async deleteScansBefore(userId: string, beforeMs: number): Promise<number> {
    const db = this.load();
    const before = db.scans.length;
    db.scans = db.scans.filter((s) => s.userId !== userId || s.pinned || s.createdAt >= beforeMs);
    const deleted = before - db.scans.length;
    if (deleted) this.scheduleSave();
    return deleted;
  }

  async listDomains(userId: string): Promise<VerifiedDomain[]> {
    return [...(this.load().domains[userId] ?? [])];
  }

  async upsertDomain(userId: string, domain: string, token: string): Promise<VerifiedDomain> {
    const db = this.load();
    const list = db.domains[userId] ?? [];
    const existing = list.find((d) => d.domain === domain);
    if (existing) return { ...existing };
    const created: VerifiedDomain = { domain, token, verifiedAt: null, createdAt: Date.now() };
    db.domains[userId] = [...list, created];
    this.scheduleSave();
    return created;
  }

  async markDomainVerified(userId: string, domain: string): Promise<void> {
    const d = (this.load().domains[userId] ?? []).find((x) => x.domain === domain);
    if (d) {
      d.verifiedAt = Date.now();
      this.scheduleSave();
    }
  }

  async deleteDomain(userId: string, domain: string): Promise<void> {
    const db = this.load();
    db.domains[userId] = (db.domains[userId] ?? []).filter((d) => d.domain !== domain);
    this.scheduleSave();
  }

  async listMonitors(userId: string): Promise<StoredMonitor[]> {
    return this.load()
      .monitors.filter((m) => m.userId === userId)
      .sort((a, b) => b.createdAt - a.createdAt)
      .map((m) => ({ ...m }));
  }

  async getMonitor(id: string): Promise<StoredMonitor | undefined> {
    const m = this.load().monitors.find((x) => x.id === id);
    return m ? { ...m } : undefined;
  }

  async insertMonitor(monitor: StoredMonitor): Promise<void> {
    const db = this.load();
    db.monitors = [monitor, ...db.monitors.filter((m) => m.id !== monitor.id)];
    this.scheduleSave();
  }

  async patchMonitor(id: string, patch: MonitorPatch): Promise<StoredMonitor | undefined> {
    const db = this.load();
    const idx = db.monitors.findIndex((m) => m.id === id);
    const current = db.monitors[idx];
    if (!current) return undefined;
    const next = { ...current, ...patch };
    db.monitors[idx] = next;
    this.scheduleSave();
    return { ...next };
  }

  async deleteMonitor(id: string): Promise<void> {
    const db = this.load();
    db.monitors = db.monitors.filter((m) => m.id !== id);
    this.scheduleSave();
  }

  async listDueMonitors(now: number, limit: number, userId?: string): Promise<StoredMonitor[]> {
    return this.load()
      .monitors.filter((m) => m.enabled && m.nextRunAt <= now && (!userId || m.userId === userId))
      .sort((a, b) => a.nextRunAt - b.nextRunAt)
      .slice(0, limit)
      .map((m) => ({ ...m }));
  }

  async claimMonitorRun(id: string, expectedNextRunAt: number, nextRunAt: number): Promise<boolean> {
    const m = this.load().monitors.find((x) => x.id === id);
    if (!m || !m.enabled || m.nextRunAt !== expectedNextRunAt) return false;
    m.nextRunAt = nextRunAt;
    this.scheduleSave();
    return true;
  }

  async listTokens(userId: string): Promise<StoredApiToken[]> {
    return this.load()
      .tokens.filter((t) => t.userId === userId)
      .sort((a, b) => b.createdAt - a.createdAt)
      .map((t) => ({ ...t }));
  }

  async insertToken(token: StoredApiToken): Promise<void> {
    this.load().tokens.push(token);
    this.scheduleSave();
  }

  async deleteToken(userId: string, id: string): Promise<StoredApiToken | undefined> {
    const db = this.load();
    const found = db.tokens.find((t) => t.id === id && t.userId === userId);
    if (!found) return undefined;
    db.tokens = db.tokens.filter((t) => t !== found);
    this.scheduleSave();
    return { ...found };
  }

  async findTokenByHash(hash: string): Promise<StoredApiToken | undefined> {
    const t = this.load().tokens.find((x) => x.hash === hash);
    return t ? { ...t } : undefined;
  }

  async touchToken(id: string, at: number): Promise<void> {
    const t = this.load().tokens.find((x) => x.id === id);
    if (t) {
      t.lastUsedAt = at;
      this.scheduleSave();
    }
  }

  // Intel cache: memory first, then one file per key under .data/cache (kept out
  // of the main database file because feeds can be large).
  private cache = new Map<string, { value: unknown; expiresAt: number }>();

  private cacheFile(key: string): string {
    return path.join(path.dirname(this.file), "cache", `${key.replace(/[^a-z0-9._-]/gi, "_")}.json`);
  }

  async getCache<T>(key: string): Promise<T | undefined> {
    let entry = this.cache.get(key);
    if (!entry && this.persist) {
      try {
        entry = JSON.parse(fs.readFileSync(this.cacheFile(key), "utf-8"));
        if (entry) this.cache.set(key, entry);
      } catch {
        /* missing or unreadable: treat as a miss */
      }
    }
    if (!entry || entry.expiresAt < Date.now()) return undefined;
    return entry.value as T;
  }

  async setCache(key: string, value: unknown, ttlMs: number): Promise<void> {
    const entry = { value, expiresAt: Date.now() + ttlMs };
    this.cache.set(key, entry);
    if (!this.persist) return;
    try {
      const file = this.cacheFile(key);
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, JSON.stringify(entry), "utf-8");
    } catch (err) {
      console.error("[JsonStore] Cache write failed:", err);
    }
  }
}
