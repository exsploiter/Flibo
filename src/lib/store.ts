import { useSyncExternalStore } from "react";
import type { Scan } from "./types";
import { api, type CreateScanInput } from "./api";

/**
 * Client-side cache of the signed-in user's scans. The server is the source of
 * truth; this store only mirrors it so every view re-renders from one place.
 */

type Listener = () => void;

let state: Scan[] = [];
let loaded = false;
let loadError: string | null = null;
let inflight: Promise<void> | null = null;
let generation = 0;
const listeners = new Set<Listener>();

function emit() {
  for (const l of listeners) l();
}

function setAll(next: Scan[]) {
  state = next;
  emit();
}

export function refreshScans(): Promise<void> {
  if (typeof window === "undefined") return Promise.resolve();
  if (inflight) return inflight;
  const gen = generation;
  inflight = api
    .listScans({ limit: 200 })
    .then((scans) => {
      if (gen !== generation) return;
      loaded = true;
      loadError = null;
      // Keep richer local copies of scans that are actively streaming.
      const local = new Map(state.map((s) => [s.id, s]));
      setAll(
        scans.map((s) =>
          s.status === "running" && local.get(s.id)?.status === "running" ? local.get(s.id)! : s,
        ),
      );
    })
    .catch((err: Error) => {
      if (gen !== generation) return;
      loaded = true;
      loadError = err.message;
      emit();
    })
    .finally(() => {
      inflight = null;
    });
  return inflight;
}

/** Drop everything (e.g. on sign-out or account switch) and reload. */
export function resetStore() {
  generation++;
  state = [];
  loaded = false;
  loadError = null;
  inflight = null;
  emit();
  void refreshScans();
}

const subscribe = (l: Listener) => {
  listeners.add(l);
  if (!loaded && !inflight) void refreshScans();
  return () => listeners.delete(l);
};

const EMPTY: Scan[] = [];

export function useScans(): Scan[] {
  return useSyncExternalStore(
    subscribe,
    () => state,
    () => EMPTY,
  );
}

export function useScansStatus(): { loaded: boolean; error: string | null } {
  useSyncExternalStore(
    subscribe,
    () => state,
    () => EMPTY,
  );
  return { loaded, error: loadError };
}

export function useScan(id: string): Scan | undefined {
  const scans = useScans();
  return scans.find((s) => s.id === id);
}

export function getScan(id: string): Scan | undefined {
  return state.find((s) => s.id === id);
}

export function upsertScan(scan: Scan) {
  const exists = state.some((s) => s.id === scan.id);
  setAll(exists ? state.map((s) => (s.id === scan.id ? scan : s)) : [scan, ...state]);
}

/** Local-only update (live progress, logs). */
export function updateScan(id: string, updater: (s: Scan) => Scan) {
  setAll(state.map((s) => (s.id === id ? updater(s) : s)));
}

/** Create a scan on the server. Throws with the server's message if refused. */
export async function createScan(input: CreateScanInput): Promise<Scan> {
  const created = await api.createScan(input);
  upsertScan(created);
  addTargetHistory(input.targets);
  return created;
}

export async function deleteScan(id: string) {
  const prev = state;
  setAll(state.filter((s) => s.id !== id));
  try {
    await api.deleteScan(id);
  } catch (err) {
    setAll(prev);
    throw err;
  }
}

export async function togglePin(id: string) {
  const scan = getScan(id);
  if (!scan) return;
  const pinned = !scan.pinned;
  updateScan(id, (s) => ({ ...s, pinned }));
  try {
    await api.updateScan(id, { pinned });
  } catch (err) {
    updateScan(id, (s) => ({ ...s, pinned: !pinned }));
    throw err;
  }
}

// ---------- target history (autocomplete, per browser) ----------

const TARGETS_KEY = "flibo.targets.v1";

export function addTargetHistory(targets: string[]) {
  try {
    const prev: string[] = JSON.parse(localStorage.getItem(TARGETS_KEY) || "[]");
    localStorage.setItem(
      TARGETS_KEY,
      JSON.stringify(Array.from(new Set([...targets, ...prev])).slice(0, 30)),
    );
  } catch {
    // ignore
  }
}

export function getTargetHistory(): string[] {
  try {
    return JSON.parse(localStorage.getItem(TARGETS_KEY) || "[]") as string[];
  } catch {
    return [];
  }
}

// ---------- settings (stored server-side, per user) ----------

export interface AppSettings {
  cveApiKey: string;
  nmapBackendUrl: string;
  notifyInApp: boolean;
  notifyEmail: boolean;
  notifyEmailTo: string;
  webhookUrl?: string;
  slackWebhookUrl?: string;
  discordWebhookUrl?: string;
  /** Masked: only "set" or "" ever reaches the browser. */
  webhookSecret?: string;
  defaultProfile: string;
  retentionDays: string;
  operatorName?: string;
  clientName?: string;
  engagementName?: string;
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
  defaultProfile: "standard",
  retentionDays: "90",
  operatorName: "",
  clientName: "",
  engagementName: "",
};

export async function loadSettings(): Promise<AppSettings> {
  return { ...DEFAULT_SETTINGS, ...(await api.getSettings()) };
}

export async function saveSettings(s: AppSettings): Promise<AppSettings> {
  return { ...DEFAULT_SETTINGS, ...(await api.saveSettings(s)) };
}

/** Launch a new scan with the same targets and configuration. */
export async function rerunScan(scan: Scan): Promise<Scan> {
  const baseName = scan.name
    .replace(/\s*\(re-run\)/gi, "")
    .replace(/^Re-run — /, "")
    .trim();
  return createScan({
    name: `${baseName} (re-run)`,
    targets: scan.targets?.length ? scan.targets : [scan.target],
    tags: scan.tags,
    config: scan.config,
  });
}
