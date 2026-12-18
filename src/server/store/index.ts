import { serverConfig } from "../config";
import { JsonStore } from "./json";
import { SupabaseStore } from "./supabase";
import type { Store } from "./types";

export type {
  MonitorPatch,
  Store,
  StoredMonitor,
  StoredScan,
  ScanEvent,
  ScanPatch,
  ScanQuery,
  VerifiedDomain,
} from "./types";
export { DEFAULT_SETTINGS } from "./types";

let instance: Store | null = null;

/** The active store: Supabase when configured, otherwise the local JSON file. */
export function getStore(): Store {
  if (instance) return instance;
  const { supabaseUrl, supabaseServiceKey } = serverConfig;
  instance =
    supabaseUrl && supabaseServiceKey
      ? new SupabaseStore(supabaseUrl, supabaseServiceKey)
      : new JsonStore();
  return instance;
}

/** Test hook: swap the store implementation. */
export function setStore(store: Store | null): void {
  instance = store;
}
