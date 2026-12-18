import { createClient, type SupabaseClient } from "@supabase/supabase-js";

/**
 * Browser Supabase client, used only for authentication. All data goes
 * through Flibo's own /api, which verifies the session token.
 *
 * When the VITE_SUPABASE_* variables are absent Flibo runs in local mode:
 * no sign-in, a single implicit operator, data in .data/flibo_db.json.
 */

const url = import.meta.env["VITE_SUPABASE_URL"] as string | undefined;
const key = (import.meta.env["VITE_SUPABASE_PUBLISHABLE_KEY"] ??
  import.meta.env["VITE_SUPABASE_ANON_KEY"]) as string | undefined;

let client: SupabaseClient | null = null;

export function authEnabled(): boolean {
  return !!(url && key);
}

export function getSupabase(): SupabaseClient | null {
  if (!authEnabled() || typeof window === "undefined") return null;
  if (!client) {
    client = createClient(url!, key!, {
      auth: {
        persistSession: true,
        autoRefreshToken: true,
        detectSessionInUrl: true,
        flowType: "pkce",
      },
    });
  }
  return client;
}

export async function getAccessToken(): Promise<string | null> {
  const sb = getSupabase();
  if (!sb) return null;
  const { data } = await sb.auth.getSession();
  return data.session?.access_token ?? null;
}
