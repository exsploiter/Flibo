import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import { serverConfig } from "./config";
import { getStore } from "./store";
import { hashToken, looksLikeToken, TOKEN_PREFIX, type StoredApiToken, type TokenScope } from "./tokens";

export const LOCAL_USER_ID = "local";

export interface AuthUser {
  id: string;
  isAnonymous: boolean;
  email?: string | undefined;
  /** How the request authenticated: a browser session or an API token. */
  via?: "session" | "token" | undefined;
  tokenId?: string | undefined;
  scopes?: TokenScope[] | undefined;
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    public code = "error",
  ) {
    super(message);
  }
}

let authClient: SupabaseClient | null = null;
function getAuthClient(): SupabaseClient {
  if (!authClient) {
    authClient = createClient(serverConfig.supabaseUrl!, serverConfig.supabaseServiceKey!, {
      auth: { persistSession: false, autoRefreshToken: false },
    });
  }
  return authClient;
}

// Short-lived verification cache: clients poll scan status every second, and
// we don't want an Auth round-trip on every poll.
const cache = new Map<string, { user: AuthUser; until: number }>();
const CACHE_MS = 60_000;

function bearer(request: Request): string | null {
  const h = request.headers.get("authorization") ?? "";
  const m = h.match(/^Bearer\s+(.+)$/i);
  return m?.[1]?.trim() || null;
}

// API tokens: lookups are cached briefly; revoking a token evicts it at once
// on this instance (other serverless instances notice within TOKEN_CACHE_MS).
const tokenCache = new Map<string, { token: StoredApiToken; until: number }>();
const TOKEN_CACHE_MS = 30_000;
const TOUCH_EVERY_MS = 60_000;

export function forgetToken(hash: string): void {
  tokenCache.delete(hash);
}

async function userFromApiToken(raw: string): Promise<AuthUser> {
  if (!looksLikeToken(raw)) throw new ApiError(401, "Malformed API token", "invalid_token");
  const hash = hashToken(raw);
  const cached = tokenCache.get(hash);
  let token = cached && cached.until > Date.now() ? cached.token : undefined;
  if (!token) {
    token = await getStore().findTokenByHash(hash);
    if (!token) throw new ApiError(401, "Invalid or revoked API token", "invalid_token");
    if (tokenCache.size > 5000) tokenCache.clear();
    tokenCache.set(hash, { token, until: Date.now() + TOKEN_CACHE_MS });
  }
  if (token.expiresAt !== null && token.expiresAt <= Date.now())
    throw new ApiError(401, "This API token has expired", "token_expired");

  // Record use, at most once a minute per token.
  const now = Date.now();
  if (!token.lastUsedAt || now - token.lastUsedAt > TOUCH_EVERY_MS) {
    token.lastUsedAt = now;
    await getStore().touchToken(token.id, now).catch(() => {});
  }
  return { id: token.userId, isAnonymous: false, via: "token", tokenId: token.id, scopes: token.scopes };
}

/**
 * Resolve the calling user. An `flb_` bearer token authenticates as its owner
 * in any mode. Otherwise local mode has a single implicit operator and public
 * mode requires a valid Supabase access token.
 */
export async function requireUser(request: Request): Promise<AuthUser> {
  const presented = bearer(request);
  if (presented?.startsWith(TOKEN_PREFIX)) return userFromApiToken(presented);
  if (!serverConfig.publicMode) return { id: LOCAL_USER_ID, isAnonymous: false, via: "session" };
  if (!serverConfig.useSupabase)
    throw new ApiError(503, "Authentication is not configured on this server", "auth_unconfigured");

  const token = bearer(request);
  if (!token) throw new ApiError(401, "Sign in to use Flibo", "unauthenticated");

  const hit = cache.get(token);
  if (hit && hit.until > Date.now()) return hit.user;

  const { data, error } = await getAuthClient().auth.getUser(token);
  if (error || !data.user)
    throw new ApiError(401, "Your session has expired — sign in again", "unauthenticated");

  const user: AuthUser = {
    id: data.user.id,
    isAnonymous: !!data.user.is_anonymous,
    email: data.user.email,
    via: "session",
  };
  if (cache.size > 5000) cache.clear();
  cache.set(token, { user, until: Date.now() + CACHE_MS });
  return user;
}
