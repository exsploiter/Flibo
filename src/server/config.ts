/**
 * Runtime configuration, read from the environment on every call so tests and
 * serverless cold starts always see the current values.
 *
 * Two modes:
 *  - local:  no Supabase configured. JSON file store, single implicit operator,
 *            no target restrictions (you are scanning from your own machine).
 *  - public: Supabase configured. Every request is authenticated, targets are
 *            restricted to demo hosts and domains the user has verified, and
 *            per-user / global rate limits apply.
 */

function env(name: string): string | undefined {
  const v = process.env[name];
  return v && v.trim() ? v.trim() : undefined;
}

function intEnv(name: string, fallback: number): number {
  const v = env(name);
  const n = v ? parseInt(v, 10) : NaN;
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

/** Hosts that explicitly permit security scanning and are safe to offer in a public demo. */
const DEFAULT_DEMO_TARGETS = [
  "scanme.nmap.org",
  "testphp.vulnweb.com",
  "testasp.vulnweb.com",
  "testhtml5.vulnweb.com",
  "demo.testfire.net",
];

export const serverConfig = {
  get supabaseUrl() {
    return env("SUPABASE_URL") ?? env("VITE_SUPABASE_URL");
  },
  get supabaseServiceKey() {
    return env("SUPABASE_SERVICE_ROLE_KEY") ?? env("SUPABASE_SECRET_KEY");
  },
  /** Public mode is on whenever Supabase is configured, or when forced for testing. */
  get publicMode(): boolean {
    if (env("FLIBO_MODE") === "local") return false;
    if (env("FLIBO_MODE") === "public") return true;
    return !!(this.supabaseUrl && this.supabaseServiceKey);
  },
  get useSupabase(): boolean {
    return !!(this.supabaseUrl && this.supabaseServiceKey);
  },
  /** Shared secret that authorizes the internal step-chaining endpoint. */
  get workerSecret(): string {
    return env("FLIBO_WORKER_SECRET") ?? env("SUPABASE_SERVICE_ROLE_KEY") ?? "flibo-local-worker";
  },
  /** Running on Vercel (or another platform that freezes functions after the response). */
  get serverless(): boolean {
    return !!env("VERCEL") || env("FLIBO_SERVERLESS") === "1";
  },
  /** OpenAI-compatible LLM for AI summaries. Groq by default. */
  get llm() {
    const groqKey = env("GROQ_API_KEY");
    return {
      apiKey: env("LLM_API_KEY") ?? groqKey,
      baseUrl: (env("LLM_BASE_URL") ?? "https://api.groq.com/openai/v1").replace(/\/$/, ""),
      model: env("LLM_MODEL"),
    };
  },
  /** Operator-wide NVD API key, used when a user hasn't set their own. */
  get nvdApiKey() {
    return env("NVD_API_KEY");
  },
  /**
   * Authorizes the scheduler endpoint (/api/internal/cron). Vercel Cron sends
   * CRON_SECRET as a bearer token; pg_cron or any external pinger can send the same.
   */
  get cronSecret(): string | undefined {
    return env("FLIBO_CRON_SECRET") ?? env("CRON_SECRET");
  },
  /** Public URL of the app, used for links in alerts. Falls back to the request origin. */
  get publicUrl(): string | undefined {
    return env("FLIBO_PUBLIC_URL")?.replace(/\/$/, "");
  },
  get vercelBypassSecret() {
    return env("VERCEL_AUTOMATION_BYPASS_SECRET");
  },
  get demoTargets(): string[] {
    const v = env("FLIBO_DEMO_TARGETS");
    return (v ? v.split(",") : DEFAULT_DEMO_TARGETS)
      .map((h) => h.trim().toLowerCase())
      .filter(Boolean);
  },
  get limits() {
    return {
      maxActivePerUser: intEnv("FLIBO_MAX_ACTIVE_PER_USER", 1),
      maxScansPerDay: intEnv("FLIBO_MAX_SCANS_PER_DAY", 10),
      maxActiveGlobal: intEnv("FLIBO_MAX_ACTIVE_GLOBAL", 8),
      maxCustomPorts: intEnv("FLIBO_MAX_CUSTOM_PORTS", 100),
      maxTargetsPerLaunch: intEnv("FLIBO_MAX_TARGETS_PER_LAUNCH", 5),
      /** AI calls per user per window (summary + explain share it). */
      maxAiPerWindow: intEnv("FLIBO_MAX_AI_PER_USER", 5),
      /** AI calls across all users per window: guest sign-ins are free, so a per-user cap alone can be sidestepped. */
      maxAiGlobalPerWindow: intEnv("FLIBO_MAX_AI_GLOBAL", 100),
      aiWindowHours: intEnv("FLIBO_AI_WINDOW_HOURS", 6),
      maxMonitorsPerUser: intEnv("FLIBO_MAX_MONITORS_PER_USER", 3),
      maxTokensPerUser: intEnv("FLIBO_MAX_TOKENS_PER_USER", 10),
      apiRequestsPerMinute: intEnv("FLIBO_API_RATE_PER_MINUTE", 120),
    };
  },
};

export type ServerMode = "local" | "public";

export function serverMode(): ServerMode {
  return serverConfig.publicMode ? "public" : "local";
}
