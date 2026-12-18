import { randomUUID } from "node:crypto";
import { waitUntil } from "@vercel/functions";
import { reportError } from "./monitoring";
import { serverConfig } from "./config";
import { getStore, type ScanEvent, type StoredScan } from "./store";
import { AGENT_RUNNERS, agentTimeoutMs } from "./agents";
import { generateAttackChainGraph } from "./scanner/synthesis";
import type { Finding, ScanAgent, ScanDiff } from "./types";
import { computeDiff, pickBaseline } from "./diff";
import { alertForScan } from "./monitors";

/**
 * Durable, step-wise scan execution.
 *
 * A scan is a list of agents. Each *step* runs exactly one agent:
 *   1. claim the scan's lease (atomic; a second worker gets nothing),
 *   2. run the next queued agent with a hard time budget,
 *   3. persist its findings and logs (only if the scan is still running, so a
 *      concurrent cancel always wins),
 *   4. release the lease and schedule the next step.
 *
 * On Vercel the next step is a fresh function invocation (an internal HTTP
 * call), so no single invocation runs longer than one agent. If an invocation
 * dies mid-agent, its lease expires and the next status poll re-kicks the scan.
 * Locally, steps simply chain in-process.
 */

const MAX_AGENT_LOGS = 300;
const FLUSH_INTERVAL_MS = 700;
const CANCEL_CHECK_MS = 2500;

function ts(): string {
  return new Date().toTimeString().slice(0, 8);
}

export type StepResult = "ran" | "finalized" | "skipped";

export async function runScanStep(scanId: string, origin: string): Promise<StepResult> {
  const store = getStore();
  const peek = await store.getScan(scanId);
  if (!peek) return "skipped";

  const owner = randomUUID();
  const scan = await store.claimScan(scanId, owner, agentTimeoutMs(peek.config.intensity) + 30_000);
  if (!scan) return "skipped";

  let result: StepResult = "ran";
  try {
    const next = scan.agents.find((a) => a.status === "running" || a.status === "queued");
    if (next) {
      await runAgent(scan, next);
    }
    const after = await store.getScan(scanId);
    if (
      after &&
      after.status === "running" &&
      !after.agents.some((a) => a.status === "running" || a.status === "queued")
    ) {
      await finalizeScan(after, origin);
      result = "finalized";
    }
  } catch (err) {
    console.error(`[worker] step failed for ${scanId}:`, err);
    reportError(err, { tags: { source: "worker", stage: "step" }, extra: { scanId } });
  } finally {
    await store.releaseScan(scanId, owner).catch(() => {});
  }

  if (result === "ran") {
    const after = await store.getScan(scanId);
    if (after && after.status === "running" && !after.paused) scheduleStep(scanId, origin);
  }
  if (result === "finalized") await promoteQueued(scan.userId, origin);
  return result;
}

async function runAgent(scan: StoredScan, agent: ScanAgent): Promise<void> {
  const store = getStore();
  const runner = AGENT_RUNNERS[agent.id];
  const pending: Omit<ScanEvent, "seq">[] = [];
  const newLogs: string[] = [];
  let lastProgress = -1;
  let stopped = false;
  let lastCancelCheck = Date.now();

  const push = (type: ScanEvent["type"], data: unknown) =>
    pending.push({ type, data, at: Date.now() });

  const flush = async () => {
    if (pending.length) {
      const batch = pending.splice(0, pending.length);
      await store
        .appendEvents(scan.id, batch)
        .catch((err) => console.error("[worker] event flush failed:", err));
    }
    if (Date.now() - lastCancelCheck > CANCEL_CHECK_MS) {
      lastCancelCheck = Date.now();
      const s = await store.getScan(scan.id).catch(() => undefined);
      if (!s || s.status !== "running") stopped = true;
    }
  };

  const onLog = (line: string) => {
    const formatted =
      line.startsWith("[") && /^\[\d\d:\d\d:\d\d\]/.test(line) ? line : `[${ts()}] ${line}`;
    newLogs.push(formatted);
    push("log", { agentId: agent.id, line: formatted });
  };
  const onProgress = (pct: number) => {
    const p = Math.max(0, Math.min(99, Math.round(pct)));
    if (p === lastProgress) return;
    lastProgress = p;
    push("progress", { agentId: agent.id, progress: p });
  };

  // Mark running
  const runningAgents = scan.agents.map((a) =>
    a.id === agent.id ? { ...a, status: "running" as const, progress: 0, error: undefined } : a,
  );
  const marked = await store.patchScan(
    scan.id,
    { agents: runningAgents },
    { onlyIfStatus: "running" },
  );
  if (!marked) return; // cancelled in the meantime
  push("agent", { agentId: agent.id, status: "running" });

  const flusher = setInterval(() => void flush(), FLUSH_INTERVAL_MS);
  let findings: Finding[] = [];
  let error: string | undefined;

  try {
    if (!runner) {
      onLog(`[${agent.name}] Unknown agent — skipped`);
    } else {
      onLog(`[${agent.name}] Initializing probe against target: ${scan.target}`);
      const settings = await store.getSettings(scan.userId);
      const budget = agentTimeoutMs(scan.config.intensity);
      let timer: NodeJS.Timeout | undefined;
      const timeout = new Promise<"timeout">((resolve) => {
        timer = setTimeout(() => resolve("timeout"), budget);
      });
      const outcome = await Promise.race([
        runner({
          scan,
          priorFindings: scan.findings,
          settings,
          onLog,
          onProgress,
          shouldStop: () => stopped,
        }),
        timeout,
      ]).finally(() => clearTimeout(timer));

      if (outcome === "timeout") {
        stopped = true;
        error = `Timed out after ${Math.round(budget / 1000)}s`;
        onLog(`[${agent.name}] TIMEOUT: agent exceeded its ${Math.round(budget / 1000)}s budget`);
      } else {
        findings = outcome;
        onLog(
          `[${agent.name}] Complete — ${findings.length} finding${findings.length === 1 ? "" : "s"}`,
        );
      }
    }
  } catch (err) {
    error = err instanceof Error ? err.message : String(err);
    onLog(`[${agent.name}] ERROR: ${error}`);
  } finally {
    clearInterval(flusher);
  }

  // Persist results against the freshest copy of the scan.
  const latest = await store.getScan(scan.id);
  if (!latest || latest.status !== "running") {
    await flush();
    return;
  }
  const seen = new Set(latest.findings.map((f) => f.id));
  const merged = [...latest.findings, ...findings.filter((f) => !seen.has(f.id))];
  const status = error ? "failed" : "complete";
  const agents = latest.agents.map((a) =>
    a.id === agent.id
      ? {
          ...a,
          status: status as ScanAgent["status"],
          progress: error ? Math.max(lastProgress, 0) : 100,
          error,
          logs: [...a.logs, ...newLogs].slice(-MAX_AGENT_LOGS),
        }
      : a,
  );
  await store.patchScan(scan.id, { agents, findings: merged }, { onlyIfStatus: "running" });
  push("agent", { agentId: agent.id, status, error, findingsCount: findings.length });
  if (findings.length) push("findings", { agentId: agent.id, count: findings.length });
  await flush();
}

async function finalizeScan(scan: StoredScan, origin: string): Promise<void> {
  const store = getStore();
  const status = scan.agents.some((a) => a.status === "failed") ? "partial" : "complete";
  const graph = generateAttackChainGraph(scan.target, scan.findings);

  // Compare with the previous finished scan of the same target. Never let a
  // comparison problem stop the scan from finalizing.
  let changes: { findings?: Finding[]; diff?: ScanDiff } = {};
  try {
    const previous = await store.listScans(scan.userId, { search: scan.target, limit: 50 });
    const baseline = pickBaseline(scan, previous);
    if (baseline) {
      const { findings, diff } = computeDiff(scan, baseline);
      changes = { findings, diff };
    }
  } catch (err) {
    console.error(`[worker] diff for ${scan.id} failed:`, err);
    reportError(err, { tags: { source: "worker", stage: "diff" }, extra: { scanId: scan.id } });
  }

  const done = await store.patchScan(
    scan.id,
    { status, finishedAt: Date.now(), graph, ...changes },
    { onlyIfStatus: "running" },
  );
  if (done) {
    await store.appendEvents(scan.id, [
      { type: "status", data: { status, paused: false }, at: Date.now() },
    ]);
    // Scheduled scans alert on what changed. Awaited (it never throws) so the
    // delivery isn't cut off when a serverless invocation ends.
    if (scan.monitorId) await alertForScan({ ...scan, ...done }, origin);
  }
}

/**
 * Start the user's oldest queued scan if they have a free slot. Queued scans
 * come from multi-target launches, which run one host at a time. Called when a
 * scan finishes or is cancelled, and from list/event polls so that a lost
 * hand-off (function killed between finishing one host and starting the next)
 * heals on its own. The status-conditional patch makes concurrent calls safe.
 */
export async function promoteQueued(userId: string, origin: string): Promise<string | null> {
  const store = getStore();
  const queued = await store.listScans(userId, { status: "queued", limit: 200 });
  if (!queued.length) return null;

  const { maxActivePerUser, maxActiveGlobal } = serverConfig.limits;
  if ((await store.countRunning(userId)) >= maxActivePerUser) return null;
  if (serverConfig.publicMode && (await store.countRunning()) >= maxActiveGlobal) return null;

  const next = [...queued].sort(
    (a, b) => a.createdAt - b.createdAt || (a.groupIndex ?? 0) - (b.groupIndex ?? 0),
  )[0]!;
  const started = await store.patchScan(next.id, { status: "running" }, { onlyIfStatus: "queued" });
  if (!started) return null;
  await store.appendEvents(next.id, [
    { type: "status", data: { status: "running", paused: false }, at: Date.now() },
  ]);
  background(runScanStep(next.id, origin));
  return next.id;
}

/** Keep a promise alive after the response is sent (no-op wrapper off Vercel). */
export function background(p: Promise<unknown>): void {
  const guarded = p.catch((err) => {
    console.error("[worker] background task failed:", err);
    reportError(err, { tags: { source: "worker", stage: "background" } });
  });
  try {
    waitUntil(guarded);
  } catch {
    // not in a request context — the promise still runs
  }
}

/** Queue the next step of a scan. */
export function scheduleStep(scanId: string, origin: string): void {
  if (!serverConfig.serverless) {
    setTimeout(
      () => void runScanStep(scanId, origin).catch((e) => console.error("[worker]", e)),
      0,
    );
    return;
  }
  const headers: Record<string, string> = { "x-flibo-worker": serverConfig.workerSecret };
  if (serverConfig.vercelBypassSecret)
    headers["x-vercel-protection-bypass"] = serverConfig.vercelBypassSecret;
  background(
    fetch(`${origin}/api/internal/scans/${encodeURIComponent(scanId)}/step`, {
      method: "POST",
      headers,
      signal: AbortSignal.timeout(15_000),
    }).then((res) => {
      if (!res.ok)
        console.error(`[worker] step dispatch for ${scanId} returned HTTP ${res.status}`);
    }),
  );
}

/**
 * Self-healing: if a running scan has no live lease (its invocation died, or a
 * dispatch was lost), start a step now. Safe to call often — the lease makes
 * duplicate kicks harmless.
 */
export function kickIfStalled(scan: StoredScan, origin: string): void {
  if (scan.status !== "running" || scan.paused) return;
  if (scan.leaseUntil && scan.leaseUntil > Date.now()) return;
  background(runScanStep(scan.id, origin));
}
