import type { Scan } from "./types";
import { getScan, updateScan, upsertScan } from "./store";
import { api, ApiRequestError, type ScanEvent } from "./api";

/**
 * Live scan feed. While a scan runs, the client polls the server's event log
 * (`/api/scans/:id/events?after=<cursor>`) and applies new log lines, progress
 * updates and agent transitions. Polling, rather than a long-lived stream,
 * works the same on a laptop and on serverless platforms that cap request
 * duration. Every value shown comes from the real engine — there is no
 * simulated fallback.
 */

interface Poller {
  cursor: number;
  timer: ReturnType<typeof setTimeout> | null;
  failures: number;
  stopped: boolean;
}

const pollers = new Map<string, Poller>();
const RUNNING_INTERVAL = 1000;
const PAUSED_INTERVAL = 4000;
const QUEUED_INTERVAL = 3000;
const MAX_BACKOFF = 15000;

async function refetch(scanId: string) {
  try {
    upsertScan(await api.getScan(scanId));
  } catch {
    // keep what we have
  }
}

function applyEvents(scanId: string, events: ScanEvent[]): boolean {
  let needsRefetch = false;
  const scan = getScan(scanId);
  if (!scan || events.length === 0) return false;

  const logs = new Map<string, string[]>();
  const progress = new Map<string, number>();
  const statuses = new Map<string, { status: string; error?: string }>();
  let scanStatus: { status?: string; paused?: boolean } | null = null;

  for (const e of events) {
    const d = e.data;
    const agentId = typeof d.agentId === "string" ? d.agentId : "";
    if (e.type === "log" && agentId && typeof d.line === "string") {
      logs.set(agentId, [...(logs.get(agentId) ?? []), d.line]);
    } else if (e.type === "progress" && agentId && typeof d.progress === "number") {
      progress.set(agentId, d.progress);
    } else if (e.type === "agent" && agentId && typeof d.status === "string") {
      statuses.set(agentId, {
        status: d.status,
        ...(typeof d.error === "string" ? { error: d.error } : {}),
      });
      if (d.status === "complete" || d.status === "failed") needsRefetch = true;
    } else if (e.type === "findings") {
      needsRefetch = true;
    } else if (e.type === "status") {
      scanStatus = {
        ...(scanStatus ?? {}),
        ...(d.status ? { status: d.status } : {}),
        ...(typeof d.paused === "boolean" ? { paused: d.paused } : {}),
      };
    }
  }

  updateScan(scanId, (s) => ({
    ...s,
    ...(scanStatus?.status ? { status: scanStatus.status as Scan["status"] } : {}),
    ...(scanStatus && typeof scanStatus.paused === "boolean" ? { paused: scanStatus.paused } : {}),
    agents: s.agents.map((a) => {
      // Finished agents already carry their persisted logs; don't replay them.
      const finished = a.status === "complete" || a.status === "failed";
      const st = statuses.get(a.id);
      const next = { ...a };
      if (!finished || st?.status === "running") {
        const l = logs.get(a.id);
        if (l) next.logs = [...a.logs, ...l].slice(-300);
        const p = progress.get(a.id);
        if (p !== undefined) next.progress = p;
      }
      if (st) {
        next.status = st.status as typeof a.status;
        if (st.status === "complete") next.progress = 100;
        if (st.error) next.error = st.error;
      }
      return next;
    }),
  }));

  return (
    needsRefetch ||
    !!(scanStatus?.status && scanStatus.status !== "running" && scanStatus.status !== "queued")
  );
}

async function tick(scanId: string) {
  const p = pollers.get(scanId);
  if (!p || p.stopped) return;
  try {
    const res = await api.getScanEvents(scanId, p.cursor);
    if (p.stopped) return;
    p.failures = 0;
    p.cursor = res.cursor;
    const refetchNeeded = applyEvents(scanId, res.events);

    if (res.status === "queued") {
      // Waiting for an earlier host of the same launch to finish.
      updateScan(scanId, (s) => (s.status === "queued" ? s : { ...s, status: "queued" }));
      schedule(scanId, QUEUED_INTERVAL);
      return;
    }
    if (res.status !== "running") {
      await refetch(scanId);
      stopRunner(scanId);
      return;
    }
    if (refetchNeeded) await refetch(scanId);
    updateScan(scanId, (s) => (s.paused === res.paused ? s : { ...s, paused: res.paused }));
    schedule(scanId, res.paused ? PAUSED_INTERVAL : RUNNING_INTERVAL);
  } catch (err) {
    if (err instanceof ApiRequestError && (err.status === 404 || err.status === 401)) {
      stopRunner(scanId);
      return;
    }
    p.failures++;
    schedule(scanId, Math.min(MAX_BACKOFF, RUNNING_INTERVAL * 2 ** p.failures));
  }
}

function schedule(scanId: string, ms: number) {
  const p = pollers.get(scanId);
  if (!p || p.stopped) return;
  p.timer = setTimeout(() => void tick(scanId), ms);
}

/** Start following a running scan (idempotent). */
export function ensureRunner(scanId: string) {
  if (typeof window === "undefined" || pollers.has(scanId)) return;
  pollers.set(scanId, { cursor: 0, timer: null, failures: 0, stopped: false });
  void tick(scanId);
}

export function stopRunner(scanId: string) {
  const p = pollers.get(scanId);
  if (!p) return;
  p.stopped = true;
  if (p.timer) clearTimeout(p.timer);
  pollers.delete(scanId);
}

export async function retryAgent(scanId: string, agentId: string) {
  upsertScan(await api.retryAgent(scanId, agentId));
  ensureRunner(scanId);
}

/** `withQueued`: also cancel the launch's hosts that haven't started yet. */
export async function cancelScan(scanId: string, withQueued = false) {
  stopRunner(scanId);
  upsertScan(await api.cancelScan(scanId, withQueued));
}

export async function togglePause(scanId: string) {
  const scan = getScan(scanId);
  const nextPaused = !scan?.paused;
  updateScan(scanId, (s) => ({ ...s, paused: nextPaused }));
  try {
    if (nextPaused) await api.pauseScan(scanId);
    else await api.resumeScan(scanId);
  } catch (err) {
    updateScan(scanId, (s) => ({ ...s, paused: !nextPaused }));
    throw err;
  }
}

/** Rough remaining-time estimate from agent progress (display only). */
export function etaSeconds(scan: Scan): number | null {
  const remaining = scan.agents
    .filter((a) => a.status === "running" || a.status === "queued")
    .reduce((acc, a) => acc + (100 - a.progress), 0);
  if (remaining <= 0) return null;
  return Math.round(remaining * 0.11);
}
