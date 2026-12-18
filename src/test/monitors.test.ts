import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHmac } from "node:crypto";

// No network: DNS is stubbed and every alert delivery is captured instead of sent.
const deliveries: { url: string; body: string; headers: Record<string, string> }[] = [];
let deliveryStatus = 200;

vi.mock("../server/net", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../server/net")>();
  return {
    ...actual,
    resolvePublic: vi.fn(async () => ["93.184.215.14"]),
    scanFetch: vi.fn(async (url: string | URL, init?: RequestInit) => {
      deliveries.push({
        url: String(url),
        body: String(init?.body ?? ""),
        headers: (init?.headers ?? {}) as Record<string, string>,
      });
      return new Response("ok", { status: deliveryStatus });
    }),
  };
});

import { JsonStore } from "../server/store/json";
import { setStore, type StoredMonitor } from "../server/store";
import { AGENT_RUNNERS, type AgentRunner } from "../server/agents";
import { handleApiRequest } from "../server/api";
import { INTERVAL_MS, nextRunAfter, runDueMonitors } from "../server/monitors";
import {
  buildAlertPayload,
  formatDiscord,
  formatSlack,
  validateDiscordUrl,
  validateSlackUrl,
  validateWebhookUrl,
} from "../server/alerts";
import type { Finding, Monitor, Scan, Severity } from "../server/types";

const BASE = "http://localhost:3000";
const SLACK = "https://hooks.slack.com/services/T000/B000/abcdefghijklmnop";
const DISCORD = "https://discord.com/api/webhooks/123456/abc_DEF-ghi";

function call(path: string, init?: RequestInit & { json?: unknown }) {
  const { json, ...rest } = init ?? {};
  return handleApiRequest(
    new Request(`${BASE}${path}`, {
      ...rest,
      ...(json !== undefined
        ? { body: JSON.stringify(json), headers: { "Content-Type": "application/json", ...(rest.headers ?? {}) } }
        : {}),
    }),
  );
}

async function waitFor<T>(fn: () => Promise<T | undefined>, ms = 5000): Promise<T> {
  const start = Date.now();
  while (Date.now() - start < ms) {
    const v = await fn();
    if (v) return v;
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error("timed out waiting for condition");
}

const finding = (port: number, severity: Severity): Finding => ({
  id: `f-${port}-${Math.random().toString(36).slice(2)}`,
  agent: "port-scan",
  kind: "port",
  severity,
  title: `Port ${port} open`,
  port,
  tags: [],
  note: "",
});

let store: JsonStore;
const realRunners = { ...AGENT_RUNNERS };
let portFindings: Finding[] = [];

beforeEach(() => {
  delete process.env["FLIBO_MODE"];
  delete process.env["FLIBO_CRON_SECRET"];
  deliveries.length = 0;
  deliveryStatus = 200;
  store = new JsonStore("unused", false);
  setStore(store);
  portFindings = [];
  for (const id of Object.keys(AGENT_RUNNERS)) {
    AGENT_RUNNERS[id] = (async () => (id === "port-scan" ? portFindings.map((f) => ({ ...f })) : [])) as AgentRunner;
  }
});

afterEach(() => {
  Object.assign(AGENT_RUNNERS, realRunners);
  setStore(null);
  delete process.env["FLIBO_MODE"];
  delete process.env["FLIBO_CRON_SECRET"];
});

const createMonitor = async (body: Record<string, unknown> = {}) => {
  const res = await call("/api/monitors", {
    method: "POST",
    json: { targets: ["example.com"], interval: "daily", config: { agents: ["port-scan"] }, ...body },
  });
  return { res, monitor: (await res.json()) as Monitor };
};

/** Wait for every scan of a monitor run to finish, alert included. */
const settle = async (monitorId: string, runs: number) =>
  waitFor(async () => {
    const scans = (await store.listScans("local", { limit: 500 })).filter((s) => s.monitorId === monitorId);
    const done = scans.filter((s) => s.status === "complete" && s.alert);
    return scans.length === runs && done.length === runs ? scans.sort((a, b) => a.createdAt - b.createdAt) : undefined;
  });

/** Make the monitor due again and tick the scheduler. */
const tickDue = async (monitorId: string) => {
  await store.patchMonitor(monitorId, { nextRunAt: Date.now() - 1000 });
  return runDueMonitors(BASE);
};

describe("scheduling", () => {
  it("advances to the next slot and skips slots missed while no scheduler ran", () => {
    const day = INTERVAL_MS.daily;
    const t0 = 1_000_000_000_000;
    expect(nextRunAfter("daily", t0, t0 + 10)).toBe(t0 + day);
    expect(nextRunAfter("daily", t0, t0 + 3.5 * day)).toBe(t0 + 4 * day);
    expect(nextRunAfter("daily", t0 + day, t0)).toBe(t0 + day); // not due yet
  });

  it("validates monitors; public mode refuses hourly and unverified targets", async () => {
    expect((await createMonitor({ interval: "every-minute" })).res.status).toBe(400);
    expect((await createMonitor({ targets: [] })).res.status).toBe(400);
    const ok = await createMonitor({ interval: "hourly" });
    expect(ok.res.status).toBe(201);
    expect(ok.monitor).toMatchObject({ enabled: true, alertMinSeverity: "high", targets: ["example.com"] });

    process.env["FLIBO_MODE"] = "public";
    const { createMonitor: create } = await import("../server/monitors");
    await expect(create("u1", { targets: ["scanme.nmap.org"], interval: "hourly" })).rejects.toMatchObject({
      code: "invalid_request",
    });
    await expect(create("u1", { targets: ["example.com"], interval: "daily" })).rejects.toMatchObject({
      code: "target_not_verified",
    });
    for (let i = 0; i < 3; i++) await create("u1", { targets: ["scanme.nmap.org"], interval: "daily" });
    await expect(create("u1", { targets: ["scanme.nmap.org"], interval: "daily" })).rejects.toMatchObject({
      code: "too_many_monitors",
    });
  });

  it("concurrent ticks launch a due monitor exactly once", async () => {
    const { monitor } = await createMonitor();
    const results = await Promise.all([runDueMonitors(BASE), runDueMonitors(BASE), runDueMonitors(BASE)]);
    expect(results.reduce((n, r) => n + r.launched, 0)).toBe(1);
    const m = (await store.getMonitor(monitor.id))!;
    expect(m.nextRunAt).toBeGreaterThan(Date.now() + INTERVAL_MS.daily - 60_000);
    expect(m.lastScanIds).toHaveLength(1);
    const scan = (await store.getScan(m.lastScanIds![0]!))!;
    expect(scan.monitorId).toBe(monitor.id);
    expect(scan.tags).toContain("monitor");
    // Not due any more.
    expect((await runDueMonitors(BASE)).due).toBe(0);
  });

  it("skips a slot while the previous run is still going, and records launch errors", async () => {
    const { monitor } = await createMonitor();
    await store.patchMonitor(monitor.id, { lastScanIds: ["scan-busy"] });
    await store.insertScan({
      id: "scan-busy", userId: "local", name: "busy", target: "example.com", targets: ["example.com"],
      tags: [], config: monitor.config, status: "running", paused: true, createdAt: Date.now(), agents: [], findings: [],
    });
    expect(await runDueMonitors(BASE)).toMatchObject({ due: 1, launched: 0, skipped: 1 });

    const broken: StoredMonitor = { ...(await store.getMonitor(monitor.id))!, id: "mon-broken", targets: ["  "], nextRunAt: 0, lastScanIds: [] };
    await store.insertMonitor(broken);
    expect(await runDueMonitors(BASE)).toMatchObject({ failed: 1 });
    expect((await store.getMonitor("mon-broken"))!.lastError).toMatch(/target/i);
  });

  it("disabled monitors never run; run-now works regardless of schedule", async () => {
    const { monitor } = await createMonitor();
    await call(`/api/monitors/${monitor.id}`, { method: "PATCH", json: { enabled: false } });
    expect((await runDueMonitors(BASE)).due).toBe(0);
    const res = await call(`/api/monitors/${monitor.id}/run`, { method: "POST" });
    expect(res.status).toBe(201);
    expect((await res.json()).scanIds).toHaveLength(1);
    expect((await call(`/api/monitors/nope/run`, { method: "POST" })).status).toBe(404);
    expect((await call(`/api/monitors/${monitor.id}`, { method: "DELETE" })).status).toBe(200);
    expect(await (await call("/api/monitors")).json()).toEqual([]);
  });
});

describe("cron endpoint", () => {
  it("requires the cron or worker secret", async () => {
    process.env["FLIBO_CRON_SECRET"] = "cron-secret-value";
    expect((await call("/api/internal/cron", { method: "POST" })).status).toBe(401);
    expect(
      (await call("/api/internal/cron", { headers: { Authorization: "Bearer wrong" } })).status,
    ).toBe(401);
    const ok = await call("/api/internal/cron", { headers: { Authorization: "Bearer cron-secret-value" } });
    expect(ok.status).toBe(200);
    expect(await ok.json()).toMatchObject({ due: 0, launched: 0 });
  });
});

describe("alerts", () => {
  it("validates channel URLs", () => {
    expect(validateSlackUrl(SLACK)).toBeNull();
    expect(validateSlackUrl("https://evil.example/hooks.slack.com/services/x")).not.toBeNull();
    expect(validateDiscordUrl(DISCORD)).toBeNull();
    expect(validateDiscordUrl("https://discord.com.evil.io/api/webhooks/1/x")).not.toBeNull();
    expect(validateWebhookUrl("http://localhost:9000/hook")).toBeNull(); // local mode
    process.env["FLIBO_MODE"] = "public";
    expect(validateWebhookUrl("http://example.com/hook")).not.toBeNull();
    expect(validateWebhookUrl("https://user:pw@example.com/hook")).not.toBeNull();
    expect(validateWebhookUrl("https://example.com/hook")).toBeNull();
  });

  it("stores channels masked, rejects bad URLs, and signs generic webhooks", async () => {
    expect((await call("/api/settings", { method: "PUT", json: { slackWebhookUrl: "https://x.io/a" } })).status).toBe(400);
    const saved = await (
      await call("/api/settings", { method: "PUT", json: { slackWebhookUrl: SLACK, webhookUrl: "https://example.com/hook" } })
    ).json();
    expect(saved.slackWebhookUrl).not.toContain("abcdefghijklmnop".slice(0, 8));
    expect(saved.slackWebhookUrl).toContain("••••");
    expect(saved.webhookSecret).toBe("set");
    // Echoing masked values back changes nothing.
    await call("/api/settings", { method: "PUT", json: saved });
    const real = await store.getSettings("local");
    expect(real.slackWebhookUrl).toBe(SLACK);
    expect(real.webhookSecret).toMatch(/^whsec_/);

    const test = await (await call("/api/alerts/test", { method: "POST" })).json();
    expect(test).toMatchObject({ sent: ["slack", "webhook"], failed: {} });
    const hook = deliveries.find((d) => d.url === "https://example.com/hook")!;
    const expected = `sha256=${createHmac("sha256", real.webhookSecret!).update(hook.body).digest("hex")}`;
    expect(hook.headers["X-Flibo-Signature"]).toBe(expected);
    expect(hook.headers["X-Flibo-Event"]).toBe("test");

    // Rotating returns the new secret once.
    const rotated = await (await call("/api/alerts/secret", { method: "POST" })).json();
    expect(rotated.webhookSecret).not.toBe(real.webhookSecret);
  });

  it("reports failed channels without failing the others", async () => {
    await call("/api/settings", { method: "PUT", json: { slackWebhookUrl: SLACK, discordWebhookUrl: DISCORD } });
    deliveryStatus = 404;
    const res = await (await call("/api/alerts/test", { method: "POST" })).json();
    expect(res.sent).toEqual([]);
    expect(res.failed).toEqual({ slack: "HTTP 404", discord: "HTTP 404" });
    expect(deliveries).toHaveLength(2); // 404 is not retried
  });

  it("alerts on the baseline, stays quiet when nothing changes, then reports only what's new", async () => {
    await call("/api/settings", { method: "PUT", json: { slackWebhookUrl: SLACK } });
    const { monitor } = await createMonitor({ alertMinSeverity: "high", alertOnResolved: true });

    // Run 1: baseline. One high (alerted), one medium (below threshold).
    portFindings = [finding(22, "high"), finding(8080, "medium")];
    await runDueMonitors(BASE);
    let scans = await settle(monitor.id, 1);
    expect(scans[0]!.alert).toMatchObject({ sent: ["slack"] });
    let body = JSON.parse(deliveries.at(-1)!.body);
    expect(body.text).toBe("First scan of example.com: 1 new finding");
    expect(JSON.stringify(body)).toContain("Port 22 open");
    expect(JSON.stringify(body)).not.toContain("Port 8080");

    // Run 2: same results → nothing sent.
    const before = deliveries.length;
    await tickDue(monitor.id);
    scans = await settle(monitor.id, 2);
    expect(scans[1]!.alert?.skipped).toBe(true);
    expect(deliveries.length).toBe(before);

    // Run 3: a new critical appears and 22 is gone.
    portFindings = [finding(8080, "medium"), finding(3389, "critical")];
    await tickDue(monitor.id);
    scans = await settle(monitor.id, 3);
    body = JSON.parse(deliveries.at(-1)!.body);
    expect(body.text).toBe("example.com: 1 new finding, 1 resolved");
    const text = JSON.stringify(body);
    expect(text).toContain("Port 3389 open");
    expect(text).toContain("Port 22 open"); // in the resolved list
  });

  it("formats safely: no mass mentions or injected links", () => {
    const scan = {
      id: "s1", name: "x", target: "example.com", status: "complete", findings: [
        { ...finding(1, "critical"), title: "<!channel> @everyone <https://evil|click>" },
      ],
    } as unknown as Scan;
    const p = buildAlertPayload(scan, { id: "m", name: "M", alertMinSeverity: "low" }, BASE);
    const slack = JSON.stringify(formatSlack(p));
    expect(slack).not.toContain("<!channel>");
    expect(slack).not.toContain("<https://evil");
    const discord = formatDiscord(p) as { allowed_mentions: unknown; embeds: { description: string }[] };
    expect(discord.allowed_mentions).toEqual({ parse: [] });
    expect(discord.embeds[0]!.description).not.toContain("@everyone");
  });
});
