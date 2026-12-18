import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// DNS is stubbed so the suite never depends on the network.
vi.mock("../server/net", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../server/net")>();
  return {
    ...actual,
    resolvePublic: vi.fn(async (host: string) => {
      if (host.startsWith("internal.")) throw new actual.BlockedAddressError(host, "10.0.0.5");
      if (host.startsWith("nxdomain.")) throw new Error("ENOTFOUND");
      return ["93.184.215.14"];
    }),
  };
});

import { isPublicIp } from "../server/net";
import {
  assertTargetAllowed,
  assertWithinLimits,
  normalizeConfig,
  normalizeHost,
} from "../server/guard";
import { JsonStore } from "../server/store/json";
import { setStore } from "../server/store";
import { AGENT_RUNNERS, type AgentRunner } from "../server/agents";
import { handleApiRequest } from "../server/api";
import { ApiError } from "../server/auth";
import type { Finding, Scan } from "../server/types";

const BASE = "http://localhost:3000";

function call(path: string, init?: RequestInit & { json?: unknown }) {
  const { json, ...rest } = init ?? {};
  return handleApiRequest(
    new Request(`${BASE}${path}`, {
      ...rest,
      ...(json !== undefined
        ? { body: JSON.stringify(json), headers: { "Content-Type": "application/json" } }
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

function fakeFinding(agent: string, n: number): Finding {
  return {
    id: `${agent}-${n}`,
    agent,
    kind: "port",
    severity: "medium",
    title: `Fake ${agent} #${n}`,
    port: 8000 + n,
    tags: [],
    note: "",
  };
}

let store: JsonStore;
const realRunners = { ...AGENT_RUNNERS };

beforeEach(() => {
  delete process.env["FLIBO_MODE"];
  store = new JsonStore("unused", false);
  setStore(store);
  // Replace every agent with a fast fake so no real network probes run.
  for (const id of Object.keys(AGENT_RUNNERS)) {
    AGENT_RUNNERS[id] = (async ({ onLog, onProgress }) => {
      onLog(`[${id}] fake run`);
      onProgress(50);
      return [fakeFinding(id, 1)];
    }) as AgentRunner;
  }
});

afterEach(() => {
  Object.assign(AGENT_RUNNERS, realRunners);
  setStore(null);
  delete process.env["FLIBO_MODE"];
});

describe("egress guard", () => {
  it.each([
    ["8.8.8.8", true],
    ["93.184.215.14", true],
    ["127.0.0.1", false],
    ["10.1.2.3", false],
    ["172.20.0.1", false],
    ["192.168.1.1", false],
    ["169.254.169.254", false],
    ["100.64.0.1", false],
    ["0.0.0.0", false],
    ["224.0.0.1", false],
    ["2606:4700:4700::1111", true],
    ["::1", false],
    ["::", false],
    ["fe80::1", false],
    ["fd00::1", false],
    ["::ffff:127.0.0.1", false],
    ["::ffff:8.8.8.8", true],
    ["not-an-ip", false],
  ])("isPublicIp(%s) === %s", (ip, expected) => {
    expect(isPublicIp(ip)).toBe(expected);
  });

  it("normalizes hosts from URLs and host:port", () => {
    expect(normalizeHost("https://App.Example.com:8443/login")).toBe("app.example.com");
    expect(normalizeHost("example.com:80")).toBe("example.com");
    expect(normalizeHost("example.com.")).toBe("example.com");
  });
});

describe("public-mode target authorization", () => {
  beforeEach(() => {
    process.env["FLIBO_MODE"] = "public";
  });

  const rejects = async (p: Promise<unknown>, code: string) => {
    await expect(p).rejects.toBeInstanceOf(ApiError);
    await expect(p).rejects.toMatchObject({ code });
  };

  it("allows demo targets", async () => {
    await expect(assertTargetAllowed("u1", "https://scanme.nmap.org/")).resolves.toBe(
      "scanme.nmap.org",
    );
  });

  it("refuses raw IPs, CIDRs and unverified domains", async () => {
    await rejects(assertTargetAllowed("u1", "8.8.8.8"), "target_not_allowed");
    await rejects(assertTargetAllowed("u1", "10.0.0.0/24"), "target_not_allowed");
    await rejects(assertTargetAllowed("u1", "example.com"), "target_not_verified");
  });

  it("allows verified domains and their subdomains, but not lookalikes", async () => {
    await store.upsertDomain("u1", "example.com", "tok");
    await rejects(assertTargetAllowed("u1", "example.com"), "target_not_verified"); // still pending
    await store.markDomainVerified("u1", "example.com");
    await expect(assertTargetAllowed("u1", "api.example.com")).resolves.toBe("api.example.com");
    await rejects(assertTargetAllowed("u1", "evilexample.com"), "target_not_verified");
    await rejects(assertTargetAllowed("u2", "example.com"), "target_not_verified"); // other user
  });

  it("refuses verified domains that resolve to private addresses", async () => {
    await store.upsertDomain("u1", "internal.corp.com", "tok");
    await store.markDomainVerified("u1", "internal.corp.com");
    await rejects(assertTargetAllowed("u1", "internal.corp.com"), "target_not_allowed");
  });

  it("clamps scan config", () => {
    expect(normalizeConfig({ intensity: "deep" }).intensity).toBe("standard");
    expect(() => normalizeConfig({ ports: "1-65535" })).toThrow(ApiError);
    expect(normalizeConfig({ agents: ["port-scan", "rm -rf"] }).agents).toEqual(["port-scan"]);
  });

  it("enforces the per-user concurrency limit", async () => {
    await store.insertScan({ ...baseScan("s1"), userId: "u1", status: "running" });
    await expect(assertWithinLimits("u1")).rejects.toMatchObject({ code: "rate_limited" });
    await expect(assertWithinLimits("u2")).resolves.toBeUndefined();
  });

  it("requires a session for every data endpoint", async () => {
    const res = await call("/api/scans");
    expect([401, 503]).toContain(res.status);
    const cfg = await (await call("/api/config")).json();
    expect(cfg.mode).toBe("public");
    expect(cfg.demoTargets).toContain("scanme.nmap.org");
  });
});

function baseScan(id: string): Scan {
  return {
    id,
    name: id,
    target: "example.com",
    targets: ["example.com"],
    tags: [],
    config: {
      intensity: "quick",
      agents: ["port-scan"],
      ports: "top-100",
      stealth: false,
      scheduled: null,
    },
    status: "complete",
    createdAt: Date.now(),
    agents: [],
    findings: [],
  };
}

describe("scan lifecycle (local mode)", () => {
  it("runs every agent step by step and finalizes with a graph", async () => {
    const res = await call("/api/scans", {
      method: "POST",
      json: {
        target: "example.com",
        config: { intensity: "quick", agents: ["port-scan", "subdomain-enum", "ssl-deep"] },
      },
    });
    expect(res.status).toBe(201);
    const created = (await res.json()) as Scan;
    expect(created.agents.map((a) => a.status)).toEqual(["queued", "queued", "queued"]);

    const done = await waitFor(async () => {
      const s = await store.getScan(created.id);
      return s && s.status !== "running" ? s : undefined;
    });
    expect(done.status).toBe("complete");
    expect(done.agents.every((a) => a.status === "complete" && a.progress === 100)).toBe(true);
    expect(done.findings).toHaveLength(3);
    expect(done.graph?.nodes.length).toBeGreaterThan(0);
    expect(done.agents[0]?.logs.some((l) => l.includes("fake run"))).toBe(true);

    const feed = await (await call(`/api/scans/${created.id}/events?after=0`)).json();
    expect(feed.status).toBe("complete");
    expect(feed.events.some((e: { type: string }) => e.type === "log")).toBe(true);
    expect(feed.events.at(-1).type).toBe("status");
  });

  it("marks a failing agent and finishes as partial; retry re-runs only that agent", async () => {
    let calls = 0;
    AGENT_RUNNERS["ssl-deep"] = async () => {
      calls++;
      if (calls === 1) throw new Error("boom");
      return [fakeFinding("ssl-deep", 2)];
    };
    const created = (await (
      await call("/api/scans", {
        method: "POST",
        json: { target: "example.com", config: { agents: ["port-scan", "ssl-deep"] } },
      })
    ).json()) as Scan;

    const partial = await waitFor(async () => {
      const s = await store.getScan(created.id);
      return s && s.status !== "running" ? s : undefined;
    });
    expect(partial.status).toBe("partial");
    expect(partial.agents.find((a) => a.id === "ssl-deep")?.error).toBe("boom");

    const retry = await call(`/api/scans/${created.id}/agents/ssl-deep/retry`, { method: "POST" });
    expect(retry.status).toBe(200);
    const fixed = await waitFor(async () => {
      const s = await store.getScan(created.id);
      return s && s.status === "complete" ? s : undefined;
    });
    expect(fixed.findings.map((f) => f.id).sort()).toEqual(["port-scan-1", "ssl-deep-2"]);
  });

  it("cancel wins over an in-flight agent", async () => {
    let release!: () => void;
    AGENT_RUNNERS["port-scan"] = () =>
      new Promise((r) => (release = () => r([fakeFinding("port-scan", 9)])));
    const created = (await (
      await call("/api/scans", {
        method: "POST",
        json: { target: "example.com", config: { agents: ["port-scan", "ssl-deep"] } },
      })
    ).json()) as Scan;

    await waitFor(async () =>
      (await store.getScan(created.id))?.agents[0]?.status === "running" ? true : undefined,
    );
    const cancelled = await (
      await call(`/api/scans/${created.id}/cancel`, { method: "POST" })
    ).json();
    expect(cancelled.status).toBe("cancelled");
    release();
    await new Promise((r) => setTimeout(r, 50));

    const final = await store.getScan(created.id);
    expect(final?.status).toBe("cancelled");
    expect(final?.findings).toHaveLength(0);
    expect(final?.agents.every((a) => a.status === "failed")).toBe(true);
  });

  it("pins, renames, exports and deletes", async () => {
    await store.insertScan({ ...baseScan("scan-x"), userId: "local" });
    const patched = await (
      await call("/api/scans/scan-x", { method: "PATCH", json: { pinned: true, name: "Renamed" } })
    ).json();
    expect(patched).toMatchObject({ pinned: true, name: "Renamed" });

    const csv = await call("/api/scans/scan-x/export?format=csv");
    expect(csv.headers.get("content-type")).toContain("text/csv");

    const list = await (await call("/api/scans?search=renamed")).json();
    expect(list.map((s: Scan) => s.id)).toEqual(["scan-x"]);

    expect((await call("/api/scans/scan-x", { method: "DELETE" })).status).toBe(200);
    expect((await call("/api/scans/scan-x")).status).toBe(404);
  });

  it("never returns stored API keys in full", async () => {
    await call("/api/settings", {
      method: "PUT",
      json: { cveApiKey: "secret-key-1234", retentionDays: "30" },
    });
    const s = await (await call("/api/settings")).json();
    expect(s.cveApiKey).toBe("••••1234");
    // Echoing the masked value back must not overwrite the real key.
    await call("/api/settings", { method: "PUT", json: s });
    expect((await store.getSettings("local")).cveApiKey).toBe("secret-key-1234");
  });

  it("rejects the internal step endpoint without the worker secret", async () => {
    const res = await call("/api/internal/scans/whatever/step", { method: "POST" });
    expect(res.status).toBe(403);
  });

  it("parses targets", async () => {
    const data = await (
      await call("/api/targets/parse", {
        method: "POST",
        json: { text: "192.168.1.1\napi.example.com\nhttps://portal.site.org" },
      })
    ).json();
    expect(data.targets.map((t: { type: string }) => t.type)).toEqual(["ip", "subdomain", "url"]);
  });
});

describe("multi-target launches", () => {
  const launch = async (targets: string[], agents = ["port-scan", "ssl-deep"]) =>
    call("/api/scans", { method: "POST", json: { targets, name: "Batch", config: { agents } } });

  const groupOf = async (groupId: string) =>
    (await store.listScans("local", { limit: 500 }))
      .filter((s) => s.groupId === groupId)
      .sort((a, b) => (a.groupIndex ?? 0) - (b.groupIndex ?? 0));

  it("creates one scan per host (expanding CIDR) and runs them one at a time, in order", async () => {
    const res = await launch(["a.example.com", "b.example.com", "192.0.2.0/30"]);
    expect(res.status).toBe(201);
    const first = (await res.json()) as Scan;
    expect(first.groupSize).toBe(4);
    expect(first.groupIndex).toBe(0);
    expect(first.name).toBe("Batch — a.example.com");

    let maxConcurrent = 0;
    const done = await waitFor(async () => {
      const g = await groupOf(first.groupId!);
      maxConcurrent = Math.max(maxConcurrent, g.filter((s) => s.status === "running").length);
      return g.length === 4 && g.every((s) => s.status === "complete") ? g : undefined;
    });
    expect(done.map((s) => s.target)).toEqual([
      "a.example.com",
      "b.example.com",
      "192.0.2.1",
      "192.0.2.2",
    ]);
    expect(maxConcurrent).toBe(1);
    const finished = done.map((s) => s.finishedAt ?? 0);
    expect([...finished].sort((x, y) => x - y)).toEqual(finished);
    expect(done.every((s) => s.findings.length === 2)).toBe(true);
  });

  it("refuses ranges wider than /24 and too many hosts", async () => {
    expect((await launch(["10.0.0.0/16"])).status).toBe(400);
    const many = Array.from({ length: 300 }, (_, i) => `h${i}.example.com`);
    const res = await launch(many);
    expect(res.status).toBe(400);
    expect((await res.json()).code).toBe("too_many_targets");
  });

  it("skipping a host starts the next; cancel-all stops the rest", async () => {
    const gates: (() => void)[] = [];
    AGENT_RUNNERS["port-scan"] = () =>
      new Promise((r) => gates.push(() => r([fakeFinding("port-scan", 1)])));
    const first = (await (await launch(["a.example.com", "b.example.com", "c.example.com"], ["port-scan"])).json()) as Scan;

    await waitFor(async () => (gates.length === 1 ? true : undefined));
    await call(`/api/scans/${first.id}/cancel`, { method: "POST" }); // skip host a
    const second = await waitFor(async () => {
      const g = await groupOf(first.groupId!);
      return g[1]?.status === "running" ? g[1] : undefined;
    });
    await waitFor(async () => (gates.length === 2 ? true : undefined));

    await call(`/api/scans/${second.id}/cancel?group=1`, { method: "POST" }); // cancel all
    gates.forEach((g) => g());
    await new Promise((r) => setTimeout(r, 50));
    const g = await groupOf(first.groupId!);
    expect(g.map((s) => s.status)).toEqual(["cancelled", "cancelled", "cancelled"]);
  });

  it("recovers a lost hand-off when the history list is polled", async () => {
    await store.insertScan({ ...baseScan("q1"), userId: "local", status: "queued", groupId: "g", groupIndex: 1, groupSize: 2 });
    await call("/api/scans");
    const s = await waitFor(async () => {
      const x = await store.getScan("q1");
      return x && x.status !== "queued" ? x : undefined;
    });
    expect(["running", "complete"]).toContain(s.status);
  });

  it("public mode: caps hosts per launch and counts each host toward the daily limit", async () => {
    process.env["FLIBO_MODE"] = "public";
    process.env["FLIBO_MAX_SCANS_PER_DAY"] = "3";
    try {
      await expect(assertWithinLimits("u1", 4)).rejects.toMatchObject({ code: "rate_limited" });
      await expect(assertWithinLimits("u1", 3)).resolves.toBeUndefined();
    } finally {
      delete process.env["FLIBO_MAX_SCANS_PER_DAY"];
    }
  });
});

describe("change tracking between scans", () => {
  const scanOnce = async (target = "example.com", agents = ["port-scan", "ssl-deep"]) => {
    const created = (await (
      await call("/api/scans", { method: "POST", json: { target, config: { agents } } })
    ).json()) as Scan;
    return waitFor(async () => {
      const s = await store.getScan(created.id);
      return s && s.status !== "running" ? s : undefined;
    });
  };

  it("the first scan of a target has no diff; the next one marks new, unchanged and resolved", async () => {
    let round = 1;
    AGENT_RUNNERS["port-scan"] = async () =>
      round === 1
        ? [{ ...fakeFinding("port-scan", 1), id: `p-${Date.now()}`, port: 22 }, { ...fakeFinding("port-scan", 2), port: 80 }]
        : [{ ...fakeFinding("port-scan", 1), id: `p-${Date.now()}-x`, port: 22 }, { ...fakeFinding("port-scan", 3), port: 3306 }];
    AGENT_RUNNERS["ssl-deep"] = async () => [
      { id: "tls-1", agent: "ssl-deep", kind: "tls", severity: "low", tags: [], note: "", title: `Certificate expires in ${round === 1 ? 40 : 33} days` },
    ];

    const first = await scanOnce();
    expect(first.diff).toBeUndefined();

    round = 2;
    const second = await scanOnce();
    expect(second.diff?.baselineScanId).toBe(first.id);
    // 22 persists despite a different id; the cert finding persists despite a changed number.
    expect(second.diff).toMatchObject({ newCount: 1, persistingCount: 2, resolvedCount: 1 });
    expect(second.findings.find((f) => f.port === 3306)?.delta).toBe("new");
    expect(second.findings.find((f) => f.port === 22)?.delta).toBe("persisting");
    expect(second.diff?.resolved.map((f) => f.port)).toEqual([80]);
    expect(second.diff?.notCompared).toEqual([]);

    // Different target: its own baseline (none).
    expect((await scanOnce("other.example.org")).diff).toBeUndefined();
  });

  it("does not report findings of a failed agent as resolved", async () => {
    AGENT_RUNNERS["ssl-deep"] = async () => [{ ...fakeFinding("ssl-deep", 7), port: 443 }];
    await scanOnce();
    AGENT_RUNNERS["ssl-deep"] = async () => {
      throw new Error("network down");
    };
    const second = await scanOnce();
    expect(second.status).toBe("partial");
    expect(second.diff?.resolvedCount).toBe(0);
    expect(second.diff?.notCompared).toEqual(["ssl-deep"]);
  });
});

describe("triage", () => {
  const finished = async (findings: Finding[], target = "example.com") => {
    AGENT_RUNNERS["port-scan"] = async () => findings;
    const created = (await (
      await call("/api/scans", { method: "POST", json: { target, config: { agents: ["port-scan"] } } })
    ).json()) as Scan;
    return waitFor(async () => {
      const s = await store.getScan(created.id);
      return s && s.status !== "running" ? s : undefined;
    });
  };
  const patch = (scanId: string, fid: string, json: unknown) =>
    call(`/api/scans/${scanId}/findings/${encodeURIComponent(fid)}`, { method: "PATCH", json });

  it("persists status, note and the investigate flag; validates input", async () => {
    const s = await finished([{ ...fakeFinding("port-scan", 1), port: 22 }]);
    const fid = s.findings[0]!.id;
    const res = await patch(s.id, fid, { triageStatus: "confirmed", triageNote: "seen in prod", investigate: true });
    expect(res.status).toBe(200);
    const f = (await store.getScan(s.id))!.findings[0]!;
    expect(f).toMatchObject({ triageStatus: "confirmed", triageNote: "seen in prod" });
    expect(f.tags).toContain("investigate");
    expect(f.triagedAt).toBeGreaterThan(0);

    expect((await patch(s.id, fid, { triageStatus: "ignored" })).status).toBe(400);
    expect((await patch(s.id, "nope", { triageStatus: "confirmed" })).status).toBe(404);
  });

  it("refuses triage while a scan is running", async () => {
    await store.insertScan({ ...baseScan("run-1"), userId: "local", status: "running", findings: [fakeFinding("x", 1)] });
    expect((await patch("run-1", "x-1", { triageStatus: "confirmed" })).status).toBe(409);
  });

  it("carries triage into the next scan; a 'fixed' finding that is still there reopens", async () => {
    const a = { ...fakeFinding("port-scan", 1), port: 22, tags: ["ssh"] };
    const b = { ...fakeFinding("port-scan", 2), port: 80, tags: ["http"] };
    const first = await finished([a, b]);
    await patch(first.id, a.id, { triageStatus: "false_positive", triageNote: "honeypot" });
    await patch(first.id, b.id, { triageStatus: "remediated" });

    const second = await finished([a, b]);
    const fa = second.findings.find((f) => f.port === 22)!;
    const fb = second.findings.find((f) => f.port === 80)!;
    expect(fa).toMatchObject({ triageStatus: "false_positive", triageNote: "honeypot" });
    expect(fb.triageStatus).toBe("new");
    expect(fb.triageNote).toMatch(/^Reappeared: marked fixed on \d{4}-\d{2}-\d{2}/);
    expect(fb.tags).toEqual(expect.arrayContaining(["http", "regression"]));
  });

  it("dismissed findings no longer count toward the risk score", async () => {
    const { computeRiskScore } = await import("../server/scanner/synthesis");
    const crit = { ...fakeFinding("x", 1), severity: "critical" as const };
    expect(computeRiskScore([crit])).toBeGreaterThan(0);
    expect(computeRiskScore([{ ...crit, triageStatus: "false_positive" }])).toBe(0);
  });
});
