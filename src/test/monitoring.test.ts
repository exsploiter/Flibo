import { afterEach, describe, expect, it, vi } from "vitest";
import { buildEvent, createReporter, parseDsn, parseStack, scrub } from "../lib/sentry";
import { routeLabel } from "../server/api";
import { captureError, monitoringEnabled } from "../server/monitoring";

const DSN = "https://abc123@o42.ingest.sentry.io/4507";

describe("sentry core", () => {
  it("turns a DSN into the envelope endpoint, and rejects malformed ones", () => {
    expect(parseDsn(DSN)?.url).toBe(
      "https://o42.ingest.sentry.io/api/4507/envelope/?sentry_key=abc123&sentry_version=7&sentry_client=flibo%2F1.0",
    );
    expect(parseDsn("https://key@sentry.example.com/prefix/12")?.url).toMatch(
      /^https:\/\/sentry\.example\.com\/prefix\/api\/12\/envelope\//,
    );
    expect(parseDsn(undefined)).toBeNull();
    expect(parseDsn("not a url")).toBeNull();
    expect(parseDsn("https://o42.ingest.sentry.io/4507")).toBeNull(); // no key
  });

  it("scrubs credentials out of messages", () => {
    const out = scrub(
      "GET https://services.nvd.nist.gov/rest?apiKey=SECRET1 failed; Authorization: Bearer abcdefghijk123; " +
        "token=flb_live_abcdef123456 key gsk_abcdefghij https://user:pass@db.example.com/x " +
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJlLXNpZw",
    );
    for (const secret of [
      "SECRET1",
      "abcdefghijk123",
      "flb_live_abcdef123456",
      "gsk_abcdefghij",
      "user:pass",
      "eyJhbGciOiJIUzI1NiJ9",
    ])
      expect(out).not.toContain(secret);
    expect(out).toContain("services.nvd.nist.gov/rest?[redacted]");
    expect(scrub("Scan target example.com timed out")).toBe("Scan target example.com timed out");
  });

  it("parses V8 and Firefox stacks, oldest frame first", () => {
    const v8 = parseStack(
      "Error: boom\n    at inner (/app/src/server/api.ts:10:5)\n    at /app/node_modules/h3/dist/index.mjs:1:2\n    at node:internal/process/task_queues:95:5",
    );
    expect(v8.map((f) => [f.function, f.lineno, f.in_app])).toEqual([
      ["?", 95, false],
      ["?", 1, false],
      ["inner", 10, true],
    ]);
    const gecko = parseStack(
      "load@https://app.example.com/assets/index.js:3:14\n@https://app.example.com/assets/index.js:9:1",
    );
    expect(gecko).toHaveLength(2);
    expect(gecko[1]!.function).toBe("load");
  });

  it("builds an event with the cause chain, tags and a query-free URL", () => {
    const err = new Error("outer failure", { cause: new TypeError("inner apiKey=XYZ") });
    const ev = buildEvent(
      err,
      { dsn: DSN, platform: "node", environment: "test", release: "abc" },
      {
        url: "https://app.example.com/api/scans/1?token=flb_secret123",
        method: "GET",
        tags: { source: "api", skipped: undefined },
      },
    );
    const values = (ev["exception"] as { values: { type: string; value: string }[] }).values;
    expect(values.map((v) => v.type)).toEqual(["TypeError", "Error"]);
    expect(values[0]!.value).not.toContain("XYZ");
    expect(ev["request"]).toEqual({ url: "https://app.example.com/api/scans/1", method: "GET" });
    expect(ev["tags"]).toEqual({ source: "api" });
    expect(ev["environment"]).toBe("test");
    expect(ev["event_id"]).toMatch(/^[0-9a-f]{32}$/);
  });

  it("is a no-op without a DSN, never throws, and rate-limits", async () => {
    const send = vi.fn(async () => {});
    expect(
      await createReporter({ dsn: undefined, platform: "node" }, send).capture(new Error("x")),
    ).toBeNull();
    expect(send).not.toHaveBeenCalled();

    const failing = createReporter({ dsn: DSN, platform: "node" }, async () => {
      throw new Error("network down");
    });
    await expect(failing.capture(new Error("x"))).resolves.toBeNull();

    const r = createReporter({ dsn: DSN, platform: "node" }, send);
    for (let i = 0; i < 40; i++) await r.capture(new Error(`e${i}`));
    expect(send).toHaveBeenCalledTimes(30);
    const [url, body] = send.mock.calls[0] as unknown as [string, string];
    expect(url).toContain("/api/4507/envelope/");
    const [header, item, event] = body
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l));
    expect(header.dsn).toBe(DSN);
    expect(item).toEqual({ type: "event" });
    expect(event.exception.values[0].value).toBe("e0");
  });
});

describe("server monitoring", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  it("reads SENTRY_DSN and Vercel's environment at call time", async () => {
    vi.stubEnv("SENTRY_DSN", "");
    expect(monitoringEnabled()).toBe(false);

    vi.stubEnv("SENTRY_DSN", DSN);
    vi.stubEnv("VERCEL_ENV", "preview");
    vi.stubEnv("VERCEL_GIT_COMMIT_SHA", "deadbeef");
    const fetchMock = vi.fn(async () => new Response("{}"));
    vi.stubGlobal("fetch", fetchMock);
    expect(monitoringEnabled()).toBe(true);
    expect(await captureError(new Error("boom"), { tags: { source: "test" } })).toMatch(
      /^[0-9a-f]{32}$/,
    );
    const body = (fetchMock.mock.calls[0] as unknown as [string, { body: string }])[1].body;
    const event = JSON.parse(body.trim().split("\n")[2]!);
    expect(event).toMatchObject({
      environment: "preview",
      release: "deadbeef",
      tags: { runtime: "server", source: "test" },
    });
  });

  it("groups API routes by shape, not by id", () => {
    expect(routeLabel("/api/scans/scan-123/export")).toBe("/api/scans/:id/export");
    expect(routeLabel("/api/scans/s1/findings/f-9/explain")).toBe(
      "/api/scans/:id/findings/:id/explain",
    );
    expect(routeLabel("/api/monitors/m1/run")).toBe("/api/monitors/:id/run");
    expect(routeLabel("/api/scans")).toBe("/api/scans");
  });
});
