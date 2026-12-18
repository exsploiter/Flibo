import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { JsonStore } from "../server/store/json";
import { setStore } from "../server/store";
import { createApiTokenForTest, handleApiRequest } from "../server/api";
import { AGENT_RUNNERS, type AgentRunner } from "../server/agents";
import { hashToken, resetRateLimits, tokenDenial } from "../server/tokens";
import { listOperations } from "../server/openapi";

const BASE = "http://localhost:3000";
function call(path: string, init: { method?: string; token?: string; json?: unknown } = {}) {
  const headers: Record<string, string> = {};
  if (init.token) headers["Authorization"] = `Bearer ${init.token}`;
  if (init.json !== undefined) headers["Content-Type"] = "application/json";
  return handleApiRequest(
    new Request(`${BASE}${path}`, {
      method: init.method ?? "GET",
      headers,
      ...(init.json !== undefined ? { body: JSON.stringify(init.json) } : {}),
    }),
  );
}

let store: JsonStore;
const realRunners = { ...AGENT_RUNNERS };

beforeEach(() => {
  delete process.env["FLIBO_MODE"];
  delete process.env["FLIBO_API_RATE_PER_MINUTE"];
  store = new JsonStore("unused", false);
  setStore(store);
  resetRateLimits();
  for (const id of Object.keys(AGENT_RUNNERS)) AGENT_RUNNERS[id] = (async () => []) as AgentRunner;
});

afterEach(() => {
  Object.assign(AGENT_RUNNERS, realRunners);
  setStore(null);
  delete process.env["FLIBO_MODE"];
  delete process.env["FLIBO_API_RATE_PER_MINUTE"];
});

async function mint(body: Record<string, unknown> = {}) {
  const res = await call("/api/tokens", { method: "POST", json: { name: "CI", expiresInDays: 30, ...body } });
  return { res, data: (await res.json()) as { id: string; token: string; prefix: string; scopes: string[]; expiresAt: number | null } };
}

describe("token lifecycle", () => {
  it("shows the token once and stores only a hash", async () => {
    const { res, data } = await mint();
    expect(res.status).toBe(201);
    expect(data.token).toMatch(/^flb_[A-Za-z0-9_-]{43}$/);
    expect(data.token.startsWith(data.prefix)).toBe(true);
    expect(data.scopes).toEqual(["read"]);

    const listed = JSON.stringify(await (await call("/api/tokens")).json());
    expect(listed).not.toContain(data.token);
    expect(listed).not.toContain(hashToken(data.token));
    const stored = (await store.listTokens("local"))[0]!;
    expect(stored.hash).toBe(hashToken(data.token));
  });

  it("validates input", async () => {
    expect((await mint({ name: "" })).res.status).toBe(400);
    expect((await mint({ expiresInDays: 3 })).res.status).toBe(400);
    expect((await mint({ expiresInDays: null })).data.expiresAt).toBeNull(); // local: never is fine
    // Public deployments: tokens must expire.
    process.env["FLIBO_MODE"] = "public";
    await expect(createApiTokenForTest("u1", { name: "x", expiresInDays: null })).rejects.toMatchObject({ code: "invalid_request" });
  });

  it("authenticates, reports how, and records last use", async () => {
    const { data } = await mint();
    const me = await (await call("/api/me", { token: data.token })).json();
    expect(me).toMatchObject({ id: "local", auth: "token", scopes: ["read"] });
    expect((await store.listTokens("local"))[0]!.lastUsedAt).toBeGreaterThan(0);
  });

  it("rejects malformed, unknown, revoked and expired tokens", async () => {
    expect((await call("/api/scans", { token: "flb_short" })).status).toBe(401);
    expect((await call("/api/scans", { token: `flb_${"A".repeat(43)}` })).status).toBe(401);

    const { data } = await mint();
    expect((await call("/api/scans", { token: data.token })).status).toBe(200);
    expect((await call(`/api/tokens/${data.id}`, { method: "DELETE" })).status).toBe(200);
    const revoked = await call("/api/scans", { token: data.token });
    expect(revoked.status).toBe(401);
    expect((await revoked.json()).code).toBe("invalid_token");

    const { data: old } = await mint({ name: "old" });
    const t = (await store.listTokens("local")).find((x) => x.id === old.id)!;
    await store.deleteToken("local", t.id);
    await store.insertToken({ ...t, expiresAt: Date.now() - 1000 });
    expect((await (await call("/api/scans", { token: old.token })).json()).code).toBe("token_expired");
  });
});

describe("what tokens can do", () => {
  it("read tokens can read but not change; write tokens can launch scans", async () => {
    const read = (await mint()).data.token;
    const write = (await mint({ name: "deploy", scopes: ["read", "write"] })).data.token;
    expect((await call("/api/scans", { token: read })).status).toBe(200);
    expect((await call("/api/assets", { token: read })).status).toBe(200);
    expect((await call("/api/compliance", { token: read })).status).toBe(200);
    const denied = await call("/api/scans", { method: "POST", token: read, json: { targets: ["example.com"] } });
    expect(denied.status).toBe(403);
    expect((await denied.json()).code).toBe("token_forbidden");
    const ok = await call("/api/scans", { method: "POST", token: write, json: { targets: ["example.com"], config: { agents: ["port-scan"] } } });
    expect(ok.status).toBe(201);
  });

  it("can never reach settings, alerts, domains or token management", async () => {
    const write = (await mint({ scopes: ["read", "write"] })).data.token;
    for (const [method, path] of [
      ["GET", "/api/settings"],
      ["PUT", "/api/settings"],
      ["POST", "/api/alerts/test"],
      ["POST", "/api/alerts/secret"],
      ["GET", "/api/domains"],
      ["GET", "/api/tokens"],
      ["POST", "/api/tokens"],
      ["POST", "/api/retention/cleanup"],
    ] as const) {
      const res = await call(path, { method, token: write, json: method === "GET" ? undefined : {} });
      expect(res.status, `${method} ${path}`).toBe(403);
    }
  });

  it("works in public mode without a browser session, and rate-limits per token", async () => {
    const { data } = await mint();
    process.env["FLIBO_MODE"] = "public";
    process.env["FLIBO_API_RATE_PER_MINUTE"] = "3";
    for (let i = 0; i < 3; i++) expect((await call("/api/scans", { token: data.token })).status).toBe(200);
    const limited = await call("/api/scans", { token: data.token });
    expect(limited.status).toBe(429);
    expect(Number(limited.headers.get("Retry-After"))).toBeGreaterThan(0);
    // Without a token, public mode still requires a session.
    expect([401, 503]).toContain((await call("/api/scans")).status);
  });
});

describe("OpenAPI spec", () => {
  it("is served publicly and documents only endpoints tokens can reach", async () => {
    const spec = await (await call("/api/openapi.json")).json();
    expect(spec.openapi).toBe("3.1.0");
    const ops = listOperations();
    expect(ops.length).toBeGreaterThan(10);
    for (const op of ops) {
      const path = op.path.replace(/\{[^}]+\}/g, "x1");
      expect(tokenDenial(op.method, path, ["read", "write"]), `${op.method} ${op.path}`).toBeNull();
      expect(tokenDenial(op.method, path, ["read"]) === null, `${op.method} ${op.path} scope`).toBe(op.scope === "read");
    }
  });
});
