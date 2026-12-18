/**
 * OpenAPI 3.1 description of the token-accessible API. Served at
 * /api/openapi.json and rendered by the Developers page. Kept next to the
 * token allowlist (tokens.ts): an endpoint documented here must be reachable
 * with a token, and a test checks that.
 */

const ref = (name: string) => ({ $ref: `#/components/schemas/${name}` });
const jsonBody = (schema: unknown, description = "OK") => ({
  description,
  content: { "application/json": { schema } },
});
const idParam = (name: string, description: string) => ({
  name,
  in: "path",
  required: true,
  schema: { type: "string" },
  description,
});
const errors = {
  "401": { description: "Missing, invalid, revoked or expired token", content: { "application/json": { schema: ref("Error") } } },
  "403": { description: "The token's scope or the endpoint doesn't allow this", content: { "application/json": { schema: ref("Error") } } },
  "429": {
    description: "Rate limited (per token per minute, or the daily scan quota). See Retry-After.",
    content: { "application/json": { schema: ref("Error") } },
  },
};

export interface ApiOperation {
  method: string;
  path: string;
  summary: string;
  scope: "read" | "write";
  tag: string;
}

const paths: Record<string, Record<string, unknown>> = {
  "/api/me": {
    get: { tags: ["Account"], summary: "Who the token belongs to", "x-scope": "read", responses: { "200": jsonBody(ref("Me")), ...errors } },
  },
  "/api/scans": {
    get: {
      tags: ["Scans"],
      summary: "List scans",
      "x-scope": "read",
      parameters: [
        { name: "status", in: "query", schema: { type: "string", enum: ["queued", "running", "complete", "partial", "failed", "cancelled"] } },
        { name: "search", in: "query", schema: { type: "string" }, description: "Matches name and target" },
        { name: "limit", in: "query", schema: { type: "integer", default: 100, maximum: 200 } },
        { name: "offset", in: "query", schema: { type: "integer", default: 0 } },
      ],
      responses: { "200": jsonBody({ type: "array", items: ref("Scan") }), ...errors },
    },
    post: {
      tags: ["Scans"],
      summary: "Launch a scan (one scan per host; extra hosts queue)",
      "x-scope": "write",
      requestBody: { required: true, content: { "application/json": { schema: ref("ScanInput") } } },
      responses: { "201": jsonBody(ref("Scan"), "The first scan of the launch"), "400": { description: "Invalid target or config" }, ...errors },
    },
  },
  "/api/scans/{id}": {
    get: {
      tags: ["Scans"],
      summary: "Get a scan with findings and a risk summary",
      "x-scope": "read",
      parameters: [idParam("id", "Scan id")],
      responses: { "200": jsonBody(ref("Scan")), "404": { description: "Not found" }, ...errors },
    },
    patch: {
      tags: ["Scans"],
      summary: "Rename, tag or pin a scan",
      "x-scope": "write",
      parameters: [idParam("id", "Scan id")],
      requestBody: {
        content: {
          "application/json": {
            schema: { type: "object", properties: { name: { type: "string" }, tags: { type: "array", items: { type: "string" } }, pinned: { type: "boolean" } } },
          },
        },
      },
      responses: { "200": jsonBody(ref("Scan")), ...errors },
    },
    delete: { tags: ["Scans"], summary: "Delete a scan", "x-scope": "write", parameters: [idParam("id", "Scan id")], responses: { "200": jsonBody(ref("Success")), ...errors } },
  },
  "/api/scans/{id}/events": {
    get: {
      tags: ["Scans"],
      summary: "Live progress feed (poll while a scan runs)",
      "x-scope": "read",
      parameters: [idParam("id", "Scan id"), { name: "after", in: "query", schema: { type: "integer", default: 0 }, description: "Cursor from the previous response" }],
      responses: {
        "200": jsonBody({
          type: "object",
          properties: {
            events: { type: "array", items: { type: "object" } },
            status: { type: "string" },
            paused: { type: "boolean" },
            cursor: { type: "integer" },
          },
        }),
        ...errors,
      },
    },
  },
  "/api/scans/{id}/export": {
    get: {
      tags: ["Reports"],
      summary: "Export a scan: PDF report, SARIF 2.1.0, JSON, CSV or Markdown",
      "x-scope": "read",
      parameters: [
        idParam("id", "Scan id"),
        { name: "format", in: "query", schema: { type: "string", enum: ["pdf", "sarif", "json", "csv", "markdown"], default: "json" } },
      ],
      responses: {
        "200": {
          description: "The file, as an attachment",
          content: {
            "application/pdf": { schema: { type: "string", format: "binary" } },
            "application/sarif+json": { schema: { type: "object" } },
            "application/json": { schema: { type: "object" } },
            "text/csv": { schema: { type: "string" } },
            "text/markdown": { schema: { type: "string" } },
          },
        },
        "409": { description: "PDF requested while the scan is still running" },
        ...errors,
      },
    },
  },
  "/api/scans/{id}/compliance": {
    get: {
      tags: ["Compliance"],
      summary: "Map one finished scan's findings to OWASP Top 10, CIS v8, PCI DSS v4.0 and ISO 27001 controls",
      "x-scope": "read",
      parameters: [idParam("id", "Scan id")],
      responses: { "200": jsonBody({ type: "object", properties: { frameworks: { type: "array", items: { type: "object", properties: { id: { type: "string", enum: ["owasp-top10-2021", "cis-v8", "pci-dss-4", "iso27001-2022"] }, controls: { type: "array" }, counts: { type: "object" }, coverage: { type: ["integer", "null"] } } } }, scans: { type: "array" }, disclaimer: { type: "string" } } }), "409": { description: "Scan not finished" }, ...errors },
    },
  },
  "/api/scans/{id}/cancel": {
    post: {
      tags: ["Scans"],
      summary: "Cancel a running or queued scan",
      "x-scope": "write",
      parameters: [idParam("id", "Scan id"), { name: "group", in: "query", schema: { type: "string", enum: ["1"] }, description: "Also cancel the launch's queued hosts" }],
      responses: { "200": jsonBody(ref("Scan")), ...errors },
    },
  },
  "/api/scans/{id}/findings/{findingId}": {
    patch: {
      tags: ["Findings"],
      summary: "Triage a finding",
      "x-scope": "write",
      parameters: [idParam("id", "Scan id"), idParam("findingId", "Finding id")],
      requestBody: {
        content: {
          "application/json": {
            schema: {
              type: "object",
              properties: {
                triageStatus: { type: "string", enum: ["new", "confirmed", "false_positive", "remediated"] },
                triageNote: { type: "string", maxLength: 2000 },
                investigate: { type: "boolean" },
              },
            },
          },
        },
      },
      responses: { "200": jsonBody(ref("Scan")), "409": { description: "Scan still running" }, ...errors },
    },
  },
  "/api/assets": {
    get: {
      tags: ["Assets"],
      summary: "Asset inventory: hosts, services and technologies across your scans",
      "x-scope": "read",
      responses: { "200": jsonBody({ type: "object", properties: { hosts: { type: "array" }, services: { type: "array" }, technologies: { type: "array" }, summary: { type: "object" } } }), ...errors },
    },
  },
  "/api/compliance": {
    get: {
      tags: ["Compliance"],
      summary: "Compliance view across your latest finished scan of each host (evidence mapping, not an audit)",
      "x-scope": "read",
      responses: { "200": jsonBody({ type: "object", properties: { frameworks: { type: "array", items: { type: "object", properties: { id: { type: "string", enum: ["owasp-top10-2021", "cis-v8", "pci-dss-4", "iso27001-2022"] }, controls: { type: "array" }, counts: { type: "object" }, coverage: { type: ["integer", "null"] } } } }, scans: { type: "array" }, disclaimer: { type: "string" } } }), ...errors },
    },
  },
  "/api/monitors": {
    get: { tags: ["Monitors"], summary: "List monitors", "x-scope": "read", responses: { "200": jsonBody({ type: "array", items: ref("Monitor") }), ...errors } },
    post: {
      tags: ["Monitors"],
      summary: "Create a scheduled monitor",
      "x-scope": "write",
      requestBody: { required: true, content: { "application/json": { schema: ref("MonitorInput") } } },
      responses: { "201": jsonBody(ref("Monitor")), ...errors },
    },
  },
  "/api/monitors/{id}": {
    patch: {
      tags: ["Monitors"],
      summary: "Update a monitor (pause, schedule, alert threshold...)",
      "x-scope": "write",
      parameters: [idParam("id", "Monitor id")],
      requestBody: { content: { "application/json": { schema: ref("MonitorInput") } } },
      responses: { "200": jsonBody(ref("Monitor")), ...errors },
    },
    delete: { tags: ["Monitors"], summary: "Delete a monitor", "x-scope": "write", parameters: [idParam("id", "Monitor id")], responses: { "200": jsonBody(ref("Success")), ...errors } },
  },
  "/api/monitors/{id}/run": {
    post: {
      tags: ["Monitors"],
      summary: "Run a monitor now",
      "x-scope": "write",
      parameters: [idParam("id", "Monitor id")],
      responses: { "201": jsonBody({ type: "object", properties: { scanIds: { type: "array", items: { type: "string" } } } }), ...errors },
    },
  },
};

const SEVERITY = { type: "string", enum: ["critical", "high", "medium", "low", "info"] };

const schemas = {
  Error: { type: "object", required: ["error", "code"], properties: { error: { type: "string" }, code: { type: "string" } } },
  Success: { type: "object", properties: { success: { type: "boolean" } } },
  Me: {
    type: "object",
    properties: { id: { type: "string" }, mode: { type: "string" }, auth: { type: "string", enum: ["session", "token"] }, scopes: { type: "array", items: { type: "string" } } },
  },
  ScanConfig: {
    type: "object",
    properties: {
      intensity: { type: "string", enum: ["quick", "standard", "deep"] },
      agents: { type: "array", items: { type: "string" }, description: "Agent ids; see GET /api/config" },
      ports: { type: "string", description: "top-100, top-1000, a range (1-500) or a list (22,80,443)" },
      stealth: { type: "boolean" },
    },
  },
  ScanInput: {
    type: "object",
    required: ["targets"],
    properties: {
      targets: { type: "array", items: { type: "string" }, description: "Hostnames (public mode: demo targets or your verified domains)" },
      name: { type: "string" },
      tags: { type: "array", items: { type: "string" } },
      config: ref("ScanConfig"),
    },
  },
  Finding: {
    type: "object",
    properties: {
      id: { type: "string" },
      agent: { type: "string" },
      kind: { type: "string" },
      severity: SEVERITY,
      title: { type: "string" },
      detail: { type: "string" },
      port: { type: "integer" },
      service: { type: "string" },
      version: { type: "string" },
      cveId: { type: "string" },
      cvss: { type: "number" },
      epss: { type: "number" },
      cisaKev: { type: "boolean" },
      delta: { type: "string", enum: ["new", "persisting", "resolved"] },
      triageStatus: { type: "string", enum: ["new", "confirmed", "false_positive", "remediated"] },
    },
  },
  Scan: {
    type: "object",
    properties: {
      id: { type: "string" },
      name: { type: "string" },
      target: { type: "string" },
      status: { type: "string", enum: ["queued", "running", "complete", "partial", "failed", "cancelled"] },
      createdAt: { type: "integer", description: "Unix ms" },
      finishedAt: { type: "integer" },
      config: ref("ScanConfig"),
      findings: { type: "array", items: ref("Finding") },
      diff: { type: "object", description: "Changes since the previous scan of this target" },
      synthesis: { type: "object", description: "Severity counts, risk score and attack paths (GET /api/scans/{id} only)" },
    },
  },
  MonitorInput: {
    type: "object",
    properties: {
      name: { type: "string" },
      targets: { type: "array", items: { type: "string" } },
      interval: { type: "string", enum: ["hourly", "6h", "daily", "weekly"], description: "hourly is local-only" },
      enabled: { type: "boolean" },
      alertMinSeverity: SEVERITY,
      alertOnResolved: { type: "boolean" },
      config: ref("ScanConfig"),
    },
  },
  Monitor: {
    allOf: [
      ref("MonitorInput"),
      { type: "object", properties: { id: { type: "string" }, nextRunAt: { type: "integer" }, lastRunAt: { type: "integer" }, lastError: { type: "string" } } },
    ],
  },
};

export function openApiSpec(origin: string) {
  return {
    openapi: "3.1.0",
    info: {
      title: "Flibo API",
      version: "1.0.0",
      description:
        "Launch scans, read findings, export reports and manage monitors. Authenticate with a personal access token " +
        "(Developers page) sent as `Authorization: Bearer flb_...`. Read-only tokens can call GET endpoints; read/write " +
        "tokens can also launch and change things. Settings, alert channels, verified domains and token management " +
        "are not available to tokens.",
    },
    servers: [{ url: origin }],
    security: [{ token: [] }],
    components: {
      securitySchemes: { token: { type: "http", scheme: "bearer", bearerFormat: "flb_ personal access token" } },
      schemas,
    },
    paths,
  };
}

/** Flat list of documented operations (for the Developers page and tests). */
export function listOperations(): ApiOperation[] {
  const out: ApiOperation[] = [];
  for (const [path, ops] of Object.entries(paths)) {
    for (const [method, op] of Object.entries(ops)) {
      const o = op as { summary: string; tags: string[]; "x-scope": "read" | "write" };
      out.push({ method: method.toUpperCase(), path, summary: o.summary, scope: o["x-scope"], tag: o.tags[0]! });
    }
  }
  return out;
}
