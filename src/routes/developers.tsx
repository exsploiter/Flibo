import { createFileRoute } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { formatDistanceToNow } from "date-fns";
import { Check, Copy, ExternalLink, KeyRound, Loader2, Plus, Terminal, Trash2 } from "lucide-react";
import { api, type ApiToken, type OpenApiDoc } from "@/lib/api";
import { copyText } from "@/lib/export";
import { useServerConfig } from "@/lib/server-config";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/developers")({
  component: DevelopersPage,
  head: () => ({
    meta: [
      { title: "Developers — Flibo" },
      { name: "description", content: "API tokens, quickstart and endpoint reference for the Flibo API." },
      { property: "og:title", content: "Developers — Flibo" },
      { property: "og:type", content: "website" },
    ],
  }),
});

const errMsg = (err: unknown) => (err instanceof Error ? err.message : String(err));

function Section({ icon: Icon, title, children }: { icon: typeof KeyRound; title: string; children: React.ReactNode }) {
  return (
    <section className="rounded-3xl border border-border/60 bg-card p-6">
      <h2 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-muted-foreground">
        <Icon className="size-4 text-primary" /> {title}
      </h2>
      <div className="mt-4 space-y-4">{children}</div>
    </section>
  );
}

function CodeBlock({ code, label }: { code: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="overflow-hidden rounded-2xl border border-border/50 bg-muted/40">
      {label && (
        <div className="border-b border-border/40 px-3 py-1.5 font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
          {label}
        </div>
      )}
      <div className="relative">
        <pre className="overflow-x-auto px-4 py-3 font-mono text-[11.5px] leading-relaxed">{code}</pre>
        <Button
          variant="ghost"
          size="icon"
          className="absolute right-1.5 top-1.5 size-7 rounded-lg"
          aria-label="Copy"
          onClick={async () => {
            if (await copyText(code)) {
              setCopied(true);
              setTimeout(() => setCopied(false), 1500);
            }
          }}
        >
          {copied ? <Check className="size-3.5" /> : <Copy className="size-3.5" />}
        </Button>
      </div>
    </div>
  );
}

const METHOD_COLOR: Record<string, string> = {
  GET: "text-low border-low/40",
  POST: "text-primary border-primary/40",
  PATCH: "text-medium border-medium/40",
  DELETE: "text-critical border-critical/40",
};

function DevelopersPage() {
  const config = useServerConfig();
  const publicMode = config?.mode === "public";
  const origin = typeof window !== "undefined" ? window.location.origin : "https://your-flibo";
  const [tokens, setTokens] = useState<ApiToken[] | null>(null);
  const [spec, setSpec] = useState<OpenApiDoc | null>(null);
  const [fresh, setFresh] = useState<string | null>(null);

  useEffect(() => {
    api
      .listTokens()
      .then(setTokens)
      .catch((err) => {
        toast.error("Couldn't load tokens", { description: errMsg(err) });
        setTokens([]);
      });
    api.getOpenApi().then(setSpec).catch(() => setSpec(null));
  }, []);

  async function revoke(t: ApiToken) {
    if (!confirm(`Revoke "${t.name}"? Anything using it stops working immediately.`)) return;
    try {
      await api.deleteToken(t.id);
      setTokens((list) => list?.filter((x) => x.id !== t.id) ?? null);
      toast.success("Token revoked");
    } catch (err) {
      toast.error("Couldn't revoke", { description: errMsg(err) });
    }
  }

  const token = fresh ?? "flb_YOUR_TOKEN";
  const ops = spec
    ? Object.entries(spec.paths).flatMap(([path, methods]) =>
        Object.entries(methods).map(([method, op]) => ({ path, method: method.toUpperCase(), ...op })),
      )
    : [];
  const tags = [...new Set(ops.map((o) => o.tags[0]!))];

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Developers</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Automate Flibo from CI, scripts or other tools with a personal access token.
        </p>
      </div>

      <Section icon={KeyRound} title="API tokens">
        {fresh && (
          <div className="space-y-2 rounded-2xl border border-low/40 bg-low/10 p-4">
            <div className="text-sm font-medium">Copy your new token now. It won't be shown again.</div>
            <CodeBlock code={fresh} />
            <Button variant="ghost" size="sm" onClick={() => setFresh(null)}>
              I've saved it
            </Button>
          </div>
        )}

        <NewTokenForm
          publicMode={publicMode}
          onCreated={(t) => {
            setFresh(t.token);
            const { token: _secret, ...rest } = t;
            setTokens((list) => [rest, ...(list ?? [])]);
          }}
        />

        {tokens === null ? (
          <div className="flex items-center gap-2 text-sm text-muted-foreground">
            <Loader2 className="size-4 animate-spin" /> Loading…
          </div>
        ) : tokens.length === 0 ? (
          <p className="text-sm text-muted-foreground">No tokens yet.</p>
        ) : (
          <div className="divide-y divide-border/40 rounded-2xl border border-border/50">
            {tokens.map((t) => {
              const expired = t.expiresAt !== null && t.expiresAt <= Date.now();
              return (
                <div key={t.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium">{t.name}</span>
                      <span className="rounded border border-border/50 px-1.5 font-mono text-[10px] uppercase text-muted-foreground">
                        {t.scopes.includes("write") ? "read & write" : "read only"}
                      </span>
                      {expired && (
                        <span className="rounded border border-critical/40 px-1.5 font-mono text-[10px] uppercase text-critical">expired</span>
                      )}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                      {t.prefix}… · created {formatDistanceToNow(t.createdAt, { addSuffix: true })} ·{" "}
                      {t.lastUsedAt ? `used ${formatDistanceToNow(t.lastUsedAt, { addSuffix: true })}` : "never used"} ·{" "}
                      {t.expiresAt === null
                        ? "never expires"
                        : `${expired ? "expired" : "expires"} ${formatDistanceToNow(t.expiresAt, { addSuffix: true })}`}
                    </div>
                  </div>
                  <Button
                    variant="ghost"
                    size="sm"
                    className="rounded-lg text-critical hover:bg-critical/10"
                    onClick={() => void revoke(t)}
                  >
                    <Trash2 className="size-3.5" /> Revoke
                  </Button>
                </div>
              );
            })}
          </div>
        )}
        <p className="text-xs text-muted-foreground">
          Tokens can use the endpoints listed below. They can't change settings, alert channels, verified domains or other
          tokens.
          {publicMode &&
            ` Each token may make up to ${config?.limits?.apiRequestsPerMinute ?? 120} requests per minute, and scans it launches count toward your daily quota.`}
        </p>
      </Section>

      <Section icon={Terminal} title="Quickstart">
        <CodeBlock
          label="List your scans"
          code={`curl -s ${origin}/api/scans \\\n  -H "Authorization: Bearer ${token}"`}
        />
        <CodeBlock
          label="Launch a scan (read & write token)"
          code={`curl -s -X POST ${origin}/api/scans \\\n  -H "Authorization: Bearer ${token}" \\\n  -H "Content-Type: application/json" \\\n  -d '{"targets":["${publicMode ? "scanme.nmap.org" : "example.com"}"],"config":{"intensity":"quick"}}'`}
        />
        <CodeBlock
          label="Download the PDF report and SARIF"
          code={`curl -s -o report.pdf "${origin}/api/scans/SCAN_ID/export?format=pdf" -H "Authorization: Bearer ${token}"\ncurl -s -o flibo.sarif "${origin}/api/scans/SCAN_ID/export?format=sarif" -H "Authorization: Bearer ${token}"`}
        />
        <CodeBlock
          label="GitHub Actions: send the latest scan to code scanning"
          code={`- name: Fetch Flibo results\n  run: |\n    ID=$(curl -s "${origin}/api/scans?status=complete&limit=1" \\\n      -H "Authorization: Bearer \${{ secrets.FLIBO_TOKEN }}" | jq -r '.[0].id')\n    curl -s -o flibo.sarif "${origin}/api/scans/$ID/export?format=sarif" \\\n      -H "Authorization: Bearer \${{ secrets.FLIBO_TOKEN }}"\n- uses: github/codeql-action/upload-sarif@v3\n  with:\n    sarif_file: flibo.sarif`}
        />
      </Section>

      <Section icon={ExternalLink} title="Endpoint reference">
        <p className="text-sm text-muted-foreground">
          Full schema:{" "}
          <a href="/api/openapi.json" target="_blank" rel="noreferrer" className="font-mono text-primary hover:underline">
            /api/openapi.json
          </a>{" "}
          (OpenAPI 3.1, works with Postman, Insomnia and code generators).
        </p>
        {!spec ? (
          <div className="flex items-center gap-2 text-sm text-muted-foreground">
            <Loader2 className="size-4 animate-spin" /> Loading…
          </div>
        ) : (
          tags.map((tag) => (
            <div key={tag}>
              <div className="mb-1.5 font-mono text-[11px] uppercase tracking-wider text-muted-foreground">{tag}</div>
              <div className="divide-y divide-border/30 rounded-2xl border border-border/50">
                {ops
                  .filter((o) => o.tags[0] === tag)
                  .map((o) => (
                    <div key={`${o.method} ${o.path}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5">
                      <span className={cn("w-14 rounded border px-1.5 text-center font-mono text-[10px] font-semibold", METHOD_COLOR[o.method])}>
                        {o.method}
                      </span>
                      <code className="font-mono text-xs">{o.path}</code>
                      <span className="text-xs text-muted-foreground">{o.summary}</span>
                      {o["x-scope"] === "write" && (
                        <span className="ml-auto rounded border border-border/50 px-1.5 font-mono text-[10px] text-muted-foreground">write</span>
                      )}
                    </div>
                  ))}
              </div>
            </div>
          ))
        )}
      </Section>
    </div>
  );
}

function NewTokenForm({
  publicMode,
  onCreated,
}: {
  publicMode: boolean;
  onCreated: (t: ApiToken & { token: string }) => void;
}) {
  const [name, setName] = useState("");
  const [write, setWrite] = useState(false);
  const [expiry, setExpiry] = useState("90");
  const [saving, setSaving] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    try {
      const t = await api.createToken({
        name: name.trim(),
        scopes: write ? ["read", "write"] : ["read"],
        expiresInDays: expiry === "never" ? null : Number(expiry),
      });
      onCreated(t);
      setName("");
    } catch (err) {
      toast.error("Couldn't create token", { description: errMsg(err) });
    } finally {
      setSaving(false);
    }
  }

  const select = "mt-1.5 w-full rounded-xl border border-input bg-background px-3 py-2 text-sm";
  return (
    <form onSubmit={(e) => void submit(e)} className="grid gap-3 sm:grid-cols-[1fr_auto_auto_auto] sm:items-end">
      <div>
        <Label htmlFor="tok-name" className="font-mono text-[11px] uppercase tracking-wider text-muted-foreground">
          Token name
        </Label>
        <Input
          id="tok-name"
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="CI pipeline"
          maxLength={60}
          className="mt-1.5 rounded-xl border-border/60 bg-background/70 text-sm"
          required
        />
      </div>
      <div>
        <Label htmlFor="tok-access" className="font-mono text-[11px] uppercase tracking-wider text-muted-foreground">
          Access
        </Label>
        <select id="tok-access" value={write ? "write" : "read"} onChange={(e) => setWrite(e.target.value === "write")} className={select}>
          <option value="read">Read only</option>
          <option value="write">Read & write</option>
        </select>
      </div>
      <div>
        <Label htmlFor="tok-exp" className="font-mono text-[11px] uppercase tracking-wider text-muted-foreground">
          Expires
        </Label>
        <select id="tok-exp" value={expiry} onChange={(e) => setExpiry(e.target.value)} className={select}>
          <option value="7">7 days</option>
          <option value="30">30 days</option>
          <option value="90">90 days</option>
          <option value="365">1 year</option>
          {!publicMode && <option value="never">Never</option>}
        </select>
      </div>
      <Button type="submit" disabled={saving || !name.trim()} className="rounded-xl">
        {saving ? <Loader2 className="size-4 animate-spin" /> : <Plus className="size-4" />} Create token
      </Button>
    </form>
  );
}
