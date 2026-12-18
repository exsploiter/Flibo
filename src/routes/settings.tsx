import { createFileRoute } from "@tanstack/react-router";
import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";
import {
  BadgeCheck,
  Bell,
  Copy,
  Database,
  Globe,
  KeyRound,
  Loader2,
  RefreshCw,
  Save,
  Send,
  SlidersHorizontal,
  Trash2,
} from "lucide-react";
import {
  DEFAULT_SETTINGS,
  loadSettings,
  refreshScans,
  saveSettings,
  type AppSettings,
} from "@/lib/store";
import { api, type VerifiedDomain } from "@/lib/api";
import { useServerConfig } from "@/lib/server-config";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";

export const Route = createFileRoute("/settings")({
  component: SettingsPage,
  head: () => ({
    meta: [
      { title: "Settings — Flibo" },
      { name: "description", content: "Verified domains, API keys, report branding and defaults." },
      { property: "og:title", content: "Settings — Flibo" },
      {
        property: "og:description",
        content: "Verified domains, API keys, report branding and defaults.",
      },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
});

function Card({
  icon: Icon,
  title,
  children,
}: {
  icon: typeof Bell;
  title: string;
  children: React.ReactNode;
}) {
  return (
    <section className="rounded-3xl border border-border/60 bg-card p-6">
      <h2 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-muted-foreground">
        <Icon className="size-4 text-primary" /> {title}
      </h2>
      <div className="mt-4 space-y-4">{children}</div>
    </section>
  );
}

function FieldLabel({ children, htmlFor }: { children: React.ReactNode; htmlFor?: string }) {
  return (
    <Label
      htmlFor={htmlFor}
      className="font-mono text-[11px] uppercase tracking-wider text-muted-foreground"
    >
      {children}
    </Label>
  );
}

const errMsg = (err: unknown) => (err instanceof Error ? err.message : String(err));

function AlertsCard({
  s,
  set,
  loading,
  persist,
}: {
  s: AppSettings;
  set: <K extends keyof AppSettings>(k: K, v: AppSettings[K]) => void;
  loading: boolean;
  persist: (quiet?: boolean) => Promise<boolean>;
}) {
  const [testing, setTesting] = useState(false);
  const [secret, setSecret] = useState<string | null>(null);

  async function sendTest() {
    setTesting(true);
    try {
      if (!(await persist(true))) return;
      const r = await api.testAlert();
      const failed = Object.entries(r.failed);
      if (failed.length === 0) toast.success(`Test alert sent to ${r.sent.join(", ")}`);
      else
        toast.error(r.sent.length ? `Sent to ${r.sent.join(", ")}, but some failed` : "Test alert failed", {
          description: failed.map(([k, v]) => `${k}: ${v}`).join(" · "),
        });
    } catch (err) {
      toast.error("Test alert failed", { description: errMsg(err) });
    } finally {
      setTesting(false);
    }
  }

  async function rotate() {
    if (s.webhookSecret && !confirm("Replace the signing secret? Receivers using the old one will reject alerts."))
      return;
    try {
      const r = await api.rotateWebhookSecret();
      setSecret(r.webhookSecret);
      set("webhookSecret", "set");
    } catch (err) {
      toast.error("Couldn't create a secret", { description: errMsg(err) });
    }
  }

  const fields = [
    ["slackWebhookUrl", "Slack incoming webhook", "https://hooks.slack.com/services/…"],
    ["discordWebhookUrl", "Discord webhook", "https://discord.com/api/webhooks/…"],
    ["webhookUrl", "Generic JSON webhook", "https://example.com/hooks/flibo"],
  ] as const;

  return (
    <Card icon={Send} title="Alerts">
      <p className="text-xs text-muted-foreground">
        Monitors send an alert here when a scheduled scan finds something new. Leave a field empty to turn
        that channel off.
      </p>
      {fields.map(([key, label, placeholder]) => (
        <div key={key}>
          <FieldLabel htmlFor={key}>{label}</FieldLabel>
          <Input
            id={key}
            value={s[key] || ""}
            disabled={loading}
            onChange={(e) => set(key, e.target.value)}
            onFocus={(e) => {
              // Masked values can't be edited in place: select them so typing replaces them.
              if (e.target.value.includes("••••")) e.target.select();
            }}
            placeholder={placeholder}
            className="mt-1.5 rounded-xl border-border/60 bg-background/70 font-mono text-xs"
          />
        </div>
      ))}
      {s.webhookUrl && (
        <div className="rounded-2xl border border-border/50 bg-muted/40 px-4 py-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="text-sm font-medium">Signing secret</div>
              <div className="text-muted-foreground">
                Each request carries <code className="font-mono">X-Flibo-Signature: sha256=HMAC(body)</code>.
              </div>
            </div>
            <Button variant="outline" size="sm" className="rounded-lg" onClick={() => void rotate()}>
              <RefreshCw className="size-3.5" /> {s.webhookSecret ? "Rotate" : "Create"}
            </Button>
          </div>
          {secret && (
            <div className="mt-3 flex items-center gap-2">
              <code className="flex-1 truncate rounded-lg bg-background px-2 py-1.5 font-mono">{secret}</code>
              <Button
                variant="ghost"
                size="icon"
                className="size-8 rounded-lg"
                aria-label="Copy secret"
                onClick={() => {
                  void navigator.clipboard.writeText(secret);
                  toast.success("Copied — it won't be shown again");
                }}
              >
                <Copy className="size-3.5" />
              </Button>
            </div>
          )}
          {!secret && s.webhookSecret === "set" && (
            <div className="mt-2 text-muted-foreground">A secret is set. Rotate to see a new one.</div>
          )}
        </div>
      )}
      <div className="flex justify-end">
        <Button
          variant="outline"
          className="rounded-xl"
          disabled={testing || loading || !(s.slackWebhookUrl || s.discordWebhookUrl || s.webhookUrl)}
          onClick={() => void sendTest()}
        >
          {testing ? <Loader2 className="size-4 animate-spin" /> : <Send className="size-4" />} Save & send test alert
        </Button>
      </div>
    </Card>
  );
}

function SettingsPage() {
  const config = useServerConfig();
  const publicMode = config?.mode === "public";
  const [s, setS] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    loadSettings()
      .then(setS)
      .catch((err) => toast.error("Couldn't load settings", { description: errMsg(err) }))
      .finally(() => setLoading(false));
  }, []);

  function set<K extends keyof AppSettings>(k: K, v: AppSettings[K]) {
    setS((prev) => ({ ...prev, [k]: v }));
  }

  /** Save; returns false on failure. `quiet` skips the success toast. */
  async function save(quiet = false): Promise<boolean> {
    setSaving(true);
    try {
      setS(await saveSettings(s));
      if (!quiet) toast.success("Settings saved");
      return true;
    } catch (err) {
      toast.error("Couldn't save settings", { description: errMsg(err) });
      return false;
    } finally {
      setSaving(false);
    }
  }

  async function pruneNow() {
    try {
      await saveSettings(s);
      const res = (await api.cleanupRetention()).prunedCount;
      await refreshScans();
      toast.success(
        res === 0 ? "Nothing to delete" : `Deleted ${res} old scan${res === 1 ? "" : "s"}`,
      );
    } catch (err) {
      toast.error("Cleanup failed", { description: errMsg(err) });
    }
  }

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Settings</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          {publicMode
            ? "Saved to your account."
            : "Saved by the local Flibo engine on this machine."}
        </p>
      </div>

      {publicMode && <DomainsCard />}

      <Card icon={KeyRound} title="API keys & integrations">
        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <FieldLabel htmlFor="cve-key">CVE database key (NVD)</FieldLabel>
            <Input
              id="cve-key"
              type="password"
              value={s.cveApiKey}
              disabled={loading}
              onChange={(e) => set("cveApiKey", e.target.value)}
              placeholder="NVD API key"
              className="mt-1.5 rounded-xl border-border/60 bg-background/70 font-mono text-xs"
            />
          </div>
          {!publicMode && (
            <div>
              <FieldLabel htmlFor="nmap-url">nmap backend endpoint</FieldLabel>
              <Input
                id="nmap-url"
                value={s.nmapBackendUrl}
                disabled={loading}
                onChange={(e) => set("nmapBackendUrl", e.target.value)}
                placeholder="https://scanner.internal/api"
                className="mt-1.5 rounded-xl border-border/60 bg-background/70 font-mono text-xs"
              />
            </div>
          )}
        </div>
        <p className="text-xs text-muted-foreground">
          Keys are stored server-side and never sent back to the browser in full.
        </p>
      </Card>

      <Card icon={Bell} title="Notifications">
        <div className="flex items-center justify-between rounded-2xl border border-border/50 bg-muted/40 px-4 py-3">
          <div>
            <div className="text-sm font-medium">In-app toast on completion</div>
            <div className="text-xs text-muted-foreground">
              Notify when a scan finishes or partially fails
            </div>
          </div>
          <Switch checked={s.notifyInApp} onCheckedChange={(v) => set("notifyInApp", v)} />
        </div>
      </Card>

      <AlertsCard s={s} set={set} loading={loading} persist={save} />

      <Card icon={SlidersHorizontal} title="Engagement & report branding">
        <div className="grid gap-4 sm:grid-cols-3">
          {(
            [
              ["operatorName", "Operator name", "Lead Analyst"],
              ["clientName", "Target client / entity", "Acme Corp"],
              ["engagementName", "Engagement name", "Q4 Red Team Sweep"],
            ] as const
          ).map(([key, label, placeholder]) => (
            <div key={key}>
              <FieldLabel htmlFor={key}>{label}</FieldLabel>
              <Input
                id={key}
                value={s[key] || ""}
                onChange={(e) => set(key, e.target.value)}
                placeholder={placeholder}
                className="mt-1.5 rounded-xl border-border/60 bg-background/70 font-mono text-xs"
              />
            </div>
          ))}
        </div>
      </Card>

      <Card icon={SlidersHorizontal} title="Scan defaults">
        <div className="sm:w-64">
          <FieldLabel htmlFor="profile">Default profile</FieldLabel>
          <select
            id="profile"
            value={s.defaultProfile}
            onChange={(e) => set("defaultProfile", e.target.value)}
            className="mt-1.5 w-full rounded-xl border border-input bg-background px-3 py-2 text-sm"
          >
            <option value="quick">Quick Sweep</option>
            <option value="standard">Full Audit</option>
            {!publicMode && <option value="deep">Deep Recon</option>}
          </select>
        </div>
      </Card>

      <Card icon={Database} title="Data retention">
        <div className="flex flex-wrap items-end gap-3">
          <div className="sm:w-64">
            <FieldLabel htmlFor="retention">Delete scans older than</FieldLabel>
            <select
              id="retention"
              value={s.retentionDays}
              onChange={(e) => set("retentionDays", e.target.value)}
              className="mt-1.5 w-full rounded-xl border border-input bg-background px-3 py-2 text-sm"
            >
              <option value="7">7 days</option>
              <option value="30">30 days</option>
              <option value="90">90 days</option>
              <option value="365">1 year</option>
              <option value="never">Never</option>
            </select>
          </div>
          <Button
            variant="outline"
            className="rounded-xl"
            onClick={() => void pruneNow()}
            disabled={s.retentionDays === "never"}
          >
            <Trash2 className="size-4" /> Delete old scans now
          </Button>
        </div>
        <p className="text-xs text-muted-foreground">Pinned scans are always kept.</p>
      </Card>

      <Button
        variant="hero"
        size="lg"
        className="rounded-2xl"
        onClick={() => void save()}
        disabled={saving || loading}
      >
        {saving ? <Loader2 className="size-4 animate-spin" /> : <Save className="size-4" />} Save
        settings
      </Button>
    </div>
  );
}

function DomainsCard() {
  const [domains, setDomains] = useState<VerifiedDomain[] | null>(null);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState<string | null>(null);

  const reload = useCallback(() => {
    api
      .listDomains()
      .then(setDomains)
      .catch((err) => toast.error("Couldn't load domains", { description: errMsg(err) }));
  }, []);
  useEffect(reload, [reload]);

  async function add() {
    if (!input.trim()) return;
    setBusy("add");
    try {
      await api.addDomain(input.trim());
      setInput("");
      reload();
    } catch (err) {
      toast.error("Couldn't add domain", { description: errMsg(err) });
    } finally {
      setBusy(null);
    }
  }

  async function verify(domain: string) {
    setBusy(domain);
    try {
      await api.verifyDomain(domain);
      toast.success(`${domain} verified`, {
        description: "You can now scan it and its subdomains.",
      });
      reload();
    } catch (err) {
      toast.error("Not verified yet", { description: errMsg(err) });
    } finally {
      setBusy(null);
    }
  }

  async function remove(domain: string) {
    try {
      await api.deleteDomain(domain);
      reload();
    } catch (err) {
      toast.error("Couldn't remove domain", { description: errMsg(err) });
    }
  }

  function copy(text: string) {
    void navigator.clipboard.writeText(text).then(() => toast.success("Copied"));
  }

  return (
    <Card icon={Globe} title="Verified domains">
      <p className="text-sm text-muted-foreground">
        Prove you control a domain by adding a DNS TXT record. Once verified you can scan it and any
        of its subdomains.
      </p>
      <form
        className="flex gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          void add();
        }}
      >
        <label htmlFor="new-domain" className="sr-only">
          Domain
        </label>
        <Input
          id="new-domain"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="example.com"
          className="rounded-xl border-border/60 bg-background/70 font-mono text-xs"
        />
        <Button type="submit" variant="outline" className="rounded-xl" disabled={busy === "add"}>
          {busy === "add" && <Loader2 className="size-4 animate-spin" />} Add domain
        </Button>
      </form>

      {domains === null ? (
        <Loader2 className="size-4 animate-spin text-muted-foreground" />
      ) : domains.length === 0 ? (
        <p className="text-xs text-muted-foreground">No domains yet.</p>
      ) : (
        <ul className="space-y-3">
          {domains.map((d) => (
            <li key={d.domain} className="rounded-2xl border border-border/50 bg-muted/30 p-4">
              <div className="flex items-center gap-2">
                <span className="font-mono text-sm font-medium">{d.domain}</span>
                {d.verifiedAt ? (
                  <span className="inline-flex items-center gap-1 rounded-full bg-low/15 px-2 py-0.5 text-[11px] font-medium text-low">
                    <BadgeCheck className="size-3.5" /> verified
                  </span>
                ) : (
                  <span className="rounded-full bg-medium/15 px-2 py-0.5 text-[11px] font-medium text-medium">
                    pending
                  </span>
                )}
                <button
                  onClick={() => void remove(d.domain)}
                  aria-label={`Remove ${d.domain}`}
                  className="ml-auto rounded-lg p-1.5 text-muted-foreground hover:bg-accent hover:text-foreground"
                >
                  <Trash2 className="size-4" />
                </button>
              </div>
              {!d.verifiedAt && (
                <div className="mt-3 space-y-2 text-xs">
                  <p className="text-muted-foreground">
                    Add this TXT record at your DNS provider, then press Verify:
                  </p>
                  {(
                    [
                      ["Name", d.recordName],
                      ["Value", d.token],
                    ] as const
                  ).map(([label, value]) => (
                    <div key={label} className="flex items-center gap-2">
                      <span className="w-12 shrink-0 font-mono uppercase tracking-wider text-muted-foreground/80">
                        {label}
                      </span>
                      <code className="min-w-0 flex-1 truncate rounded-lg bg-background/80 px-2 py-1.5 font-mono">
                        {value}
                      </code>
                      <button
                        onClick={() => copy(value)}
                        aria-label={`Copy ${label.toLowerCase()}`}
                        className="rounded-lg p-1.5 text-muted-foreground hover:bg-accent hover:text-foreground"
                      >
                        <Copy className="size-3.5" />
                      </button>
                    </div>
                  ))}
                  <Button
                    size="sm"
                    className="rounded-xl"
                    onClick={() => void verify(d.domain)}
                    disabled={busy === d.domain}
                  >
                    {busy === d.domain && <Loader2 className="size-3.5 animate-spin" />} Verify
                  </Button>
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
