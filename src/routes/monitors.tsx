import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";
import { formatDistanceToNow } from "date-fns";
import { AlertTriangle, BellRing, CalendarClock, Loader2, Play, Plus, Trash2 } from "lucide-react";
import { api, type MonitorInput } from "@/lib/api";
import { loadSettings, refreshScans } from "@/lib/store";
import { ensureRunner } from "@/lib/runner";
import { PROFILES } from "@/lib/profiles";
import { useServerConfig } from "@/lib/server-config";
import type { Monitor, MonitorInterval, Severity } from "@/lib/types";
import { EmptyState } from "@/components/ui-bits";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";

export const Route = createFileRoute("/monitors")({
  component: MonitorsPage,
  head: () => ({
    meta: [
      { title: "Monitors — Flibo" },
      {
        name: "description",
        content: "Scheduled scans that alert you in Slack, Discord or a webhook when something changes.",
      },
      { property: "og:title", content: "Monitors — Flibo" },
      { property: "og:type", content: "website" },
    ],
  }),
});

const INTERVAL_LABEL: Record<MonitorInterval, string> = {
  hourly: "Every hour",
  "6h": "Every 6 hours",
  daily: "Daily",
  weekly: "Weekly",
};

const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical only",
  high: "High and above",
  medium: "Medium and above",
  low: "Low and above",
  info: "Everything",
};

const errMsg = (err: unknown) => (err instanceof Error ? err.message : String(err));

function FieldLabel({ children, htmlFor }: { children: React.ReactNode; htmlFor?: string }) {
  return (
    <Label htmlFor={htmlFor} className="font-mono text-[11px] uppercase tracking-wider text-muted-foreground">
      {children}
    </Label>
  );
}

const selectClass = "mt-1.5 w-full rounded-xl border border-input bg-background px-3 py-2 text-sm";

function MonitorsPage() {
  const config = useServerConfig();
  const navigate = useNavigate();
  const intervals = config?.monitorIntervals ?? ["daily", "weekly"];
  const [monitors, setMonitors] = useState<Monitor[] | null>(null);
  const [hasChannel, setHasChannel] = useState<boolean | null>(null);
  const [showForm, setShowForm] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);

  const reload = useCallback(async () => {
    try {
      setMonitors(await api.listMonitors());
    } catch (err) {
      toast.error("Couldn't load monitors", { description: errMsg(err) });
      setMonitors([]);
    }
  }, []);

  useEffect(() => {
    void reload();
    loadSettings()
      .then((s) => setHasChannel(!!(s.slackWebhookUrl || s.discordWebhookUrl || s.webhookUrl)))
      .catch(() => setHasChannel(null));
  }, [reload]);

  useEffect(() => {
    if (monitors && monitors.length === 0) setShowForm(true);
  }, [monitors]);

  async function patch(m: Monitor, input: MonitorInput) {
    setBusy(m.id);
    try {
      const updated = await api.updateMonitor(m.id, input);
      setMonitors((list) => list?.map((x) => (x.id === m.id ? updated : x)) ?? null);
    } catch (err) {
      toast.error("Couldn't update monitor", { description: errMsg(err) });
    } finally {
      setBusy(null);
    }
  }

  async function runNow(m: Monitor) {
    setBusy(m.id);
    try {
      const { scanIds } = await api.runMonitor(m.id);
      await refreshScans();
      scanIds.forEach(ensureRunner);
      toast.success(scanIds.length > 1 ? `Queued ${scanIds.length} scans` : "Scan started");
      if (scanIds[0]) void navigate({ to: "/scan/$id", params: { id: scanIds[0] } });
    } catch (err) {
      toast.error("Run refused", { description: errMsg(err) });
      void reload();
    } finally {
      setBusy(null);
    }
  }

  async function remove(m: Monitor) {
    if (!confirm(`Delete monitor "${m.name}"? Its past scans stay in history.`)) return;
    try {
      await api.deleteMonitor(m.id);
      setMonitors((list) => list?.filter((x) => x.id !== m.id) ?? null);
      toast.success("Monitor deleted");
    } catch (err) {
      toast.error("Delete failed", { description: errMsg(err) });
    }
  }

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Monitors</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Re-scan targets on a schedule and get an alert when new findings appear.
          </p>
        </div>
        {!showForm && (
          <Button onClick={() => setShowForm(true)} className="rounded-xl">
            <Plus className="size-4" /> New monitor
          </Button>
        )}
      </div>

      {hasChannel === false && (
        <div className="flex items-start gap-3 rounded-2xl border border-medium/40 bg-medium/10 px-4 py-3 text-sm">
          <BellRing className="mt-0.5 size-4 shrink-0 text-medium" />
          <div>
            Monitors will run, but no alerts will be sent until you add a Slack, Discord or webhook URL in{" "}
            <Link to="/settings" className="font-medium text-primary underline-offset-2 hover:underline">
              Settings → Alerts
            </Link>
            .
          </div>
        </div>
      )}

      {showForm && (
        <NewMonitorForm
          intervals={intervals}
          publicMode={config?.mode === "public"}
          onCancel={monitors?.length ? () => setShowForm(false) : undefined}
          onCreated={(m) => {
            setMonitors((list) => [m, ...(list ?? [])]);
            setShowForm(false);
            toast.success("Monitor created", { description: "The first scan starts within a few minutes." });
          }}
        />
      )}

      {monitors === null ? (
        <div className="flex items-center gap-2 text-sm text-muted-foreground">
          <Loader2 className="size-4 animate-spin" /> Loading monitors…
        </div>
      ) : monitors.length === 0 ? (
        !showForm && (
          <EmptyState
            icon={CalendarClock}
            title="No monitors yet"
            body="Create one to re-scan a target on a schedule."
          />
        )
      ) : (
        <div className="space-y-3">
          {monitors.map((m) => (
            <MonitorRow
              key={m.id}
              m={m}
              busy={busy === m.id}
              intervals={intervals}
              onPatch={(input) => void patch(m, input)}
              onRun={() => void runNow(m)}
              onDelete={() => void remove(m)}
            />
          ))}
        </div>
      )}

      <p className="text-xs text-muted-foreground">
        {config?.mode === "public"
          ? "Scheduled runs count toward your daily scan limit. A run is skipped if the previous one hasn't finished."
          : "While the dev server is running, due monitors are checked every minute. A run is skipped if the previous one hasn't finished."}
      </p>
    </div>
  );
}

function MonitorRow({
  m,
  busy,
  intervals,
  onPatch,
  onRun,
  onDelete,
}: {
  m: Monitor;
  busy: boolean;
  intervals: MonitorInterval[];
  onPatch: (input: MonitorInput) => void;
  onRun: () => void;
  onDelete: () => void;
}) {
  const lastScan = m.lastScanIds?.[0];
  return (
    <div className="rounded-2xl border border-border/50 bg-card p-4 shadow-panel">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="truncate font-medium">{m.name}</span>
            {!m.enabled && (
              <span className="rounded border border-border/60 px-1.5 font-mono text-[10px] uppercase text-muted-foreground">
                Paused
              </span>
            )}
          </div>
          <div className="mt-1 flex flex-wrap gap-1.5">
            {m.targets.map((t) => (
              <span key={t} className="rounded-md bg-muted/60 px-1.5 py-0.5 font-mono text-[11px]">
                {t}
              </span>
            ))}
          </div>
        </div>
        <div className="flex items-center gap-1">
          <Switch
            checked={m.enabled}
            disabled={busy}
            onCheckedChange={(v) => onPatch({ enabled: v })}
            aria-label={m.enabled ? "Pause monitor" : "Resume monitor"}
          />
          <Button variant="ghost" size="icon" className="size-8 rounded-lg" disabled={busy} onClick={onRun} aria-label="Run now">
            {busy ? <Loader2 className="size-3.5 animate-spin" /> : <Play className="size-3.5" />}
          </Button>
          <Button
            variant="ghost"
            size="icon"
            className="size-8 rounded-lg text-critical hover:bg-critical/10"
            onClick={onDelete}
            aria-label="Delete monitor"
          >
            <Trash2 className="size-3.5" />
          </Button>
        </div>
      </div>

      <div className="mt-3 grid gap-3 text-xs sm:grid-cols-4">
        <div>
          <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">Schedule</div>
          <select
            value={m.interval}
            disabled={busy}
            onChange={(e) => onPatch({ interval: e.target.value as MonitorInterval })}
            className="mt-1 w-full rounded-lg border border-input bg-background px-2 py-1 text-xs"
          >
            {intervals.map((i) => (
              <option key={i} value={i}>
                {INTERVAL_LABEL[i]}
              </option>
            ))}
            {!intervals.includes(m.interval) && <option value={m.interval}>{INTERVAL_LABEL[m.interval]}</option>}
          </select>
        </div>
        <div>
          <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">Alert on</div>
          <select
            value={m.alertMinSeverity}
            disabled={busy}
            onChange={(e) => onPatch({ alertMinSeverity: e.target.value as Severity })}
            className="mt-1 w-full rounded-lg border border-input bg-background px-2 py-1 text-xs"
          >
            {(Object.keys(SEVERITY_LABEL) as Severity[]).map((s) => (
              <option key={s} value={s}>
                {SEVERITY_LABEL[s]}
              </option>
            ))}
          </select>
        </div>
        <div>
          <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">Next run</div>
          <div className="mt-1.5">
            {m.enabled ? (m.nextRunAt <= Date.now() ? "Due now" : formatDistanceToNow(m.nextRunAt, { addSuffix: true })) : "—"}
          </div>
        </div>
        <div>
          <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">Last run</div>
          <div className="mt-1.5">
            {m.lastRunAt ? (
              lastScan && !m.lastError ? (
                <Link to="/scan/$id" params={{ id: lastScan }} className="text-primary hover:underline">
                  {formatDistanceToNow(m.lastRunAt, { addSuffix: true })}
                </Link>
              ) : (
                formatDistanceToNow(m.lastRunAt, { addSuffix: true })
              )
            ) : (
              "Never"
            )}
          </div>
        </div>
      </div>

      <label className="mt-3 flex items-center gap-2 text-xs text-muted-foreground">
        <Switch
          checked={m.alertOnResolved}
          disabled={busy}
          onCheckedChange={(v) => onPatch({ alertOnResolved: v })}
          className="scale-75"
        />
        Also alert when findings are resolved
      </label>

      {m.lastError && (
        <div className="mt-3 flex items-start gap-2 rounded-xl border border-critical/30 bg-critical/10 px-3 py-2 text-xs">
          <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-critical" />
          <span>Last run didn't start: {m.lastError}</span>
        </div>
      )}
    </div>
  );
}

function NewMonitorForm({
  intervals,
  publicMode,
  onCancel,
  onCreated,
}: {
  intervals: MonitorInterval[];
  publicMode: boolean;
  onCancel?: (() => void) | undefined;
  onCreated: (m: Monitor) => void;
}) {
  const [name, setName] = useState("");
  const [targets, setTargets] = useState("");
  const [profile, setProfile] = useState(PROFILES[1]!.id);
  const [interval, setCadence] = useState<MonitorInterval>(intervals.includes("daily") ? "daily" : intervals[0]!);
  const [severity, setSeverity] = useState<Severity>("high");
  const [onResolved, setOnResolved] = useState(false);
  const [saving, setSaving] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const p = PROFILES.find((x) => x.id === profile) ?? PROFILES[1]!;
    setSaving(true);
    try {
      const m = await api.createMonitor({
        name: name.trim() || undefined,
        targets: targets
          .split(/[\s,]+/)
          .map((t) => t.trim())
          .filter(Boolean),
        interval,
        alertMinSeverity: severity,
        alertOnResolved: onResolved,
        config: { agents: p.agents, intensity: p.intensity, ports: p.ports, stealth: p.stealth },
      });
      onCreated(m);
    } catch (err) {
      toast.error("Couldn't create monitor", { description: errMsg(err) });
    } finally {
      setSaving(false);
    }
  }

  return (
    <form onSubmit={(e) => void submit(e)} className="space-y-4 rounded-3xl border border-border/60 bg-card p-6">
      <h2 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-muted-foreground">
        <CalendarClock className="size-4 text-primary" /> New monitor
      </h2>
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="sm:col-span-2">
          <FieldLabel htmlFor="mon-targets">Targets</FieldLabel>
          <Input
            id="mon-targets"
            value={targets}
            onChange={(e) => setTargets(e.target.value)}
            placeholder={publicMode ? "scanme.nmap.org or a domain you verified" : "example.com, api.example.com"}
            className="mt-1.5 rounded-xl border-border/60 bg-background/70 font-mono text-xs"
            required
          />
        </div>
        <div>
          <FieldLabel htmlFor="mon-name">Name (optional)</FieldLabel>
          <Input
            id="mon-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Production perimeter"
            className="mt-1.5 rounded-xl border-border/60 bg-background/70 text-sm"
          />
        </div>
        <div>
          <FieldLabel htmlFor="mon-profile">Scan profile</FieldLabel>
          <select id="mon-profile" value={profile} onChange={(e) => setProfile(e.target.value)} className={selectClass}>
            {PROFILES.map((p) => (
              <option key={p.id} value={p.id}>
                {p.label}
              </option>
            ))}
          </select>
        </div>
        <div>
          <FieldLabel htmlFor="mon-interval">Schedule</FieldLabel>
          <select
            id="mon-interval"
            value={interval}
            onChange={(e) => setCadence(e.target.value as MonitorInterval)}
            className={selectClass}
          >
            {intervals.map((i) => (
              <option key={i} value={i}>
                {INTERVAL_LABEL[i]}
              </option>
            ))}
          </select>
        </div>
        <div>
          <FieldLabel htmlFor="mon-sev">Alert on new findings</FieldLabel>
          <select
            id="mon-sev"
            value={severity}
            onChange={(e) => setSeverity(e.target.value as Severity)}
            className={selectClass}
          >
            {(Object.keys(SEVERITY_LABEL) as Severity[]).map((s) => (
              <option key={s} value={s}>
                {SEVERITY_LABEL[s]}
              </option>
            ))}
          </select>
        </div>
      </div>
      <label className="flex items-center gap-2 text-sm">
        <Switch checked={onResolved} onCheckedChange={setOnResolved} />
        Also alert when findings are resolved
      </label>
      <div className="flex justify-end gap-2">
        {onCancel && (
          <Button type="button" variant="ghost" onClick={onCancel} className="rounded-xl">
            Cancel
          </Button>
        )}
        <Button type="submit" disabled={saving || !targets.trim()} className="rounded-xl">
          {saving ? <Loader2 className="size-4 animate-spin" /> : <Plus className="size-4" />} Create monitor
        </Button>
      </div>
    </form>
  );
}
