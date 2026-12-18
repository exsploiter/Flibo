import { createFileRoute, Link } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { formatDistanceToNow } from "date-fns";
import { Boxes, Crosshair, Eye, Loader2, RefreshCw, Search, ShieldAlert } from "lucide-react";
import { api, type HostAsset, type Inventory, type ServiceAsset, type TechAsset } from "@/lib/api";
import type { Severity } from "@/lib/types";
import { EmptyState, SeverityBadge } from "@/components/ui-bits";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/assets")({
  component: AssetsPage,
  head: () => ({
    meta: [
      { title: "Assets — Flibo" },
      { name: "description", content: "Every host, service and technology Flibo has seen across your scans." },
      { property: "og:title", content: "Assets — Flibo" },
      { property: "og:type", content: "website" },
    ],
  }),
});

type Tab = "hosts" | "services" | "technologies";

const ago = (ms: number) => formatDistanceToNow(ms, { addSuffix: true });

function worstOf(counts: Record<Severity, number> | undefined): Severity | null {
  if (!counts) return null;
  return (["critical", "high", "medium", "low"] as const).find((s) => counts[s] > 0) ?? null;
}

function StatusChip({ status }: { status: "active" | "gone" }) {
  return (
    <span
      className={cn(
        "rounded-md border px-1.5 py-0.5 font-mono text-[10px] uppercase",
        status === "active" ? "border-low/40 text-low" : "border-border/60 text-muted-foreground line-through",
      )}
      title={status === "gone" ? "Not seen in the latest scan of its target" : "Seen in the latest scan"}
    >
      {status}
    </span>
  );
}

function Stat({ label, value, hint }: { label: string; value: number | string; hint?: string | undefined }) {
  return (
    <div className="rounded-2xl border border-border/50 bg-card px-4 py-3 shadow-panel">
      <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">{label}</div>
      <div className="mt-1 text-2xl font-bold tabular-nums">{value}</div>
      {hint && <div className="text-[11px] text-muted-foreground">{hint}</div>}
    </div>
  );
}

const th = "px-4 py-2.5 text-left";
const td = "px-4 py-3 align-top";

function AssetsPage() {
  const [inv, setInv] = useState<Inventory | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [tab, setTab] = useState<Tab>("hosts");
  const [q, setQ] = useState("");
  const [showGone, setShowGone] = useState(false);

  async function load() {
    setLoading(true);
    try {
      setInv(await api.getAssets());
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  const needle = q.trim().toLowerCase();
  const visible = <T extends { status: "active" | "gone" }>(list: T[], text: (x: T) => string) =>
    list.filter((x) => (showGone || x.status === "active") && (!needle || text(x).toLowerCase().includes(needle)));

  const hosts = inv ? visible(inv.hosts, (h) => [h.name, h.target, ...h.ips].join(" ")) : [];
  const services = inv
    ? visible(inv.services, (s) => `${s.host} ${s.port} ${s.service} ${s.product ?? ""} ${s.version ?? ""}`)
    : [];
  const techs = inv ? visible(inv.technologies, (t) => `${t.name} ${t.version ?? ""} ${t.category} ${t.hosts.join(" ")}`) : [];

  const tabs: { id: Tab; label: string; count: number }[] = [
    { id: "hosts", label: "Hosts", count: hosts.length },
    { id: "services", label: "Services", count: services.length },
    { id: "technologies", label: "Technologies", count: techs.length },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Assets</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Every host, service and technology seen across your finished scans.
          </p>
        </div>
        <Button variant="outline" size="sm" className="rounded-xl" onClick={() => void load()} disabled={loading}>
          {loading ? <Loader2 className="size-3.5 animate-spin" /> : <RefreshCw className="size-3.5" />} Refresh
        </Button>
      </div>

      {error && (
        <div className="rounded-2xl border border-critical/30 bg-critical/10 px-4 py-3 text-sm">Couldn't load assets: {error}</div>
      )}

      {!inv && !error ? (
        <div className="flex items-center gap-2 text-sm text-muted-foreground">
          <Loader2 className="size-4 animate-spin" /> Building inventory…
        </div>
      ) : inv && inv.summary.scansAnalyzed === 0 ? (
        <EmptyState icon={Boxes} title="No assets yet" body="Assets appear here once a scan finishes." />
      ) : inv ? (
        <>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
            <Stat label="Targets" value={inv.summary.targets} />
            <Stat label="Active hosts" value={inv.summary.hosts} />
            <Stat label="Open services" value={inv.summary.activeServices} />
            <Stat label="Technologies" value={inv.summary.technologies} hint={`${inv.summary.vulnerableTechnologies} with known CVEs`} />
            <Stat label="New this week" value={inv.summary.newThisWeek} />
            <Stat label="Gone" value={inv.summary.gone} hint="no longer seen" />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap gap-1.5">
              {tabs.map((t) => (
                <button
                  key={t.id}
                  onClick={() => setTab(t.id)}
                  className={cn(
                    "rounded-lg border px-3 py-1.5 font-mono text-xs transition-colors",
                    tab === t.id
                      ? "border-primary/50 bg-primary/10 text-primary"
                      : "border-border/50 text-muted-foreground hover:text-foreground",
                  )}
                >
                  {t.label} <span className="opacity-70">{t.count}</span>
                </button>
              ))}
            </div>
            <div className="flex items-center gap-3">
              <label className="flex items-center gap-2 text-xs text-muted-foreground">
                <Switch checked={showGone} onCheckedChange={setShowGone} className="scale-75" /> Show gone
              </label>
              <div className="relative">
                <Search className="absolute left-3 top-2.5 size-4 text-muted-foreground" />
                <input
                  value={q}
                  onChange={(e) => setQ(e.target.value)}
                  placeholder="Search host, IP, port, product…"
                  className="w-60 rounded-xl border border-input bg-background/70 py-2 pl-9 pr-3 text-sm outline-none focus:ring-1 focus:ring-primary/50"
                />
              </div>
            </div>
          </div>

          <div className="overflow-x-auto rounded-2xl border border-border/50 bg-card shadow-panel">
            {tab === "hosts" && <HostsTable rows={hosts} />}
            {tab === "services" && <ServicesTable rows={services} />}
            {tab === "technologies" && <TechTable rows={techs} />}
          </div>
          <p className="text-xs text-muted-foreground">
            Built from your {inv.summary.scansAnalyzed} most recent finished scans. An asset is marked gone only when the latest
            scan of its target ran the check that found it successfully and didn't see it again.
          </p>
        </>
      ) : null}
    </div>
  );
}

function Empty({ cols }: { cols: number }) {
  return (
    <tr>
      <td colSpan={cols} className="px-4 py-10 text-center text-sm text-muted-foreground">
        Nothing matches.
      </td>
    </tr>
  );
}

function HostsTable({ rows }: { rows: HostAsset[] }) {
  return (
    <table className="w-full text-sm">
      <thead>
        <tr className="border-b border-border/40 bg-muted/20 font-mono text-[11px] uppercase tracking-wider text-muted-foreground">
          <th className={th}>Host</th>
          <th className={cn(th, "hidden md:table-cell")}>Addresses</th>
          <th className={th}>Exposure</th>
          <th className={cn(th, "hidden lg:table-cell")}>Seen</th>
          <th className={cn(th, "text-right")}>Actions</th>
        </tr>
      </thead>
      <tbody>
        {rows.length === 0 && <Empty cols={5} />}
        {rows.map((h) => {
          const worst = worstOf(h.scan?.counts);
          return (
            <tr key={h.name} className="border-b border-border/30 last:border-0 hover:bg-accent/20">
              <td className={td}>
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="font-mono font-medium">{h.name}</span>
                  {h.kind !== "target" && (
                    <span className="rounded border border-border/50 px-1 font-mono text-[10px] text-muted-foreground">{h.kind}</span>
                  )}
                  {h.sensitive && (
                    <span
                      className="inline-flex items-center gap-0.5 rounded border border-medium/40 px-1 font-mono text-[10px] text-medium"
                      title="Name suggests an admin, staging or internal environment"
                    >
                      <ShieldAlert className="size-3" /> sensitive
                    </span>
                  )}
                  <StatusChip status={h.status} />
                </div>
                {h.kind !== "target" && <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">under {h.target}</div>}
              </td>
              <td className={cn(td, "hidden font-mono text-[11px] text-muted-foreground md:table-cell")}>
                {h.ips.slice(0, 3).join(", ") || "—"}
                {h.ips.length > 3 && ` +${h.ips.length - 3}`}
              </td>
              <td className={td}>
                {h.scan ? (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="font-mono text-xs tabular-nums" title="Risk score of the latest scan">
                      {h.scan.riskScore}/100
                    </span>
                    {worst && <SeverityBadge severity={worst} />}
                    <span className="font-mono text-[11px] text-muted-foreground">
                      {h.scan.openPorts.length} port{h.scan.openPorts.length === 1 ? "" : "s"}
                      {h.scan.openPorts.length > 0 && ` (${h.scan.openPorts.slice(0, 5).join(", ")}${h.scan.openPorts.length > 5 ? "…" : ""})`}
                    </span>
                  </div>
                ) : (
                  <span className="text-xs text-muted-foreground">Not scanned yet</span>
                )}
              </td>
              <td className={cn(td, "hidden whitespace-nowrap font-mono text-[11px] text-muted-foreground lg:table-cell")}>
                <div>last {ago(h.lastSeen)}</div>
                <div>first {ago(h.firstSeen)}</div>
              </td>
              <td className={td}>
                <div className="flex justify-end gap-1">
                  {h.scan && (
                    <Button variant="ghost" size="icon" className="size-8 rounded-lg" asChild>
                      <Link to="/scan/$id" params={{ id: h.scan.lastScanId }} aria-label="View latest scan" title="View latest scan">
                        <Eye className="size-3.5" />
                      </Link>
                    </Button>
                  )}
                  <Button variant="ghost" size="icon" className="size-8 rounded-lg" asChild>
                    <Link to="/new-scan" search={{ target: h.name }} aria-label={`Scan ${h.name}`} title={`Scan ${h.name}`}>
                      <Crosshair className="size-3.5" />
                    </Link>
                  </Button>
                </div>
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

function ServicesTable({ rows }: { rows: ServiceAsset[] }) {
  return (
    <table className="w-full text-sm">
      <thead>
        <tr className="border-b border-border/40 bg-muted/20 font-mono text-[11px] uppercase tracking-wider text-muted-foreground">
          <th className={th}>Endpoint</th>
          <th className={th}>Service</th>
          <th className={cn(th, "hidden md:table-cell")}>Source</th>
          <th className={cn(th, "hidden lg:table-cell")}>Seen</th>
        </tr>
      </thead>
      <tbody>
        {rows.length === 0 && <Empty cols={4} />}
        {rows.map((s) => (
          <tr key={`${s.host}|${s.protocol}|${s.port}`} className="border-b border-border/30 last:border-0 hover:bg-accent/20">
            <td className={td}>
              <div className="flex items-center gap-1.5">
                <Link to="/scan/$id" params={{ id: s.lastScanId }} className="font-mono font-medium hover:text-primary">
                  {s.host}:{s.port}
                </Link>
                <span className="font-mono text-[10px] text-muted-foreground">{s.protocol}</span>
                <StatusChip status={s.status} />
              </div>
            </td>
            <td className={td}>
              <div className="font-mono text-xs">{s.service.startsWith("port-") && s.product ? s.product : s.service}</div>
              {s.product && (
                <div className="font-mono text-[11px] text-muted-foreground">
                  {s.product}
                  {s.version ? ` ${s.version}` : ""}
                </div>
              )}
            </td>
            <td className={cn(td, "hidden md:table-cell")}>
              <span
                className="font-mono text-[11px] text-muted-foreground"
                title={s.observedBy === "passive" ? "Reported by Shodan; Flibo's own probe didn't confirm it" : "Confirmed by Flibo's TCP probe"}
              >
                {s.observedBy === "passive" ? "Shodan (passive)" : "probe"}
              </span>
            </td>
            <td className={cn(td, "hidden whitespace-nowrap font-mono text-[11px] text-muted-foreground lg:table-cell")}>
              <div>last {ago(s.lastSeen)}</div>
              <div>first {ago(s.firstSeen)}</div>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function TechTable({ rows }: { rows: TechAsset[] }) {
  return (
    <table className="w-full text-sm">
      <thead>
        <tr className="border-b border-border/40 bg-muted/20 font-mono text-[11px] uppercase tracking-wider text-muted-foreground">
          <th className={th}>Technology</th>
          <th className={th}>Known CVEs</th>
          <th className={cn(th, "hidden md:table-cell")}>Hosts</th>
          <th className={cn(th, "hidden lg:table-cell")}>Seen</th>
        </tr>
      </thead>
      <tbody>
        {rows.length === 0 && <Empty cols={4} />}
        {rows.map((t) => (
          <tr key={`${t.name}|${t.version ?? ""}`} className="border-b border-border/30 last:border-0 hover:bg-accent/20">
            <td className={td}>
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="font-medium">{t.name}</span>
                {t.version && <span className="font-mono text-xs text-muted-foreground">{t.version}</span>}
                <StatusChip status={t.status} />
              </div>
              <div className="mt-0.5 font-mono text-[10px] uppercase text-muted-foreground">{t.category}</div>
            </td>
            <td className={td}>
              {t.cves > 0 ? (
                <div className="flex flex-wrap items-center gap-1.5">
                  {t.worstSeverity && <SeverityBadge severity={t.worstSeverity} />}
                  <span className="font-mono text-xs">
                    {t.cves} CVE{t.cves === 1 ? "" : "s"}
                  </span>
                  {t.kevCves > 0 && (
                    <span className="rounded border border-critical/40 bg-critical/10 px-1 font-mono text-[10px] text-critical" title="Known exploited (CISA KEV)">
                      {t.kevCves} KEV
                    </span>
                  )}
                </div>
              ) : (
                <span className="text-xs text-muted-foreground">None matched</span>
              )}
            </td>
            <td className={cn(td, "hidden font-mono text-[11px] md:table-cell")}>
              {t.hosts.slice(0, 3).join(", ")}
              {t.hosts.length > 3 && ` +${t.hosts.length - 3}`}
            </td>
            <td className={cn(td, "hidden whitespace-nowrap font-mono text-[11px] text-muted-foreground lg:table-cell")}>
              <div>last {ago(t.lastSeen)}</div>
              <div>first {ago(t.firstSeen)}</div>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
