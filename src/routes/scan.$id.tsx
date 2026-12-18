import { createFileRoute, Link, notFound, useNavigate } from "@tanstack/react-router";
import { useEffect, useMemo, useState } from "react";
import { toast } from "sonner";
import { formatDistanceToNow } from "date-fns";
import {
  ArrowUpDown,
  Bookmark,
  Bug,
  ChevronDown,
  Copy,
  Download,
  ExternalLink,
  FileCode,
  FileDown,
  FileJson,
  FileText,
  Globe,
  Loader2,
  Pause,
  Play,
  Printer,
  RotateCcw,
  Server,
  Square,
  Tag,
  Terminal,
  X,
  Network,
  GitFork,
  Briefcase,
  ShieldAlert,
  Layers,
  Sparkles,
} from "lucide-react";
import { refreshScans, rerunScan, togglePin, upsertScan, useScan, useScans } from "@/lib/store";
import { attempt } from "@/lib/notify";
import { api } from "@/lib/api";
import { AGENTS } from "@/lib/agents";
import { ensureRunner, cancelScan, retryAgent, togglePause, etaSeconds } from "@/lib/runner";
import { aggregateProgress, countBySeverity, riskScore, synthesizeVectors, generateAttackChainGraph } from "@/lib/synthesis";
import { copyText, download, scanToCsv, scanToJson, scanToMarkdown, scanToExecutiveSummary, scanToTicketing, safeFileName } from "@/lib/export";
import { SEVERITY_ORDER, severityWeight, type Finding, type Scan } from "@/lib/types";
import { AgentStatusDot, AGENT_STATUS_LABEL, EmptyState, ScanStatusPill, SeverityBadge } from "@/components/ui-bits";
import { AttackGraph3D } from "@/components/AttackGraph3D";
import { ComplianceView } from "@/components/ComplianceView";
import { buildCompliance } from "@/lib/compliance";
import { LogConsole } from "@/components/LogConsole";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { ScanProgress } from "@/components/ScanProgress";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { useMounted } from "@/lib/hooks";
import { useServerConfig } from "@/lib/server-config";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/scan/$id")({
  component: ScanDetail,
  head: () => ({
    meta: [
      { title: "Scan Detail — Flibo" },
      { name: "description", content: "Live agent status, streamed output, findings and attack vectors." },
      { property: "og:title", content: "Scan Detail — Flibo" },

      { property: "og:description", content: "Live agent status, streamed output, findings and attack vectors." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
});

const TABS = [
  { id: "summary", label: "Summary" },
  { id: "graph", label: "Attack Graph" },
  { id: "topology", label: "Topology" },
  { id: "ports", label: "Ports" },
  { id: "services", label: "Services" },
  { id: "subdomains", label: "Subdomains" },
  { id: "cves", label: "CVEs" },
  { id: "vectors", label: "Attack Vectors" },
  { id: "findings", label: "All Findings" },
  { id: "compliance", label: "Compliance" },
  { id: "output", label: "Raw Output" },
] as const;

type TabId = (typeof TABS)[number]["id"];

function SeverityRing({ score }: { score: number }) {
  return (
    <div className="relative mx-auto size-36">
      <div
        className="absolute inset-0 rounded-full"
        style={{
          background: `conic-gradient(var(--color-primary) ${score}%, color-mix(in oklab, var(--color-border) 55%, transparent) 0)`,
        }}
      />
      <div className="absolute inset-[10px] flex flex-col items-center justify-center rounded-full bg-card">
        <span className="font-mono text-4xl font-bold">{score}</span>
        <span className="font-mono text-[10px] uppercase tracking-[0.2em] text-muted-foreground">risk</span>
      </div>
    </div>
  );
}

const TRIAGE_LABEL = {
  new: "Untriaged",
  confirmed: "Confirmed",
  false_positive: "False positive",
  remediated: "Fixed",
} as const;

const POSTURE_STYLE = {
  critical: "border-critical/50 bg-critical/10 text-critical",
  poor: "border-high/50 bg-high/10 text-high",
  fair: "border-medium/50 bg-medium/10 text-medium",
  good: "border-low/50 bg-low/10 text-low",
} as const;

const PRIORITY_LABEL = { now: "Now", "this-week": "This week", "this-month": "This month" } as const;

/** AI analyst card. All model output is rendered as plain text, never HTML. */
function AiSummaryCard({ scan, onJump }: { scan: Scan; onJump: (findingId: string) => void }) {
  const config = useServerConfig();
  const [busy, setBusy] = useState(false);
  if (!config?.ai) return null;
  const finished = scan.status !== "running" && scan.status !== "queued";
  const ai = scan.ai;
  const stale = ai && ai.findingsCount !== scan.findings.length;
  const titleOf = (id: string) => scan.findings.find((f) => f.id === id)?.title;

  async function generate() {
    setBusy(true);
    try {
      upsertScan(await api.summarizeScan(scan.id));
    } catch (err) {
      toast.error("AI summary failed", { description: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(false);
    }
  }

  const refs = (ids: string[]) =>
    ids.length > 0 && (
      <span className="ml-1 inline-flex flex-wrap gap-1 align-middle">
        {ids.slice(0, 4).map((id) => (
          <button
            key={id}
            onClick={() => onJump(id)}
            title={titleOf(id)}
            className="max-w-48 truncate rounded border border-border/60 px-1.5 font-mono text-[10px] text-muted-foreground hover:border-primary/40 hover:text-primary"
          >
            {titleOf(id) ?? "finding"}
          </button>
        ))}
      </span>
    );

  return (
    <div className="rounded-3xl border border-border/60 bg-card p-6">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h3 className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-[0.2em] text-muted-foreground">
          <Sparkles className="size-3.5 text-primary" /> AI analyst
        </h3>
        {finished && (
          <Button variant="outline" size="sm" className="rounded-xl" onClick={generate} disabled={busy}>
            {busy ? <Loader2 className="size-3.5 animate-spin" /> : <Sparkles className="size-3.5" />}
            {ai ? "Regenerate" : "Generate summary & fix plan"}
          </Button>
        )}
      </div>

      {!ai && (
        <p className="text-sm text-muted-foreground">
          {finished
            ? "Get a plain-language executive summary and a prioritized fix plan for this scan."
            : "Available when the scan finishes."}
        </p>
      )}

      {ai && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-start gap-3">
            <span className={cn("rounded-lg border px-2.5 py-1 font-mono text-[10px] font-semibold uppercase tracking-wider", POSTURE_STYLE[ai.posture])}>
              {ai.posture}
            </span>
            <p className="min-w-0 flex-1 text-base font-semibold leading-snug">{ai.headline}</p>
          </div>
          {ai.summary && <p className="text-sm leading-relaxed text-muted-foreground">{ai.summary}</p>}

          {ai.topRisks.length > 0 && (
            <div>
              <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">Top risks</h4>
              <ol className="space-y-2">
                {ai.topRisks.map((r, i) => (
                  <li key={i} className="rounded-xl border border-border/50 bg-muted/30 px-3 py-2 text-sm">
                    <span className="font-medium">{i + 1}. {r.title}</span>
                    {refs(r.findingIds)}
                    {r.why && <p className="mt-0.5 text-xs text-muted-foreground">{r.why}</p>}
                  </li>
                ))}
              </ol>
            </div>
          )}

          {ai.fixPlan.length > 0 && (
            <div>
              <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">Fix plan</h4>
              <ul className="space-y-1.5">
                {ai.fixPlan.map((s, i) => (
                  <li key={i} className="flex items-start gap-2 text-sm">
                    <span
                      className={cn(
                        "mt-0.5 w-20 shrink-0 rounded-md border px-1.5 py-0.5 text-center font-mono text-[10px] uppercase",
                        s.priority === "now" ? "border-critical/40 text-critical" : s.priority === "this-week" ? "border-medium/40 text-medium" : "border-border/60 text-muted-foreground",
                      )}
                    >
                      {PRIORITY_LABEL[s.priority]}
                    </span>
                    <span className="min-w-0 flex-1">
                      {s.action}
                      <span className="ml-1 font-mono text-[10px] text-muted-foreground">· {s.effort} effort</span>
                      {refs(s.findingIds)}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {ai.quickWins.length > 0 && (
            <div>
              <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-muted-foreground">Quick wins</h4>
              <ul className="list-inside list-disc space-y-1 text-sm text-muted-foreground">
                {ai.quickWins.map((q, i) => <li key={i}>{q}</li>)}
              </ul>
            </div>
          )}

          <p className="font-mono text-[10px] text-muted-foreground">
            Generated by {ai.model} {formatDistanceToNow(ai.generatedAt, { addSuffix: true })}. AI output can be wrong;
            check it against the findings.
            {stale && <span className="text-medium"> Findings changed since then: regenerate for an up-to-date summary.</span>}
          </p>
        </div>
      )}
    </div>
  );
}

function ExplainPanel({ scan, f }: { scan: Scan; f: Finding }) {
  const config = useServerConfig();
  const [exp, setExp] = useState(f.explanation);
  const [busy, setBusy] = useState(false);
  if (!config?.ai || scan.status === "running" || scan.status === "queued") return null;
  if (!exp) {
    return (
      <Button
        variant="outline"
        size="sm"
        className="rounded-xl"
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          try {
            setExp({ ...(await api.explainFinding(scan.id, f.id)) });
          } catch (err) {
            toast.error("Explanation failed", { description: err instanceof Error ? err.message : String(err) });
          } finally {
            setBusy(false);
          }
        }}
      >
        {busy ? <Loader2 className="size-3 animate-spin" /> : <Sparkles className="size-3" />} Explain & how to fix
      </Button>
    );
  }
  const part = (label: string, text: string) =>
    text && (
      <div>
        <div className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">{label}</div>
        <p className="mt-0.5 whitespace-pre-line text-sm leading-relaxed">{text}</p>
      </div>
    );
  return (
    <div className="mt-3 w-full space-y-2.5 rounded-2xl border border-primary/20 bg-primary/5 p-4">
      {part("What it means", exp.whatItMeans)}
      {part("How an attacker would use it", exp.attackerView)}
      {part("How to fix", exp.howToFix)}
      {part("How to verify the fix", exp.howToVerify)}
      <p className="font-mono text-[10px] text-muted-foreground">AI-generated by {exp.model}. Verify before acting.</p>
    </div>
  );
}

function NewBadge({ f }: { f: Finding }) {
  if (f.delta !== "new") return null;
  return (
    <span
      title="Not present in the previous scan of this target"
      className="shrink-0 rounded-md border border-primary/40 bg-primary/10 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase tracking-wider text-primary"
    >
      new
    </span>
  );
}

function ChangesCard({ scan }: { scan: Scan }) {
  const d = scan.diff;
  if (!d) {
    if (scan.status !== "complete" && scan.status !== "partial") return null;
    return (
      <div className="rounded-3xl border border-dashed border-border/60 bg-card/50 px-6 py-4 text-sm text-muted-foreground">
        First finished scan of <span className="font-mono text-foreground">{scan.target}</span>. Scan it again later and
        Flibo will show what changed: new exposure, fixed issues, and what stayed the same.
      </div>
    );
  }
  const stat = (n: number, label: string, tone: string) => (
    <div className="min-w-24 flex-1 rounded-2xl border border-border/50 bg-muted/30 px-4 py-3">
      <div className={cn("font-mono text-2xl font-bold", tone)}>{n}</div>
      <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">{label}</div>
    </div>
  );
  return (
    <div className="rounded-3xl border border-border/60 bg-card p-6">
      <div className="mb-4 flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="font-mono text-[11px] uppercase tracking-[0.2em] text-muted-foreground">Changes since last scan</h3>
        <Link
          to="/scan/$id"
          params={{ id: d.baselineScanId }}
          className="font-mono text-xs text-muted-foreground underline-offset-4 hover:text-primary hover:underline"
        >
          compared with scan from {formatDistanceToNow(d.baselineAt, { addSuffix: true })}
        </Link>
      </div>
      <div className="flex flex-wrap gap-3">
        {stat(d.newCount, "new", d.newCount ? "text-high" : "text-muted-foreground")}
        {stat(d.resolvedCount, "resolved", d.resolvedCount ? "text-low" : "text-muted-foreground")}
        {stat(d.persistingCount, "unchanged", "text-muted-foreground")}
      </div>
      {d.resolved.length > 0 && (
        <details className="mt-4 rounded-2xl border border-border/50 bg-muted/20 px-4 py-2">
          <summary className="cursor-pointer text-sm font-medium">
            {d.resolvedCount} finding{d.resolvedCount === 1 ? "" : "s"} no longer present
          </summary>
          <ul className="mt-2 space-y-1.5 pb-2">
            {d.resolved.map((f) => (
              <li key={`${f.id}-${f.title}`} className="flex items-center gap-2 text-sm text-muted-foreground">
                <SeverityBadge severity={f.severity} />
                <span className="truncate line-through decoration-muted-foreground/40">{f.title}</span>
              </li>
            ))}
          </ul>
        </details>
      )}
      {d.notCompared.length > 0 && (
        <p className="mt-3 text-xs text-muted-foreground">
          Not compared (agent failed or didn't run in one of the scans):{" "}
          {d.notCompared.map((id) => AGENTS.find((a) => a.id === id)?.name ?? id).join(", ")}. Their missing findings
          are not counted as resolved.
        </p>
      )}
    </div>
  );
}

function CveCard({ f }: { f: Finding }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="overflow-hidden rounded-2xl border border-border/60 bg-card">
      <button
        onClick={() => setOpen((o) => !o)}
        className="flex w-full items-center gap-3 px-4 py-3 text-left transition-colors hover:bg-accent/40"
      >
        <SeverityBadge severity={f.severity} />
        {f.cveId && <span className="font-mono text-xs text-primary">{f.cveId}</span>}
        <span className="truncate text-sm">{f.title.replace(new RegExp(`^${f.cveId}\\s*[—:]\\s*`), "")}</span>
        <NewBadge f={f} />
        <span className="ml-auto flex items-center gap-3">
          {f.cisaKev && (
            <span
              title="On CISA's Known Exploited Vulnerabilities list: exploited in the wild"
              className="rounded-lg border border-critical/50 bg-critical/10 px-2 py-0.5 font-mono text-[11px] font-semibold text-critical"
            >
              KEV
            </span>
          )}
          {f.epss !== undefined && (
            <span
              title="EPSS: probability of exploitation in the next 30 days"
              className="hidden rounded-lg border border-border/60 px-2 py-0.5 font-mono text-[11px] sm:inline"
            >
              EPSS {(f.epss * 100).toFixed(f.epss < 0.1 ? 1 : 0)}%
            </span>
          )}
          {f.cvss !== undefined && (
            <span className="rounded-lg border border-border/60 px-2 py-0.5 font-mono text-[11px]">
              CVSS {f.cvss.toFixed(1)}
            </span>
          )}
          <ChevronDown className={cn("size-4 text-muted-foreground transition-transform", open && "rotate-180")} />
        </span>
      </button>
      {open && (
        <div className="border-t border-border/40 px-4 py-3">
          {f.description && <p className="text-sm leading-relaxed text-muted-foreground">{f.description}</p>}
          {f.detail && f.detail !== f.description && (
            <p className="mt-2 text-sm leading-relaxed text-muted-foreground">{f.detail}</p>
          )}
          <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 font-mono text-[11px] text-muted-foreground">
            {(f.service || f.version) && <span>affected: {f.service} {f.version}</span>}
            {f.evidence && <span>{f.evidence}</span>}
            {f.confidence !== undefined && <span>confidence {f.confidence}%</span>}
          </div>
          <div className="mt-3 flex flex-wrap gap-2">
            {f.references?.map((r) => (
              <a
                key={r.url}
                href={r.url}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 rounded-lg border border-border/60 bg-background/60 px-2.5 py-1 font-mono text-[11px] transition-colors hover:border-primary/40 hover:text-primary"
              >
                <ExternalLink className="size-3" /> {r.label}
              </a>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function ScanDetail() {
  const { id } = Route.useParams();
  const mounted = useMounted();
  const navigate = useNavigate();
  const localScan = useScan(id);
  const [isFetchingRemote, setIsFetchingRemote] = useState(false);
  const [remoteFailed, setRemoteFailed] = useState(false);

  useEffect(() => {
    if (!localScan && mounted && !remoteFailed && !isFetchingRemote) {
      setIsFetchingRemote(true);
      api
        .getScan(id)
        .then(upsertScan)
        .catch(() => setRemoteFailed(true))
        .finally(() => setIsFetchingRemote(false));
    }
  }, [id, localScan, mounted, remoteFailed, isFetchingRemote]);

  const scan = localScan;

  const [tab, setTab] = useState<TabId>("summary");
  const [graphViewMode, setGraphViewMode] = useState<"3d" | "2d">("3d");
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<{ key: "port" | "severity" | "service"; dir: 1 | -1 }>({ key: "port", dir: 1 });
  const [expandedFinding, setExpandedFinding] = useState<string | null>(null);

  const running = scan?.status === "running";
  const queued = scan?.status === "queued";
  useEffect(() => {
    if (mounted && scan && (queued || (running && !scan.paused))) ensureRunner(id);
  }, [id, mounted, running, queued, scan?.paused]);

  // Other hosts launched together with this one (multi-target launches).
  const allScans = useScans();
  const group = useMemo(
    () =>
      scan?.groupId
        ? allScans
            .filter((s) => s.groupId === scan.groupId)
            .sort((a, b) => (a.groupIndex ?? 0) - (b.groupIndex ?? 0))
        : [],
    [allScans, scan?.groupId],
  );
  const groupQueued = group.filter((s) => s.status === "queued" && s.id !== scan?.id).length;
  const groupActive =
    !!scan?.groupId &&
    (group.length < (scan.groupSize ?? 0) || group.some((s) => s.status === "running" || s.status === "queued"));
  useEffect(() => {
    if (!mounted || !groupActive) return;
    void refreshScans();
    const t = setInterval(() => void refreshScans(), 5000);
    return () => clearInterval(t);
  }, [mounted, groupActive]);

  const vectors = useMemo(() => synthesizeVectors(scan?.findings ?? []), [scan?.findings]);
  const counts = useMemo(() => countBySeverity(scan?.findings ?? []), [scan?.findings]);

  if (!mounted || (!scan && !remoteFailed)) {
    return (
      <div className="flex min-h-[55vh] flex-col items-center justify-center space-y-4">
        <div className="relative flex size-14 items-center justify-center">
          <span className="absolute inline-flex size-full animate-ping rounded-full bg-primary/20" />
          <Loader2 className="size-6 animate-spin text-primary" />
        </div>
        <div className="text-center">
          <p className="font-mono text-xs uppercase tracking-widest text-primary">Synchronizing Target Telemetry</p>
          <p className="mt-1 text-xs text-muted-foreground">Loading scan…</p>
        </div>
      </div>
    );
  }

  if (!scan) throw notFound();

  const agg = aggregateProgress(scan);
  const eta = etaSeconds(scan);
  const etaLabel =
    eta === null
      ? "—"
      : eta >= 60
        ? `${Math.floor(eta / 60)}m ${eta % 60}s`
        : `${eta}s`;

  const filterFn = (f: Finding) =>
    !query ||
    `${f.title} ${f.service ?? ""} ${f.detail ?? ""} ${f.cveId ?? ""}`.toLowerCase().includes(query.toLowerCase());

  const portFindings = scan.findings.filter((f) => f.kind === "port").filter(filterFn);
  const techFindings = scan.findings.filter((f) => f.kind === "tech").filter(filterFn);
  const subFindings = scan.findings.filter((f) => f.kind === "subdomain").filter(filterFn);
  const cveFindings = scan.findings.filter((f) => f.kind === "cve").filter(filterFn);
  const allFindings = [...scan.findings]
    .filter(filterFn)
    .sort((a, b) => severityWeight(b.severity) - severityWeight(a.severity));

  const sortedPorts = [...portFindings].sort((a, b) =>
    sort.key === "severity"
      ? (severityWeight(a.severity) - severityWeight(b.severity)) * sort.dir
      : sort.key === "service"
        ? (a.service ?? "").localeCompare(b.service ?? "") * sort.dir
        : ((a.port ?? 0) - (b.port ?? 0)) * sort.dir,
  );

  const finishedScan = scan.status === "complete" || scan.status === "partial";
  const compliance = tab === "compliance" && finishedScan ? buildCompliance([scan]) : null;

  const tabCounts: Partial<Record<TabId, number>> = {
    ports: portFindings.length,
    services: techFindings.length,
    subdomains: subFindings.length,
    cves: cveFindings.length,
    vectors: vectors.length,
    findings: allFindings.length,
  };

  function toggleSort(key: "port" | "severity" | "service") {
    setSort((s) => (s.key === key ? { key, dir: s.dir === 1 ? -1 : 1 } : { key, dir: 1 }));
  }

  /** Persist a triage change: optimistic locally, then saved on the server. */
  function triage(f: Finding, patch: Parameters<typeof api.triageFinding>[2]) {
    if (!scan) return;
    if (scan.status === "running" || scan.status === "queued") {
      toast.info("Triage findings once the scan has finished");
      return;
    }
    const apply = (x: Finding): Finding => ({
      ...x,
      ...(patch.triageStatus ? { triageStatus: patch.triageStatus, triagedAt: Date.now() } : {}),
      ...(patch.triageNote !== undefined ? { triageNote: patch.triageNote } : {}),
      ...(patch.investigate !== undefined
        ? { tags: patch.investigate ? [...new Set([...x.tags, "investigate"])] : x.tags.filter((t) => t !== "investigate") }
        : {}),
    });
    import("@/lib/store").then(({ updateScan }) =>
      updateScan(scan.id, (s) => ({ ...s, findings: s.findings.map((x) => (x.id === f.id ? apply(x) : x)) })),
    );
    attempt(api.triageFinding(scan.id, f.id, patch).then(upsertScan), "Couldn't save triage");
  }

  function toggleTag(f: Finding) {
    triage(f, { investigate: !f.tags.includes("investigate") });
  }

  async function reRun() {
    if (!scan) return;
    try {
      const created = await rerunScan(scan);
      ensureRunner(created.id);
      toast.success("Re-running with same config");
      void navigate({ to: "/scan/$id", params: { id: created.id } });
    } catch (err) {
      toast.error("Re-run refused", { description: err instanceof Error ? err.message : String(err) });
    }
  }

  const activeTabEmpty = {
    ports: portFindings.length === 0,
    services: techFindings.length === 0,
    subdomains: subFindings.length === 0,
    cves: cveFindings.length === 0,
    vectors: vectors.length === 0,
    findings: allFindings.length === 0,
  }[tab as "ports" | "services" | "subdomains" | "cves" | "vectors" | "findings"];

  return (
    <div className="space-y-6">
      {group.length > 1 && (
        <nav
          aria-label="Hosts in this launch"
          className="no-print flex flex-wrap items-center gap-2 rounded-2xl border border-border/50 bg-card px-4 py-3"
        >
          <span className="mr-1 font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
            Launch · {group.length} hosts
          </span>
          {group.map((s) => (
            <Link
              key={s.id}
              to="/scan/$id"
              params={{ id: s.id }}
              className={cn(
                "inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 font-mono text-xs transition-colors",
                s.id === scan.id
                  ? "border-primary/50 bg-primary/10 text-foreground"
                  : "border-border/60 text-muted-foreground hover:border-primary/40 hover:text-foreground",
              )}
            >
              <span>{s.target}</span>
              <span className="text-[10px] uppercase opacity-70">{s.status === "running" ? "live" : s.status}</span>
              {s.findings.length > 0 && <span className="text-[10px] opacity-70">· {s.findings.length}</span>}
            </Link>
          ))}
        </nav>
      )}

      {queued && (
        <div className="rounded-2xl border border-info/30 bg-info/5 px-4 py-3 text-sm text-muted-foreground">
          Waiting to start: hosts in a launch are scanned one after another.
          {group.find((s) => s.status === "running") && (
            <> Currently scanning <span className="font-mono text-foreground">{group.find((s) => s.status === "running")!.target}</span>.</>
          )}
        </div>
      )}

      {/* Header */}
      <div className="rounded-3xl border border-border/50 bg-card p-6 shadow-panel">
        <div className="flex flex-wrap items-start gap-4">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <ScanStatusPill status={scan.status} paused={scan.paused} />
              {scan.config.stealth && (
                <span className="rounded-lg border border-medium/30 bg-medium/10 px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider text-medium">
                  stealth
                </span>
              )}
              <span className="rounded-lg border border-border/60 px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                {scan.config.intensity} · {scan.config.ports}
              </span>
            </div>
            <h1 className="mt-2 truncate text-2xl font-bold tracking-tight">{scan.name}</h1>
            <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-xs text-muted-foreground">
              <button
                onClick={() => {
                  copyText(scan.target);
                  toast.success(`Copied "${scan.target}"`);
                }}
                className="group/cp inline-flex items-center gap-1.5 rounded-md border border-border/50 bg-muted/60 px-2 py-0.5 text-foreground transition-colors hover:border-primary/50 hover:bg-muted"
                title="Click to copy target host"
              >
                <span>{scan.target}</span>
                <Copy className="size-3 text-muted-foreground transition-colors group-hover/cp:text-primary" />
              </button>
              {scan.targets.slice(1).map((t) => (
                <span key={t} className="rounded-md bg-muted/40 px-2 py-0.5">{t}</span>
              ))}
              <span>· {formatDistanceToNow(scan.createdAt, { addSuffix: true })}</span>
              {scan.groupSize && scan.groupSize > 1 && (
                <span className="rounded-md border border-primary/30 bg-primary/5 px-1.5 py-0.5 text-primary">
                  host {(scan.groupIndex ?? 0) + 1} of {scan.groupSize}
                </span>
              )}
              {scan.monitorId && (
                <Link
                  to="/monitors"
                  className="rounded-md border border-primary/30 bg-primary/5 px-1.5 py-0.5 text-primary hover:bg-primary/10"
                  title={
                    scan.alert
                      ? scan.alert.skipped
                        ? "Nothing met the monitor's alert threshold, so no alert was sent"
                        : [
                            scan.alert.sent.length ? `Alert sent to ${scan.alert.sent.join(", ")}` : "",
                            ...Object.entries(scan.alert.failed).map(([k, v]) => `${k} failed: ${v}`),
                          ]
                            .filter(Boolean)
                            .join(" · ")
                      : "Launched by a scheduled monitor"
                  }
                >
                  scheduled
                  {scan.alert && !scan.alert.skipped && scan.alert.sent.length > 0 && " · alerted"}
                  {scan.alert && Object.keys(scan.alert.failed).length > 0 && " · alert failed"}
                </Link>
              )}
              {scan.tags.filter((t) => !(scan.monitorId && t === "monitor")).map((t) => (
                <span key={t} className="rounded-md border border-border/50 px-1.5 py-0.5">#{t}</span>
              ))}
            </div>
          </div>

          <div className="no-print flex flex-wrap items-center gap-2">
            {running && (
              <Button variant="outline" size="sm" onClick={() => attempt(togglePause(scan.id))}>
                {scan.paused ? <Play className="size-3.5" /> : <Pause className="size-3.5" />}
                {scan.paused ? "Resume" : "Pause"}
              </Button>
            )}
            {(running || queued) && (
              <Button
                variant="outline"
                size="sm"
                className="border-critical/40 text-critical hover:bg-critical/10"
                onClick={() => {
                  attempt(cancelScan(scan.id), "Cancel failed");
                  toast.info(groupQueued ? "Host cancelled; the next one will start" : "Scan cancelled");
                }}
              >
                <Square className="size-3.5" /> {groupQueued ? "Skip host" : "Cancel"}
              </Button>
            )}
            {(running || queued) && groupQueued > 0 && (
              <Button
                variant="outline"
                size="sm"
                className="border-critical/40 text-critical hover:bg-critical/10"
                onClick={() => {
                  attempt(cancelScan(scan.id, true), "Cancel failed");
                  toast.info(`Cancelled this host and ${groupQueued} queued`);
                }}
              >
                <Square className="size-3.5" /> Cancel all
              </Button>
            )}
            <Button variant="outline" size="sm" onClick={reRun}>
              <RotateCcw className="size-3.5" /> Re-run
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                attempt(togglePin(scan.id));
                toast.success(scan.pinned ? "Unpinned" : "Pinned to top of history");
              }}
            >
              <Bookmark className={cn("size-3.5", scan.pinned && "fill-primary text-primary")} />
              {scan.pinned ? "Pinned" : "Pin"}
            </Button>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="outline" size="sm">
                  <Download className="size-3.5" /> Export
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="rounded-xl border-border/60 bg-popover">
                <DropdownMenuItem
                  onClick={() => {
                    download(`${safeFileName(scan.name)}.json`, scanToJson(scan), "application/json");
                    toast.success("Exported JSON");
                  }}
                >
                  <FileJson className="size-4" /> JSON
                </DropdownMenuItem>
                <DropdownMenuItem
                  onClick={() => {
                    download(`${safeFileName(scan.name)}.csv`, scanToCsv(scan), "text/csv");
                    toast.success("Exported CSV");
                  }}
                >
                  <FileDown className="size-4" /> CSV
                </DropdownMenuItem>
                <DropdownMenuItem
                  onClick={() => {
                    download(`${safeFileName(scan.name)}_executive.md`, scanToExecutiveSummary(scan), "text/markdown");
                    toast.success("Exported Executive Briefing");
                  }}
                >
                  <Briefcase className="size-4" /> Executive Briefing
                </DropdownMenuItem>
                <DropdownMenuItem
                  onClick={() => {
                    download(`${safeFileName(scan.name)}_tickets.txt`, scanToTicketing(scan), "text/plain");
                    toast.success("Exported Ticketing Format");
                  }}
                >
                  <ShieldAlert className="size-4" /> Jira / GitHub Tickets
                </DropdownMenuItem>
                <DropdownMenuItem
                  disabled={running || queued}
                  onClick={() => {
                    const pending = toast.loading("Generating PDF report…");
                    api
                      .exportScan(scan.id, "pdf")
                      .then(({ blob }) => {
                        download(`${safeFileName(scan.name)}_report.pdf`, blob);
                        toast.success("PDF report downloaded", { id: pending });
                      })
                      .catch((err: unknown) =>
                        toast.error("Couldn't generate the report", {
                          id: pending,
                          description: err instanceof Error ? err.message : String(err),
                        }),
                      );
                  }}
                >
                  <FileText className="size-4" /> PDF report
                </DropdownMenuItem>
                <DropdownMenuItem
                  onClick={() => {
                    api
                      .exportScan(scan.id, "sarif")
                      .then(({ blob }) => {
                        download(`${safeFileName(scan.name)}.sarif`, blob);
                        toast.success("Exported SARIF", { description: "Upload it to GitHub code scanning or any SARIF viewer." });
                      })
                      .catch((err: unknown) =>
                        toast.error("SARIF export failed", { description: err instanceof Error ? err.message : String(err) }),
                      );
                  }}
                >
                  <FileCode className="size-4" /> SARIF (code scanning)
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => window.print()}>
                  <Printer className="size-4" /> Print view
                </DropdownMenuItem>
                <DropdownMenuItem
                  onClick={async () => {
                    await copyText(`${window.location.origin}/scan/${scan.id}`);
                    toast.success("Summary link copied");
                  }}
                >
                  <Copy className="size-4" /> Copy share link
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </div>

        {/* progress + eta */}
        {(running || scan.status === "complete" || scan.status === "partial") && (
          <div className="mt-4 flex items-center gap-4">
            <ScanProgress value={agg} active={running && !scan.paused} className="flex-1" height={14} />
            <span className="font-mono text-xs text-muted-foreground whitespace-nowrap">
              aggregate {agg}%{running ? ` · ETA ≈ ${etaLabel}` : ""}
            </span>
          </div>
        )}

        {/* partial-failure warning */}
        {scan.agents.some((a) => a.status === "failed") && (
          <div className="mt-3 flex flex-wrap items-center gap-2 rounded-xl border border-critical/30 bg-critical/10 px-3 py-2 text-xs text-critical">
            <X className="size-3.5" />
            Partial failure —{" "}
            {scan.agents
              .filter((a) => a.status === "failed")
              .map((a) => a.name)
              .join(", ")}{" "}
              did not finish. Retry below.
          </div>
        )}
      </div>

      {/* Agents Grid */}
      <div className="no-print grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
        {scan.agents.map((a) => {
          const isAgentRunning = a.status === "running" && !scan.paused;
          return (
            <div
              key={a.id}
              className={cn(
                "rounded-2xl border p-4 transition-all duration-300 bg-card",
                isAgentRunning
                  ? "border-primary/60 bg-primary/[0.04] ring-1 ring-primary/30 shadow-md shadow-primary/10"
                  : a.status === "complete"
                    ? "border-border/60 bg-card"
                    : "border-border/40 bg-card/60 opacity-85"
              )}
            >
              <div className="flex items-center gap-2">
                <AgentStatusDot status={a.status} />
                <span className={cn("truncate text-sm font-medium", isAgentRunning && "text-primary font-semibold")}>
                  {a.name}
                </span>
                <span className="ml-auto font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                  {AGENT_STATUS_LABEL[a.status]}
                </span>
              </div>
              <ScanProgress
                value={a.progress}
                active={isAgentRunning}
                className="mt-3"
                height={8}
              />
              {a.error && <p className="mt-2 text-[11px] leading-snug text-critical">{a.error}</p>}
              {a.status === "failed" && (
                <Button variant="outline" size="sm" className="mt-2 w-full rounded-xl" onClick={() => attempt(retryAgent(scan.id, a.id), "Retry refused")}>
                  <RotateCcw className="size-3" /> Retry
                </Button>
              )}
            </div>
          );
        })}
      </div>

      {/* Tabs */}
      <Tabs value={tab} onValueChange={(v) => setTab(v as TabId)}>
        <div className="no-print flex flex-wrap items-center justify-between gap-3">
          <TabsList className="h-auto flex-wrap justify-start gap-1 rounded-2xl bg-muted/40 p-1">
            {TABS.map((t) => (
              <TabsTrigger
                key={t.id}
                value={t.id}
                className="flex items-center gap-1.5 rounded-xl px-3 py-1.5 font-mono text-xs transition-colors data-[state=active]:bg-primary data-[state=active]:text-primary-foreground"
              >
                <span>{t.label}</span>
                {tabCounts[t.id] !== undefined && tabCounts[t.id]! > 0 && (
                  <span className="rounded-md border border-border/40 bg-background/50 px-1.5 py-0.2 text-[10px] font-semibold tabular-nums text-muted-foreground group-data-[state=active]:border-transparent group-data-[state=active]:bg-primary-foreground/20 group-data-[state=active]:text-primary-foreground">
                    {tabCounts[t.id]}
                  </span>
                )}
              </TabsTrigger>
            ))}
          </TabsList>
          {["ports", "services", "subdomains", "cves", "findings"].includes(tab) && (
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="filter findings…"
              className="w-48 rounded-xl border border-input bg-background/70 px-3 py-1.5 font-mono text-xs outline-none focus:ring-1 focus:ring-primary/50"
            />
          )}
        </div>

        <div className="mt-4">
          {tab === "summary" && (
            <div className="space-y-6">
            <ChangesCard scan={scan} />
            <AiSummaryCard
              scan={scan}
              onJump={(id) => {
                setTab("findings");
                setExpandedFinding(id);
                setTimeout(() => document.getElementById(`finding-${id}`)?.scrollIntoView({ block: "center", behavior: "smooth" }), 50);
              }}
            />
            <div className="grid gap-6 lg:grid-cols-3">
              <div className="rounded-3xl border border-border/60 bg-card p-6">
                <h3 className="mb-4 text-center font-mono text-[11px] uppercase tracking-[0.2em] text-muted-foreground">
                  Risk score
                </h3>
                <SeverityRing score={riskScore(scan.findings)} />
                <p className="mt-4 text-center text-xs text-muted-foreground">
                  Weighted from {scan.findings.length} findings across {scan.agents.length} agents
                </p>
              </div>
              <div className="rounded-3xl border border-border/60 bg-card p-6">
                <h3 className="mb-4 font-mono text-[11px] uppercase tracking-[0.2em] text-muted-foreground">
                  Severity breakdown
                </h3>
                <div className="space-y-2.5">
                  {SEVERITY_ORDER.map((sev) => (
                    <div key={sev} className="flex items-center gap-3">
                      <SeverityBadge severity={sev} className="w-20 justify-center" />
                      <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted/60">
                        <div
                          className={`h-full rounded-full ${
                            { critical: "bg-critical", high: "bg-high", medium: "bg-medium", low: "bg-low", info: "bg-info" }[sev]
                          }`}
                          style={{ width: `${Math.min(100, counts[sev] * 12)}%` }}
                        />
                      </div>
                      <span className="w-6 text-right font-mono text-xs">{counts[sev]}</span>
                    </div>
                  ))}
                </div>
              </div>
              <div className="rounded-3xl border border-border/60 bg-card p-6">
                <h3 className="mb-4 font-mono text-[11px] uppercase tracking-[0.2em] text-muted-foreground">
                  Suggested entry points
                </h3>
                <div className="space-y-2">
                  {vectors.slice(0, 5).map((v) => (
                    <div key={v.id} className="rounded-xl border border-border/50 bg-muted/40 p-3">
                      <div className="flex items-start gap-2">
                        <SeverityBadge severity={v.severity} />
                        <span className="text-sm font-medium leading-snug">{v.title}</span>
                      </div>
                      <div className="mt-1.5 flex items-center gap-2">
                        <div className="h-1 w-16 overflow-hidden rounded-full bg-muted/60">
                          <div className="h-full rounded-full bg-primary" style={{ width: `${v.confidence}%` }} />
                        </div>
                        <span className="font-mono text-[10px] text-muted-foreground">{v.confidence}% confidence</span>
                      </div>
                    </div>
                  ))}
                  {vectors.length === 0 && <p className="text-sm text-muted-foreground">No vectors mapped yet.</p>}
                </div>
              </div>
            </div>
            </div>
          )}

          {tab === "graph" && (
            <div className="space-y-6">
              {/* Header with 3D / 2D View Switcher */}
              <div className="flex flex-wrap items-center justify-between gap-3 px-1">
                <div>
                  <h3 className="font-semibold text-base flex items-center gap-2">
                    <GitFork className="size-4 text-primary" /> Attack Graph & Technical Composition
                  </h3>
                  <p className="text-xs text-muted-foreground mt-0.5">
                    Multi-hop directed graph mapping perimeters, web architecture & validated flaws in 3D.
                  </p>
                </div>

                <div className="flex items-center gap-1 rounded-xl border border-border/60 bg-muted/30 p-1">
                  <button
                    onClick={() => setGraphViewMode("3d")}
                    className={cn(
                      "flex items-center gap-1.5 rounded-lg px-3 py-1 font-mono text-xs transition-colors",
                      graphViewMode === "3d"
                        ? "bg-primary text-primary-foreground font-semibold shadow-xs"
                        : "text-muted-foreground hover:text-foreground"
                    )}
                  >
                    <Network className="size-3.5" /> 3D Web Mesh
                  </button>
                  <button
                    onClick={() => setGraphViewMode("2d")}
                    className={cn(
                      "flex items-center gap-1.5 rounded-lg px-3 py-1 font-mono text-xs transition-colors",
                      graphViewMode === "2d"
                        ? "bg-primary text-primary-foreground font-semibold shadow-xs"
                        : "text-muted-foreground hover:text-foreground"
                    )}
                  >
                    <Layers className="size-3.5" /> 2D Path Matrix
                  </button>
                </div>
              </div>

              {graphViewMode === "3d" ? (
                <AttackGraph3D scan={scan} />
              ) : (
                <div className="rounded-3xl border border-border/60 bg-card p-6">
                  <div className="flex items-center justify-between pb-4 border-b border-border/40">
                    <div>
                      <h4 className="font-semibold text-sm">2D Linear Attack Vector Chain</h4>
                      <p className="text-xs text-muted-foreground mt-0.5">
                        Directed progression from scanned asset perimeter into correlated pivots.
                      </p>
                    </div>
                    <span className="font-mono text-xs text-muted-foreground">
                      {scan.findings.length} findings mapped
                    </span>
                  </div>

                  <div className="mt-6 flex flex-col md:flex-row items-stretch gap-6 overflow-x-auto pb-4">
                    {/* Root Target Node */}
                    <div className="flex flex-col items-center justify-center p-5 rounded-2xl border-2 border-primary/40 bg-primary/5 min-w-[200px]">
                      <span className="font-mono text-[10px] uppercase tracking-wider text-primary font-semibold">Origin Target</span>
                      <span className="font-mono text-sm font-bold mt-1 text-center truncate max-w-[180px]">{scan.target}</span>
                      <span className="mt-2 text-[11px] rounded-lg bg-card px-2 py-0.5 border border-border/50 text-muted-foreground">Scanned Asset</span>
                    </div>

                    <div className="hidden md:flex items-center text-muted-foreground/40 font-mono text-xl">➔</div>

                    {/* Surface Level: Ports & Services */}
                    <div className="flex flex-col gap-3 min-w-[240px]">
                      <span className="font-mono text-[11px] uppercase tracking-wider text-muted-foreground">1. Discovered Perimeters</span>
                      {scan.findings.filter((f) => f.kind === "port" || f.kind === "subdomain").slice(0, 5).map((p) => (
                        <div key={p.id} className="p-3 rounded-xl border border-border/60 bg-muted/30">
                          <div className="flex items-center justify-between">
                            <span className="font-mono text-xs font-semibold">{p.kind === "port" ? `Port ${p.port}/${p.service}` : p.title}</span>
                            <SeverityBadge severity={p.severity} />
                          </div>
                          <span className="text-[11px] text-muted-foreground truncate block mt-1">{p.detail || p.banner || "Reachable endpoint"}</span>
                        </div>
                      ))}
                      {scan.findings.filter((f) => f.kind === "port" || f.kind === "subdomain").length === 0 && (
                        <p className="text-xs text-muted-foreground">No open perimeters identified.</p>
                      )}
                    </div>

                    <div className="hidden md:flex items-center text-muted-foreground/40 font-mono text-xl">➔</div>

                    {/* Weaponized Vector Level: CVEs, Leaks, Takeovers */}
                    <div className="flex flex-col gap-3 flex-1 min-w-[280px]">
                      <span className="font-mono text-[11px] uppercase tracking-wider text-muted-foreground">2. Correlated Exploits & Pivots</span>
                      {scan.findings.filter((f) => ["cve", "takeover", "cloud", "content", "auth"].includes(f.kind)).slice(0, 5).map((v) => (
                        <div key={v.id} className="p-3 rounded-xl border border-border/70 bg-card shadow-xs">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-xs font-bold text-primary truncate">{v.title}</span>
                            <SeverityBadge severity={v.severity} />
                          </div>
                          <p className="text-xs text-muted-foreground mt-1 line-clamp-2">{v.detail || v.description || v.note}</p>
                          {v.mitreTechnique && (
                            <div className="mt-2 font-mono text-[10px] text-muted-foreground/80 flex items-center gap-1.5">
                              <span className="font-semibold text-primary">MITRE:</span> {v.mitreTechnique}
                            </div>
                          )}
                        </div>
                      ))}
                      {scan.findings.filter((f) => ["cve", "takeover", "cloud", "content", "auth"].includes(f.kind)).length === 0 && (
                        <div className="rounded-xl border border-border/50 bg-muted/20 p-4 text-center">
                          <p className="text-xs text-muted-foreground">No multi-hop exploit paths discovered.</p>
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {tab === "topology" && (
            <div className="space-y-6">
              <div className="rounded-3xl border border-border/60 bg-card p-6">
                <div className="flex items-center justify-between pb-4 border-b border-border/40">
                  <div>
                    <h3 className="font-semibold text-base flex items-center gap-2">
                      <Network className="size-4 text-primary" /> Discovered Network & Asset Topology
                    </h3>
                    <p className="text-xs text-muted-foreground mt-0.5">
                      Perimeter map of resolved hosts, listening socket daemons, and edge security posture.
                    </p>
                  </div>
                  <span className="font-mono text-xs text-muted-foreground">
                    {scan.targets.length} targets · {scan.findings.filter((f) => f.kind === "port").length} open ports
                  </span>
                </div>

                <div className="mt-6 grid gap-4 md:grid-cols-2">
                  <div className="rounded-2xl border border-border/50 bg-muted/20 p-5 space-y-3">
                    <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">Target Host Perimeters</span>
                    {scan.targets.map((tgt, i) => (
                      <div key={i} className="flex items-center justify-between p-3 rounded-xl bg-card border border-border/50">
                        <div className="flex items-center gap-2.5">
                          <span className="size-2 rounded-full bg-low" />
                          <span className="font-mono text-sm font-semibold">{tgt}</span>
                        </div>
                        <span className="font-mono text-[11px] text-muted-foreground">Host Root</span>
                      </div>
                    ))}
                    {scan.findings.filter((f) => f.kind === "subdomain").map((s) => (
                      <div key={s.id} className="flex items-center justify-between p-2.5 rounded-xl bg-card/60 border border-border/40 text-xs">
                        <span className="font-mono text-muted-foreground">{s.title}</span>
                        <span className="font-mono text-[10px] text-low">active</span>
                      </div>
                    ))}
                  </div>

                  <div className="rounded-2xl border border-border/50 bg-muted/20 p-5 space-y-3">
                    <span className="font-mono text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">Listening Daemon Sockets</span>
                    {scan.findings.filter((f) => f.kind === "port").map((p) => (
                      <div key={p.id} className="flex items-center justify-between p-3 rounded-xl bg-card border border-border/50">
                        <div>
                          <span className="font-mono text-sm font-bold text-foreground">:{p.port}</span>
                          <span className="ml-2 font-mono text-xs text-muted-foreground uppercase">{p.service || "tcp"}</span>
                          {p.banner && <p className="font-mono text-[11px] text-muted-foreground/80 truncate max-w-[240px] mt-0.5">{p.banner}</p>}
                        </div>
                        <SeverityBadge severity={p.severity} />
                      </div>
                    ))}
                    {scan.findings.filter((f) => f.kind === "port").length === 0 && (
                      <p className="text-xs text-muted-foreground py-4 text-center">No open listening sockets detected.</p>
                    )}
                  </div>
                </div>
              </div>
            </div>
          )}

          {tab === "ports" &&
            (portFindings.length === 0 ? (
              <EmptyState icon={Server} title="No open ports recorded" body="Port Scan hasn't reported results for this target yet." />
            ) : (
              <div className="overflow-hidden rounded-2xl border border-border/60 bg-card">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b border-border/40 bg-muted/30 font-mono text-[11px] uppercase tracking-wider text-muted-foreground">
                      {([["port", "Port"], ["service", "Service"], ["severity", "Severity"]] as const).map(([k, label]) => (
                        <th
                          key={k}
                          className="cursor-pointer select-none px-4 py-2.5 text-left hover:text-primary"
                          onClick={() => toggleSort(k)}
                        >
                          <span className="inline-flex items-center gap-1">
                            {label} <ArrowUpDown className="size-3" />
                          </span>
                        </th>
                      ))}
                      <th className="px-4 py-2.5 text-left">Banner</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sortedPorts.map((f) => (
                      <tr key={f.id} className="border-b border-border/30 last:border-0 hover:bg-accent/20">
                        <td className="px-4 py-2.5 font-mono text-primary">
                          {f.port}/<span className="text-muted-foreground">{f.protocol}</span>
                        </td>
                        <td className="px-4 py-2.5 font-medium">{f.service}</td>
                        <td className="px-4 py-2.5"><SeverityBadge severity={f.severity} /></td>
                        <td className="px-4 py-2.5 font-mono text-xs text-muted-foreground">{f.banner}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ))}

          {tab === "services" &&
            (techFindings.length === 0 ? (
              <EmptyState icon={Bug} title="No fingerprints yet" body="Tech Fingerprint hasn't reported software stacks for this target." />
            ) : (
              <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
                {techFindings.map((f) => (
                  <div key={f.id} className="rounded-2xl border border-border/60 bg-card p-4">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-sm font-semibold">{f.service} <span className="text-muted-foreground">{f.version}</span></span>
                      <SeverityBadge severity={f.severity} />
                    </div>
                    <p className="mt-2 text-xs text-muted-foreground">{f.detail}</p>
                  </div>
                ))}
              </div>
            ))}

          {tab === "subdomains" &&
            (subFindings.length === 0 ? (
              <EmptyState icon={Globe} title="No subdomains enumerated" body="Either the target is an IP, or DNS enumeration found nothing." />
            ) : (
              <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
                {subFindings.map((f) => (
                  <div key={f.id} className="flex items-center gap-3 rounded-2xl border border-border/60 bg-card px-4 py-3">
                    <Globe className="size-4 shrink-0 text-info" />
                    <span className="truncate font-mono text-sm">{f.title}</span>
                    <SeverityBadge severity={f.severity} className="ml-auto shrink-0" />
                  </div>
                ))}
              </div>
            ))}

          {tab === "cves" &&
            (cveFindings.length === 0 ? (
              <EmptyState icon={Bug} title="No CVEs matched" body="No known vulnerabilities matched the detected fingerprints — good sign." />
            ) : (
              <div className="space-y-2.5">
                {cveFindings
                  .sort((a, b) => (b.cvss ?? 0) - (a.cvss ?? 0))
                  .map((f) => (
                    <CveCard key={f.id} f={f} />
                  ))}
              </div>
            ))}

          {tab === "vectors" &&
            (vectors.length === 0 ? (
              <EmptyState icon={Terminal} title="No attack vectors mapped" body="Vector synthesis needs findings to rank — wait for agents to finish." />
            ) : (
              <div className="space-y-3">
                {vectors.map((v, i) => (
                  <div key={v.id} className="flex items-start gap-4 rounded-2xl border border-border/60 bg-card p-4">
                    <span className="font-mono text-2xl font-bold text-primary/50">#{i + 1}</span>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={v.severity} />
                        <span className="text-sm font-semibold">{v.title}</span>
                        <span className="ml-auto font-mono text-[10px] text-muted-foreground">{v.confidence}% confidence</span>
                      </div>
                      <p className="mt-1 text-xs leading-relaxed text-muted-foreground">{v.why}</p>
                    </div>
                  </div>
                ))}
              </div>
            ))}

          {tab === "findings" &&
            (allFindings.length === 0 ? (
              <EmptyState icon={Bug} title="No findings yet" body="Agents haven't reported anything for this target." />
            ) : (
              <div className="overflow-hidden rounded-2xl border border-border/60 bg-card">
                {allFindings.map((f) => (
                  <div
                    key={f.id}
                    id={`finding-${f.id}`}
                    className={cn(
                      "border-b border-border/30 last:border-0",
                      (f.triageStatus === "false_positive" || f.triageStatus === "remediated") && "opacity-55",
                    )}
                  >
                    <button
                      onClick={() => setExpandedFinding((e) => (e === f.id ? null : f.id))}
                      className="flex w-full items-center gap-3 px-4 py-3 text-left transition-colors hover:bg-accent/20"
                    >
                      <SeverityBadge severity={f.severity} />
                      <span className="min-w-0 flex-1 truncate text-sm font-medium">{f.title}</span>
                      <NewBadge f={f} />
                      {f.tags.includes("regression") && (
                        <span className="shrink-0 rounded-md border border-critical/40 bg-critical/10 px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase tracking-wider text-critical">
                          reappeared
                        </span>
                      )}
                      {f.triageStatus && f.triageStatus !== "new" && (
                        <span className="shrink-0 rounded-md border border-border/60 px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-wider text-muted-foreground">
                          {TRIAGE_LABEL[f.triageStatus]}
                        </span>
                      )}
                      <span className="hidden font-mono text-[10px] uppercase tracking-wider text-muted-foreground sm:inline">
                        {f.kind}
                      </span>
                      {f.tags.includes("investigate") && <Tag className="size-3.5 text-primary" />}
                      <ChevronDown className={cn("size-4 text-muted-foreground transition-transform", expandedFinding === f.id && "rotate-180")} />
                    </button>
                    {expandedFinding === f.id && (
                      <div className="border-t border-border/30 px-4 py-3">
                        {f.detail && <p className="font-mono text-xs text-muted-foreground">{f.detail}</p>}
                        {f.note && <p className="mt-1 text-xs italic text-muted-foreground">Agent note: {f.note}</p>}
                        <div className="mt-3 flex flex-wrap items-center gap-1" role="radiogroup" aria-label="Triage status">
                          {(["new", "confirmed", "false_positive", "remediated"] as const).map((st) => {
                            const active = (f.triageStatus ?? "new") === st;
                            return (
                              <button
                                key={st}
                                role="radio"
                                aria-checked={active}
                                onClick={() => !active && triage(f, { triageStatus: st })}
                                className={cn(
                                  "rounded-lg border px-2.5 py-1 font-mono text-[11px] transition-colors",
                                  active
                                    ? "border-primary/50 bg-primary/10 text-foreground"
                                    : "border-border/60 text-muted-foreground hover:border-primary/40 hover:text-foreground",
                                )}
                              >
                                {TRIAGE_LABEL[st]}
                              </button>
                            );
                          })}
                        </div>
                        <div className="mt-2 flex flex-wrap items-center gap-2">
                          <Button
                            variant={f.tags.includes("investigate") ? "default" : "outline"}
                            size="sm"
                            className="rounded-xl"
                            onClick={() => toggleTag(f)}
                          >
                            <Tag className="size-3" />
                            {f.tags.includes("investigate") ? "Flagged: investigate" : "Flag: investigate further"}
                          </Button>
                          <Button
                            variant="ghost"
                            size="sm"
                            className="rounded-xl"
                            onClick={async () => {
                              await copyText(`${f.title}\n${f.detail ?? ""}`);
                              toast.success("Copied to clipboard");
                            }}
                          >
                            <Copy className="size-3" /> Copy
                          </Button>
                          <ExplainPanel scan={scan} f={f} />
                        </div>
                        <textarea
                          key={`${f.id}-${f.triageNote ?? ""}`}
                          defaultValue={f.triageNote ?? ""}
                          onBlur={(e) => {
                            if (e.target.value !== (f.triageNote ?? "")) triage(f, { triageNote: e.target.value });
                          }}
                          placeholder="Your note (saved when you click away; carried into future scans)…"
                          className="mt-2 w-full rounded-xl border border-input bg-background/70 px-3 py-2 font-mono text-xs outline-none focus:ring-1 focus:ring-primary/50"
                          rows={2}
                        />
                      </div>
                    )}
                  </div>
                ))}
              </div>
            ))}

          {tab === "compliance" &&
            (compliance ? (
              <ComplianceView
                report={compliance}
                showHosts={false}
                onJump={(id) => {
                  setTab("findings");
                  setExpandedFinding(id);
                  setTimeout(() => document.getElementById(`finding-${id}`)?.scrollIntoView({ block: "center", behavior: "smooth" }), 50);
                }}
              />
            ) : (
              <EmptyState icon={ShieldAlert} title="Not mapped yet" body="Findings are mapped to compliance controls once the scan finishes." />
            ))}

          {tab === "output" && (
            <div className="grid gap-4 lg:grid-cols-2">
              {scan.agents.map((a) => (
                <div key={a.id} className="rounded-2xl border border-border/60 bg-card p-4">
                  <div className="mb-3 flex items-center gap-2">
                    <AgentStatusDot status={a.status} />
                    <span className="text-sm font-medium">{a.name}</span>
                    <Button
                      variant="ghost"
                      size="sm"
                      className="ml-auto rounded-lg"
                      onClick={async () => {
                        await copyText(a.logs.join("\n"));
                        toast.success(`${a.name} output copied`);
                      }}
                    >
                      <Copy className="size-3" /> Copy
                    </Button>
                  </div>
                  <LogConsole logs={a.logs.slice(-200)} className="h-64" />
                </div>
              ))}
            </div>
          )}

          {activeTabEmpty && tab !== "summary" && tab !== "output" && tab !== "vectors" && (
            <Loader2 className="mx-auto mt-2 size-4 animate-spin text-muted-foreground" />
          )}
        </div>
      </Tabs>
    </div>
  );
}
