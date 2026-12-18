import { useState } from "react";
import { Link } from "@tanstack/react-router";
import { ChevronDown, CircleCheck, CircleDashed, CircleAlert, Info } from "lucide-react";
import type { ComplianceReport, ControlResult, FindingRef, FrameworkResult } from "@/lib/api";
import { SeverityBadge } from "@/components/ui-bits";
import { cn } from "@/lib/utils";

const STATUS = {
  issues: { label: "Issues found", icon: CircleAlert, cls: "border-high/40 bg-high/10 text-high" },
  "no-issues": {
    label: "No issues observed",
    icon: CircleCheck,
    cls: "border-low/40 bg-low/10 text-low",
  },
  "not-assessed": {
    label: "Not assessed",
    icon: CircleDashed,
    cls: "border-border/60 bg-muted/30 text-muted-foreground",
  },
} as const;

function StatusChip({ status }: { status: ControlResult["status"] }) {
  const s = STATUS[status];
  return (
    <span
      className={cn(
        "inline-flex shrink-0 items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[10px] uppercase",
        s.cls,
      )}
    >
      <s.icon className="size-3" /> {s.label}
    </span>
  );
}

/**
 * Framework picker, summary and per-control evidence for a compliance report.
 * `onJump` opens a finding in place (single-scan view); without it findings link to their scan.
 */
export function ComplianceView({
  report,
  showHosts,
  onJump,
}: {
  report: ComplianceReport;
  showHosts: boolean;
  onJump?: (findingId: string) => void;
}) {
  const [fwId, setFwId] = useState(report.frameworks[0]?.id);
  const fw = report.frameworks.find((f) => f.id === fwId) ?? report.frameworks[0];
  if (!fw) return null;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-1.5">
        {report.frameworks.map((f) => (
          <button
            key={f.id}
            onClick={() => setFwId(f.id)}
            className={cn(
              "rounded-lg border px-3 py-1.5 font-mono text-xs transition-colors",
              f.id === fw.id
                ? "border-primary/50 bg-primary/10 text-primary"
                : "border-border/50 text-muted-foreground hover:text-foreground",
            )}
          >
            {f.short}
            {f.counts.issues > 0 && <span className="ml-1.5 text-high">{f.counts.issues}</span>}
          </button>
        ))}
      </div>

      <Summary fw={fw} />

      <div className="overflow-hidden rounded-2xl border border-border/50 bg-card shadow-panel">
        {fw.controls.map((c) => (
          <ControlRow key={c.id} c={c} fwShort={fw.short} showHosts={showHosts} onJump={onJump} />
        ))}
      </div>

      <p className="flex gap-2 text-xs leading-relaxed text-muted-foreground">
        <Info className="mt-0.5 size-3.5 shrink-0" />
        <span>
          {fw.scope} {report.disclaimer}
        </span>
      </p>
    </div>
  );
}

function Summary({ fw }: { fw: FrameworkResult }) {
  const total = fw.controls.length;
  const seg = (n: number) => `${(n / total) * 100}%`;
  return (
    <div className="rounded-2xl border border-border/50 bg-card p-4 shadow-panel">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="font-semibold">{fw.name}</h3>
        <span className="text-xs text-muted-foreground">
          {fw.coverage === null
            ? "Nothing assessed yet"
            : `${fw.coverage}% of assessed controls with no issues observed`}
        </span>
      </div>
      <div className="mt-3 flex h-2 overflow-hidden rounded-full bg-muted/40" aria-hidden>
        <div className="bg-high" style={{ width: seg(fw.counts.issues) }} />
        <div className="bg-low" style={{ width: seg(fw.counts["no-issues"]) }} />
      </div>
      <div className="mt-2 flex flex-wrap gap-4 font-mono text-[11px] text-muted-foreground">
        <span>
          <span className="font-semibold text-high">{fw.counts.issues}</span> issues found
        </span>
        <span>
          <span className="font-semibold text-low">{fw.counts["no-issues"]}</span> no issues
          observed
        </span>
        <span>
          <span className="font-semibold text-foreground">{fw.counts["not-assessed"]}</span> not
          assessed
        </span>
      </div>
    </div>
  );
}

function ControlRow({
  c,
  fwShort,
  showHosts,
  onJump,
}: {
  c: ControlResult;
  fwShort: string;
  showHosts: boolean;
  onJump?: ((findingId: string) => void) | undefined;
}) {
  const [open, setOpen] = useState(c.status === "issues" && c.issues.length <= 5);
  const expandable =
    c.issues.length + c.observations.length > 0 || !!c.reason || c.themes.length > 0;
  return (
    <div className="border-b border-border/30 last:border-0">
      <button
        className="flex w-full items-center gap-3 px-4 py-3 text-left hover:bg-muted/20 disabled:cursor-default"
        onClick={() => setOpen((o) => !o)}
        disabled={!expandable}
        aria-expanded={open}
      >
        <span className="w-14 shrink-0 font-mono text-xs text-muted-foreground">{c.id}</span>
        <span className="min-w-0 flex-1 text-sm font-medium">{c.title}</span>
        {c.issues.length > 0 && (
          <span className="hidden font-mono text-[11px] text-muted-foreground sm:inline">
            {c.issues.length} finding{c.issues.length === 1 ? "" : "s"}
            {showHosts &&
              ` · ${c.hostsWithIssues.length} host${c.hostsWithIssues.length === 1 ? "" : "s"}`}
          </span>
        )}
        <StatusChip status={c.status} />
        {expandable && (
          <ChevronDown
            className={cn(
              "size-4 shrink-0 text-muted-foreground transition-transform",
              open && "rotate-180",
            )}
          />
        )}
      </button>
      {open && (
        <div className="space-y-3 bg-muted/10 px-4 pb-4 pl-[4.75rem] text-sm">
          {c.themes.length > 0 && (
            <p className="text-xs text-muted-foreground">
              Evidence {fwShort} {c.id} draws on:{" "}
              {c.themes.map((t) => t.label.toLowerCase()).join("; ")}.
            </p>
          )}
          {c.reason && <p className="text-xs text-muted-foreground">{c.reason}</p>}
          {c.status === "no-issues" && showHosts && (
            <p className="text-xs text-muted-foreground">
              Checked on {c.hostsAssessed.join(", ")}.
            </p>
          )}
          <RefList refs={c.issues} showHosts={showHosts} onJump={onJump} />
          {c.observations.length > 0 && (
            <>
              <div className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">
                Context (informational)
              </div>
              <RefList refs={c.observations} showHosts={showHosts} onJump={onJump} />
            </>
          )}
        </div>
      )}
    </div>
  );
}

function RefList({
  refs,
  showHosts,
  onJump,
}: {
  refs: FindingRef[];
  showHosts: boolean;
  onJump?: ((findingId: string) => void) | undefined;
}) {
  if (!refs.length) return null;
  return (
    <ul className="space-y-1.5">
      {refs.map((r) => (
        <li key={`${r.scanId}:${r.findingId}`} className="flex items-center gap-2">
          <SeverityBadge severity={r.severity} />
          {onJump ? (
            <button
              className="min-w-0 truncate text-left hover:text-primary hover:underline"
              onClick={() => onJump(r.findingId)}
            >
              {r.title}
            </button>
          ) : (
            <Link
              to="/scan/$id"
              params={{ id: r.scanId }}
              className="min-w-0 truncate hover:text-primary hover:underline"
            >
              {r.title}
            </Link>
          )}
          {showHosts && (
            <span className="ml-auto shrink-0 font-mono text-[11px] text-muted-foreground">
              {r.host}
            </span>
          )}
        </li>
      ))}
    </ul>
  );
}
