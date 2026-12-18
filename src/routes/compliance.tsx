import { createFileRoute, Link } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { formatDistanceToNow } from "date-fns";
import { Loader2, RefreshCw, ShieldCheck } from "lucide-react";
import { api, type ComplianceReport } from "@/lib/api";
import { ComplianceView } from "@/components/ComplianceView";
import { EmptyState } from "@/components/ui-bits";
import { Button } from "@/components/ui/button";

export const Route = createFileRoute("/compliance")({
  component: CompliancePage,
  head: () => ({
    meta: [
      { title: "Compliance — Flibo" },
      {
        name: "description",
        content:
          "Scan evidence mapped to OWASP Top 10, CIS Controls v8, PCI DSS v4.0 and ISO 27001 controls.",
      },
      { property: "og:title", content: "Compliance — Flibo" },
      { property: "og:type", content: "website" },
    ],
  }),
});

function CompliancePage() {
  const [report, setReport] = useState<ComplianceReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function load() {
    setLoading(true);
    try {
      setReport(await api.getCompliance());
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

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Compliance</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            What your latest scan of each host says about common framework controls.
          </p>
        </div>
        <Button
          variant="outline"
          size="sm"
          className="rounded-xl"
          onClick={() => void load()}
          disabled={loading}
        >
          {loading ? (
            <Loader2 className="size-3.5 animate-spin" />
          ) : (
            <RefreshCw className="size-3.5" />
          )}{" "}
          Refresh
        </Button>
      </div>

      {error && (
        <div className="rounded-2xl border border-critical/30 bg-critical/10 px-4 py-3 text-sm">
          Couldn't load compliance: {error}
        </div>
      )}

      {!report && !error ? (
        <div className="flex items-center gap-2 text-sm text-muted-foreground">
          <Loader2 className="size-4 animate-spin" /> Mapping findings…
        </div>
      ) : report && report.scans.length === 0 ? (
        <EmptyState
          icon={ShieldCheck}
          title="Nothing to map yet"
          body="Compliance views appear once a scan finishes."
        />
      ) : report ? (
        <>
          <ComplianceView report={report} showHosts />
          <details className="text-xs text-muted-foreground">
            <summary className="cursor-pointer">
              Based on {report.scans.length} host{report.scans.length === 1 ? "" : "s"} (latest
              finished scan of each)
            </summary>
            <ul className="mt-2 space-y-1 pl-4">
              {report.scans.map((s) => (
                <li key={s.id}>
                  <Link
                    to="/scan/$id"
                    params={{ id: s.id }}
                    className="font-mono hover:text-primary hover:underline"
                  >
                    {s.host}
                  </Link>{" "}
                  · {formatDistanceToNow(s.finishedAt, { addSuffix: true })}
                </li>
              ))}
            </ul>
          </details>
        </>
      ) : null}
    </div>
  );
}
