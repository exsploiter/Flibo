import { PDFDocument, rgb, StandardFonts, type PDFFont, type PDFPage, type RGB } from "pdf-lib";
import {
  computeRiskScore,
  countFindingsBySeverity,
  synthesizeAttackVectors,
} from "../scanner/synthesis";
import type { AppSettings, Finding, Scan, Severity } from "../types";
import { buildCompliance, controlRefs, DISCLAIMER } from "../../lib/compliance";

/**
 * Server-rendered PDF report. Pure JS (pdf-lib with the 14 standard fonts),
 * so it runs unchanged in a serverless function: no headless browser, no font
 * files on disk.
 *
 * Structure: cover + key figures, executive summary, changes since the last
 * scan, prioritised attack paths, detailed findings by severity, compliance
 * mapping, coverage & methodology, dismissed findings.
 */

const PAGE_W = 595.28; // A4
const PAGE_H = 841.89;
const M = 48; // margin
const CONTENT_W = PAGE_W - 2 * M;
const FOOTER_H = 28;

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

const C = {
  ink: rgb(0.11, 0.11, 0.13),
  muted: rgb(0.42, 0.42, 0.46),
  faint: rgb(0.88, 0.88, 0.9),
  panel: rgb(0.965, 0.962, 0.955),
  accent: rgb(0.85, 0.42, 0.29),
  white: rgb(1, 1, 1),
};

const SEV_COLOR: Record<Severity, RGB> = {
  critical: rgb(0.78, 0.16, 0.16),
  high: rgb(0.89, 0.42, 0.13),
  medium: rgb(0.8, 0.6, 0.12),
  low: rgb(0.22, 0.45, 0.78),
  info: rgb(0.5, 0.52, 0.56),
};

export interface ReportOptions {
  settings?: Partial<AppSettings> | undefined;
  generatedAt?: number | undefined;
}

type Fonts = { regular: PDFFont; bold: PDFFont; mono: PDFFont };

/** Minimal flowing layout: a cursor, wrapping, and automatic page breaks. */
class Layout {
  page!: PDFPage;
  y = 0;
  readonly pages: PDFPage[] = [];
  private charset = new Map<PDFFont, Set<number>>();

  constructor(
    readonly doc: PDFDocument,
    readonly f: Fonts,
  ) {
    this.newPage();
  }

  newPage(): void {
    this.page = this.doc.addPage([PAGE_W, PAGE_H]);
    this.pages.push(this.page);
    this.y = PAGE_H - M;
  }

  ensure(height: number): void {
    if (this.y - height < M + FOOTER_H) this.newPage();
  }

  /** Standard fonts only cover WinAnsi: replace anything else so drawing never throws. */
  clean(text: string, font: PDFFont): string {
    let set = this.charset.get(font);
    if (!set) {
      set = new Set(font.getCharacterSet());
      this.charset.set(font, set);
    }
    const map: Record<string, string> = { "\u2192": "->", "\u2190": "<-", "\u2713": "v", "\u2026": "...", "\u00a0": " ", "\u200b": "" };
    let out = "";
    for (const ch of text.replace(/\r\n?/g, "\n").replace(/\t/g, "  ")) {
      if (ch === "\n") {
        out += ch;
        continue;
      }
      const code = ch.codePointAt(0)!;
      // Emoji and other symbols the font lacks are dropped rather than shown as "?".
      out += set.has(code) ? ch : (map[ch] ?? "");
    }
    return out.replace(/ +$/gm, "");
  }

  wrap(text: string, font: PDFFont, size: number, width: number): string[] {
    const lines: string[] = [];
    for (const para of this.clean(text, font).split("\n")) {
      let line = "";
      for (const word of para.split(/ +/)) {
        const candidate = line ? `${line} ${word}` : word;
        if (font.widthOfTextAtSize(candidate, size) <= width) {
          line = candidate;
          continue;
        }
        if (line) lines.push(line);
        // Break words longer than the line (URLs, hashes).
        let rest = word;
        while (font.widthOfTextAtSize(rest, size) > width && rest.length > 1) {
          let n = rest.length - 1;
          while (n > 1 && font.widthOfTextAtSize(rest.slice(0, n), size) > width) n--;
          lines.push(rest.slice(0, n));
          rest = rest.slice(n);
        }
        line = rest;
      }
      lines.push(line);
    }
    return lines;
  }

  /** Draw wrapped text at the cursor and advance it. */
  text(
    text: string,
    opts: { font?: PDFFont; size?: number; color?: RGB; x?: number; width?: number; gap?: number; lineHeight?: number } = {},
  ): void {
    const font = opts.font ?? this.f.regular;
    const size = opts.size ?? 9.5;
    const x = opts.x ?? M;
    const width = opts.width ?? CONTENT_W - (x - M);
    const lh = opts.lineHeight ?? size * 1.38;
    for (const line of this.wrap(text, font, size, width)) {
      this.ensure(lh);
      this.page.drawText(line, { x, y: this.y - size, size, font, color: opts.color ?? C.ink });
      this.y -= lh;
    }
    this.y -= opts.gap ?? 0;
  }

  heading(text: string, opts: { size?: number; newPage?: boolean } = {}): void {
    const size = opts.size ?? 15;
    if (opts.newPage) this.newPage();
    else this.ensure(size * 3 + 40); // keep a heading with the start of its section
    this.y -= 6;
    this.page.drawRectangle({ x: M, y: this.y - size + 1, width: 3, height: size - 1, color: C.accent });
    this.page.drawText(this.clean(text, this.f.bold), { x: M + 10, y: this.y - size + 2, size, font: this.f.bold, color: C.ink });
    this.y -= size + 12;
  }

  rule(): void {
    this.ensure(10);
    this.page.drawLine({ start: { x: M, y: this.y - 4 }, end: { x: PAGE_W - M, y: this.y - 4 }, thickness: 0.6, color: C.faint });
    this.y -= 12;
  }

  /** A filled label ("CRITICAL") at (x, top). Returns its width. */
  pill(label: string, x: number, top: number, color: RGB, size = 7): number {
    const t = this.clean(label, this.f.bold);
    const w = this.f.bold.widthOfTextAtSize(t, size) + 8;
    this.page.drawRectangle({ x, y: top - size - 4, width: w, height: size + 5, color });
    this.page.drawText(t, { x: x + 4, y: top - size - 1.5, size, font: this.f.bold, color: C.white });
    return w;
  }

  space(h: number): void {
    this.y -= h;
  }
}

const fmtDate = (ms: number | undefined) =>
  ms ? new Date(ms).toISOString().replace("T", " ").slice(0, 16) + " UTC" : "-";

function postureOf(score: number, counts: Record<Severity, number>): { label: string; color: RGB } {
  if (counts.critical > 0 || score >= 60) return { label: "Critical risk", color: SEV_COLOR.critical };
  if (counts.high > 0 || score >= 30) return { label: "Elevated risk", color: SEV_COLOR.high };
  if (counts.medium > 0 || score >= 10) return { label: "Moderate risk", color: SEV_COLOR.medium };
  return { label: "Low risk", color: SEV_COLOR.low };
}

function findingMeta(f: Finding): string {
  const refs = controlRefs(f).filter((r) => r.framework === "owasp-top10-2021" || r.framework === "cis-v8");
  return [
    f.port ? `Port ${f.port}/${f.protocol ?? "tcp"}` : null,
    f.service ? `${f.service}${f.version ? ` ${f.version}` : ""}` : null,
    f.cveId ?? null,
    typeof f.cvss === "number" ? `CVSS ${f.cvss}` : null,
    typeof f.epss === "number" ? `EPSS ${(f.epss * 100).toFixed(1)}%` : null,
    f.cisaKev ? "CISA KEV" : null,
    f.mitreTechnique ? `MITRE ${f.mitreTechnique}` : null,
    refs.length ? refs.map((r) => `${r.short} ${r.id}`).join(", ") : null,
    f.delta === "new" ? "New since last scan" : null,
    f.triageStatus && f.triageStatus !== "new" ? `Triage: ${f.triageStatus.replace("_", " ")}` : null,
    `Agent: ${f.agent}`,
  ]
    .filter(Boolean)
    .join("  |  ");
}

export async function scanToPdf(scan: Scan, opts: ReportOptions = {}): Promise<Uint8Array> {
  const doc = await PDFDocument.create();
  const fonts: Fonts = {
    regular: await doc.embedFont(StandardFonts.Helvetica),
    bold: await doc.embedFont(StandardFonts.HelveticaBold),
    mono: await doc.embedFont(StandardFonts.Courier),
  };
  const s = opts.settings ?? {};
  const generatedAt = opts.generatedAt ?? Date.now();
  doc.setTitle(`${scan.name} - Security assessment`);
  doc.setSubject(`Attack surface assessment of ${scan.target}`);
  doc.setAuthor(s.operatorName || "Flibo");
  doc.setCreator("Flibo");
  doc.setProducer("Flibo report engine (pdf-lib)");
  doc.setCreationDate(new Date(generatedAt));

  const L = new Layout(doc, fonts);

  const active = scan.findings.filter((f) => f.triageStatus !== "false_positive");
  const dismissed = scan.findings.filter((f) => f.triageStatus === "false_positive");
  const counts = countFindingsBySeverity(active);
  const score = computeRiskScore(scan.findings);
  const posture = postureOf(score, counts);
  const vectors = synthesizeAttackVectors(active);

  // ---------------------------------------------------------------- cover
  L.page.drawRectangle({ x: 0, y: PAGE_H - 6, width: PAGE_W, height: 6, color: C.accent });
  L.space(30);
  L.text("SECURITY ASSESSMENT REPORT", { font: fonts.bold, size: 9, color: C.accent, gap: 6 });
  L.text(scan.name, { font: fonts.bold, size: 24, lineHeight: 29, gap: 4 });
  L.text(`Attack surface assessment of ${scan.targets.length > 1 ? scan.targets.join(", ") : scan.target}`, {
    size: 11,
    color: C.muted,
    gap: 22,
  });

  // Key-figures panel
  const panelTop = L.y;
  const panelH = 92;
  L.page.drawRectangle({ x: M, y: panelTop - panelH, width: CONTENT_W, height: panelH, color: C.panel });
  L.page.drawText(String(score), { x: M + 18, y: panelTop - 52, size: 38, font: fonts.bold, color: posture.color });
  L.page.drawText("/100 risk score", {
    x: M + 18 + fonts.bold.widthOfTextAtSize(String(score), 38) + 4,
    y: panelTop - 50,
    size: 9,
    font: fonts.regular,
    color: C.muted,
  });
  L.pill(posture.label.toUpperCase(), M + 18, panelTop - 62, posture.color, 8);
  // Severity counts
  let cx = M + 210;
  for (const sev of SEVERITIES) {
    L.page.drawText(String(counts[sev]), { x: cx, y: panelTop - 46, size: 20, font: fonts.bold, color: counts[sev] ? SEV_COLOR[sev] : C.muted });
    L.page.drawText(sev.toUpperCase(), { x: cx, y: panelTop - 60, size: 6.5, font: fonts.bold, color: C.muted });
    cx += 58;
  }
  L.y = panelTop - panelH - 22;

  // Engagement details
  const details: [string, string][] = [
    ["Target", scan.targets.join(", ")],
    ["Scan started", fmtDate(scan.createdAt)],
    ["Scan finished", fmtDate(scan.finishedAt)],
    ["Status", scan.status],
    ["Profile", `${scan.config.intensity} intensity, ports: ${scan.config.ports}, ${scan.config.agents.length} agents`],
    ...(s.clientName ? [["Client", s.clientName] as [string, string]] : []),
    ...(s.engagementName ? [["Engagement", s.engagementName] as [string, string]] : []),
    ...(s.operatorName ? [["Prepared by", s.operatorName] as [string, string]] : []),
    ["Report generated", fmtDate(generatedAt)],
    ["Scan ID", scan.id],
  ];
  for (const [k, v] of details) {
    const top = L.y;
    L.page.drawText(L.clean(k, fonts.bold), { x: M, y: top - 9, size: 8.5, font: fonts.bold, color: C.muted });
    L.text(v, { x: M + 110, size: 9.5 });
    L.y = Math.min(L.y, top - 14);
  }
  L.space(14);
  L.text(
    "CONFIDENTIAL. This report describes security weaknesses of the systems listed above. Share it only with people responsible for them. Automated reconnaissance can miss issues and can report false positives; validate findings before acting on them.",
    { size: 8, color: C.muted },
  );

  // ---------------------------------------------------------------- executive summary
  L.heading("Executive summary", { newPage: true });
  if (scan.ai) {
    L.text(scan.ai.headline, { font: fonts.bold, size: 12, lineHeight: 16, gap: 6 });
    L.text(scan.ai.summary, { gap: 10 });
    if (scan.ai.topRisks.length) {
      L.text("Top risks", { font: fonts.bold, size: 10.5, gap: 4 });
      for (const r of scan.ai.topRisks) {
        L.text(`- ${r.title}`, { font: fonts.bold, x: M + 6 });
        L.text(r.why, { x: M + 16, color: C.muted, gap: 4 });
      }
      L.space(6);
    }
    if (scan.ai.fixPlan.length) {
      L.text("Fix plan", { font: fonts.bold, size: 10.5, gap: 4 });
      scan.ai.fixPlan.forEach((step, i) => {
        L.text(`${i + 1}. ${step.action}`, { x: M + 6 });
        L.text(`Priority: ${step.priority.replace(/-/g, " ")}  |  Effort: ${step.effort}`, { x: M + 18, size: 8, color: C.muted, gap: 3 });
      });
      L.space(6);
    }
    if (scan.ai.findingsCount !== scan.findings.length) {
      L.text(`Note: this summary was written when the scan had ${scan.ai.findingsCount} findings; it now has ${scan.findings.length}.`, { size: 8, color: C.muted });
    }
    L.text(`AI-generated by ${scan.ai.model} on ${fmtDate(scan.ai.generatedAt)}. Verify against the findings below.`, { size: 8, color: C.muted, gap: 8 });
  } else {
    const total = active.length;
    const serious = counts.critical + counts.high;
    L.text(
      total === 0
        ? `The assessment of ${scan.target} found no issues. This means none of the ${scan.config.agents.length} automated checks reported anything, not that the system is free of weaknesses.`
        : `The assessment of ${scan.target} produced ${total} finding${total === 1 ? "" : "s"}, ${serious} of them critical or high severity. The overall risk score is ${score}/100 (${posture.label.toLowerCase()}).` +
            (vectors.length ? ` The most important attack path is "${vectors[0]!.title}".` : ""),
      { gap: 8 },
    );
    const kev = active.filter((f) => f.cisaKev);
    if (kev.length)
      L.text(`${kev.length} finding${kev.length === 1 ? " matches a vulnerability" : "s match vulnerabilities"} known to be exploited in the wild (CISA KEV). Treat these first.`, {
        font: fonts.bold,
        color: SEV_COLOR.critical,
        gap: 8,
      });
  }

  // ---------------------------------------------------------------- changes
  if (scan.diff) {
    L.heading("Changes since the previous scan");
    L.text(
      `Compared with the scan of ${fmtDate(scan.diff.baselineAt)}: ${scan.diff.newCount} new, ${scan.diff.resolvedCount} resolved, ${scan.diff.persistingCount} unchanged.`,
      { gap: 6 },
    );
    const fresh = active.filter((f) => f.delta === "new");
    for (const f of fresh.slice(0, 25)) {
      L.ensure(14);
      const top = L.y;
      const w = L.pill("NEW", M + 6, top, SEV_COLOR[f.severity], 6.5);
      L.text(`[${f.severity}] ${f.title}`, { x: M + 12 + w, size: 9 });
    }
    if (fresh.length > 25) L.text(`...and ${fresh.length - 25} more`, { x: M + 6, size: 8.5, color: C.muted });
    for (const f of scan.diff.resolved.slice(0, 25)) {
      L.ensure(14);
      const top = L.y;
      const w = L.pill("RESOLVED", M + 6, top, rgb(0.18, 0.55, 0.34), 6.5);
      L.text(`[${f.severity}] ${f.title}`, { x: M + 12 + w, size: 9, color: C.muted });
    }
    if (scan.diff.notCompared.length)
      L.text(`Not compared (agent failed or didn't run in one of the scans): ${scan.diff.notCompared.join(", ")}.`, { size: 8, color: C.muted, gap: 4 });
  }

  // ---------------------------------------------------------------- attack paths
  if (vectors.length) {
    L.heading("Prioritised attack paths");
    vectors.forEach((v, i) => {
      L.ensure(60);
      const top = L.y;
      const w = L.pill(v.severity.toUpperCase(), M, top, SEV_COLOR[v.severity]);
      L.text(`${i + 1}. ${v.title}`, { x: M + w + 8, font: fonts.bold, size: 10.5 });
      L.text(v.description, { x: M + 10, gap: 3 });
      L.text(`Remediation: ${v.remediation}`, { x: M + 10, color: C.muted, gap: 2 });
      L.text(`Based on ${v.findings.length} finding${v.findings.length === 1 ? "" : "s"}${v.cisaKev ? "  |  includes CISA KEV" : ""}${v.mitreTechnique ? `  |  MITRE ${v.mitreTechnique}` : ""}`, {
        x: M + 10,
        size: 8,
        color: C.muted,
        gap: 10,
      });
    });
  }

  // ---------------------------------------------------------------- findings
  L.heading("Findings", { newPage: true });
  L.text("Ordered by severity. Informational findings are listed briefly at the end of this section.", { size: 8.5, color: C.muted, gap: 8 });
  let n = 0;
  for (const sev of SEVERITIES.filter((x) => x !== "info")) {
    const list = active
      .filter((f) => f.severity === sev)
      .sort((a, b) => Number(!!b.cisaKev) - Number(!!a.cisaKev) || (b.cvss ?? 0) - (a.cvss ?? 0));
    if (!list.length) continue;
    L.ensure(40);
    L.text(`${sev[0]!.toUpperCase()}${sev.slice(1)} (${list.length})`, { font: fonts.bold, size: 12, color: SEV_COLOR[sev], gap: 6 });
    for (const f of list) {
      n++;
      L.ensure(48);
      const top = L.y;
      L.page.drawRectangle({ x: M, y: top - 11, width: 2.5, height: 11, color: SEV_COLOR[f.severity] });
      L.text(`${n}. ${f.title}`, { x: M + 9, font: fonts.bold, size: 10 });
      L.text(findingMeta(f), { x: M + 9, size: 7.5, color: C.muted, gap: 2 });
      const body = f.description ?? f.detail;
      if (body && body !== f.title) L.text(body, { x: M + 9, size: 9, gap: 2 });
      if (f.evidence) L.text(`Evidence: ${f.evidence.slice(0, 600)}`, { x: M + 9, font: fonts.mono, size: 7.5, color: C.muted, gap: 2 });
      // Agent notes are sometimes remediation and sometimes caveats; only the AI explanation is always a fix.
      if (f.explanation?.howToFix) L.text(`Fix: ${f.explanation.howToFix}`, { x: M + 9, size: 9, gap: 2 });
      if (f.note) L.text(`Note: ${f.note}`, { x: M + 9, size: 9, gap: 2 });
      if (f.triageNote) L.text(`Analyst note: ${f.triageNote}`, { x: M + 9, size: 8.5, color: C.muted, gap: 2 });
      L.space(4);
      L.rule();
    }
  }
  const info = active.filter((f) => f.severity === "info");
  if (info.length) {
    L.ensure(40);
    L.text(`Informational (${info.length})`, { font: fonts.bold, size: 12, color: SEV_COLOR.info, gap: 6 });
    for (const f of info)
      L.text(`- ${f.title}${f.port && !f.title.includes(String(f.port)) ? ` (port ${f.port})` : ""}`, { x: M + 6, size: 8.5 });
    L.space(6);
  }
  if (!active.length) L.text("No findings.", { color: C.muted });

  // ---------------------------------------------------------------- compliance
  // Mapped from the scan as a whole, so dismissed / fixed findings are left out the same way as in the app.
  const compliance = buildCompliance([scan]);
  if (compliance.scans.length) {
    L.heading("Compliance mapping");
    L.text(DISCLAIMER, { size: 8.5, color: C.muted, gap: 8 });
    for (const fw of compliance.frameworks) {
      L.text(
        `${fw.name}: ${fw.counts.issues} with issues, ${fw.counts["no-issues"]} no issues observed, ${fw.counts["not-assessed"]} not assessed`,
        { font: fonts.bold, size: 9.5 },
      );
      for (const c of fw.controls.filter((x) => x.status === "issues")) {
        const worst = c.issues[0]?.severity ?? "low";
        L.text(`- ${c.id} ${c.title}: ${c.issues.length} finding${c.issues.length === 1 ? "" : "s"} (worst: ${worst})`, {
          x: M + 8,
          size: 8.5,
          color: C.muted,
        });
      }
      L.space(4);
    }
  }

  // ---------------------------------------------------------------- coverage
  // Heading, intro and a normal-sized agent table stay on one page.
  if (scan.agents.length <= 30) L.ensure(120 + scan.agents.length * 14);
  L.heading("Coverage and methodology");
  L.text(
    "Flibo runs independent reconnaissance agents against the target (DNS, TLS, HTTP, TCP port probes and public threat-intelligence sources such as NVD, CISA KEV, EPSS and certificate transparency). Each agent's status is listed below; a failed or skipped agent means its area was not assessed.",
    { size: 9, gap: 8 },
  );
  const cols = [M, M + 190, M + 270, M + 330];
  const header = ["Agent", "Status", "Findings", "Notes"];
  L.ensure(20);
  header.forEach((h, i) => L.page.drawText(h.toUpperCase(), { x: cols[i]!, y: L.y - 8, size: 7, font: fonts.bold, color: C.muted }));
  L.y -= 14;
  for (const a of scan.agents) {
    L.ensure(14);
    const top = L.y;
    const count = scan.findings.filter((f) => f.agent === a.id).length;
    L.page.drawText(L.clean(a.name, fonts.regular), { x: cols[0]!, y: top - 9, size: 8.5, font: fonts.regular, color: C.ink });
    L.page.drawText(a.status, { x: cols[1]!, y: top - 9, size: 8.5, font: fonts.bold, color: a.status === "failed" ? SEV_COLOR.critical : a.status === "complete" ? rgb(0.18, 0.55, 0.34) : C.muted });
    L.page.drawText(String(count), { x: cols[2]!, y: top - 9, size: 8.5, font: fonts.regular, color: C.ink });
    L.text(a.error ?? "", { x: cols[3]!, size: 8, color: C.muted });
    L.y = Math.min(L.y, top - 13);
  }

  if (dismissed.length) {
    L.space(10);
    L.heading("Dismissed findings");
    L.text("Marked as false positives by an analyst and excluded from the risk score and counts above.", { size: 8.5, color: C.muted, gap: 6 });
    for (const f of dismissed) {
      L.text(`- [${f.severity}] ${f.title}`, { x: M + 6, size: 8.5 });
      if (f.triageNote) L.text(f.triageNote, { x: M + 16, size: 8, color: C.muted });
    }
  }

  // ---------------------------------------------------------------- footers
  const total = L.pages.length;
  L.pages.forEach((p, i) => {
    const left = L.clean(`${scan.name}  |  ${scan.target}  |  Confidential`, fonts.regular).slice(0, 110);
    p.drawLine({ start: { x: M, y: M - 6 }, end: { x: PAGE_W - M, y: M - 6 }, thickness: 0.5, color: C.faint });
    p.drawText(left, { x: M, y: M - 18, size: 7, font: fonts.regular, color: C.muted });
    const right = `Page ${i + 1} of ${total}`;
    p.drawText(right, { x: PAGE_W - M - fonts.regular.widthOfTextAtSize(right, 7), y: M - 18, size: 7, font: fonts.regular, color: C.muted });
  });

  return doc.save();
}
