import { AGENTS } from "./agents";

/** Scan presets shared by the New Scan and Monitors pages. */
export const PROFILES = [
  { id: "quick-sweep", label: "Quick Sweep", agents: ["port-scan", "os-detection"], intensity: "quick" as const, ports: "top-100", stealth: false },
  { id: "full-audit", label: "Full V2 Spectrum", agents: AGENTS.map((a) => a.id), intensity: "standard" as const, ports: "top-1000", stealth: false },
  { id: "cloud-takeover", label: "Cloud & Takeover", agents: ["subdomain-enum", "takeover-audit", "cloud-recon", "osint-recon", "exposure-intel"], intensity: "quick" as const, ports: "top-100", stealth: true },
  { id: "web-threat", label: "Web Threat Model", agents: ["port-scan", "tech-fingerprint", "exposure-intel", "waf-cdn", "ssl-deep", "webcontent", "js-secrets", "api-discovery", "cms-fingerprint", "auth-surface", "cve-matcher"], intensity: "standard" as const, ports: "top-1000", stealth: false },
];
