/** Catalog of recon agents, shared by the client UI and the server engine. */

export interface AgentDef {
  id: string;
  name: string;
  desc: string;
}

export const AGENTS: AgentDef[] = [
  { id: "port-scan", name: "Port Scan", desc: "TCP/UDP port discovery with banner grab" },
  { id: "subdomain-enum", name: "Subdomain Enum", desc: "CT logs (crt.sh, CertSpotter) + DNS bruteforce" },
  {
    id: "tech-fingerprint",
    name: "Tech Fingerprint",
    desc: "HTTP probes, headers, JS fingerprints",
  },
  {
    id: "exposure-intel",
    name: "Shodan Exposure",
    desc: "Passive ports, software & tags from Shodan InternetDB",
  },
  { id: "cve-matcher", name: "CVE Matcher", desc: "NVD version matching, ranked by CISA KEV & EPSS" },
  { id: "os-detection", name: "OS Detection", desc: "TCP/IP stack fingerprinting" },
  { id: "ssl-deep", name: "Deep TLS/SSL", desc: "Certificate chain, ciphers & SAN extraction" },
  { id: "waf-cdn", name: "WAF / CDN Edge", desc: "Edge shield fingerprinting & origin detection" },
  {
    id: "webcontent",
    name: "Content Discovery",
    desc: "Exposed .env, .git, backups & admin paths",
  },
  { id: "js-secrets", name: "JS Secrets", desc: "Leaked keys & source maps in shipped JavaScript" },
  {
    id: "api-discovery",
    name: "API & GraphQL",
    desc: "OpenAPI/Swagger enumeration & introspection",
  },
  { id: "cloud-recon", name: "Cloud & Storage", desc: "S3, GCS, Azure Blob exposure auditing" },
  {
    id: "takeover-audit",
    name: "Subdomain Takeover",
    desc: "Dangling CNAME orphan service detection",
  },
  {
    id: "cms-fingerprint",
    name: "CMS & Plugins",
    desc: "WordPress, Drupal, XML-RPC & plugin audit",
  },
  { id: "auth-surface", name: "Auth Surface", desc: "Login portals, session flags & token audit" },
  {
    id: "osint-recon",
    name: "Passive OSINT",
    desc: "RDAP registrar metadata & security.txt audit",
  },
  { id: "os-network", name: "Network Routing", desc: "ASN ownership & hosting provider lookup" },
];
