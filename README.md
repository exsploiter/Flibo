<div align="center">

#  Flibo 🃏
### Autonomous Attack Surface Reconnaissance & Threat Intelligence Engine

[![Build Status](https://img.shields.io/badge/build-passing-brightgreen?style=flat-square)](https://github.com/exsploiter/Flibo)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-blue?style=flat-square&logo=typescript)](https://www.typescriptlang.org/)
[![React](https://img.shields.io/badge/React-19.2-61dafb?style=flat-square&logo=react)](https://react.dev/)
[![TanStack Start](https://img.shields.io/badge/TanStack%20Start-1.168-ff4154?style=flat-square)](https://tanstack.com/start)
[![Node.js](https://img.shields.io/badge/Node.js-24%2B-green?style=flat-square&logo=node.js)](https://nodejs.org/)
[![License](https://img.shields.io/badge/license-MIT-purple?style=flat-square)](LICENSE)

*A full-stack, autonomous cyber reconnaissance and vulnerability management platform designed for security engineers, red teams, and DevSecOps operators.*

[Features](#-key-features) • [Architecture](#-architecture) • [Scanner Agents](#-autonomous-recon-agents) • [API Reference](#-rest--sse-api-reference) • [Getting Started](#-getting-started) • [Testing](#-testing)

---

</div>

## 🌐 Overview

**Flibo** transforms raw domain names, IP addresses, and CIDR blocks into actionable threat intelligence. Built from the ground up with a reactive frontend and a multi-agent backend engine, Flibo autonomously maps perimeters, audits network ports, identifies misconfigurations, correlates Common Vulnerabilities and Exposures (CVEs), and synthesizes exploit attack vectors in real-time.


---

## ✨ Key Features

- **Durable Multi-Agent Recon Engine**: 15 agents (TCP sockets, DNS, TLS, HTTP) run as resumable steps, one agent per step, with a lease so a crashed step is picked up again. Works on a laptop and on serverless (Vercel).
- **Live Terminal Feed**: Probe activity, banners and agent progress stream to the browser from an append-only event log, polled about once per second.
- **Safe Public Demo Mode**: Supabase sign-in (guest, GitHub, email), domain ownership verification via DNS TXT, an egress guard that blocks private, loopback and cloud-metadata addresses on every connection, and per-user rate limits.
- **Live CVE Intelligence**: Reads exact product versions from banners and headers, evaluates them against NVD's affected-version ranges, and ranks matches by CISA KEV (exploited in the wild) and FIRST EPSS (exploit likelihood).
- **Attack Vector Synthesis**: Evaluates discovered vulnerabilities and exposed services to model chained, multi-stage attack paths with remediation guidance.
- **Pluggable Storage**: Supabase Postgres in public deployments, an atomic JSON file locally, with configurable retention (7, 30, 90 or 365 days).
- **AI Analyst**: One click turns a scan into an executive summary, ranked top risks and a prioritized fix plan; any finding gets a plain-language "what it means, how it's abused, how to fix, how to verify". Runs on Groq (or any OpenAI-compatible API); scan data is passed as untrusted input and output is rendered as plain text.
- **Change Tracking**: Every finished scan is compared with the previous scan of the same target: new findings are badged, resolved ones listed, and agents that failed in either scan are excluded so a failure never looks like a fix.
- **Triage that sticks**: Mark findings confirmed, false positive or fixed, with notes. Decisions carry into future scans of the target; a finding marked fixed that is still detected is reopened and flagged as reappeared. Dismissed findings stop counting toward the risk score.
- **Multi-Target Launches**: Paste several hosts (or a CIDR range up to /24 in local mode) and each becomes its own scan. Hosts run one after another, linked on the scan page, and you can skip a host or cancel the rest.
- **Multi-Format Reporting**: One-click exports of findings to **JSON**, **CSV**, and formatted **Markdown** security reports.
- **Compliance Views**: Findings mapped to OWASP Top 10 (2021), CIS Controls v8, PCI DSS v4.0 and ISO/IEC 27001:2022 controls, per scan and across all hosts. Each control shows issues found, no issues observed, or not assessed, never a pass/fail verdict.
- **Dark Mode UI & Glassmorphism Aesthetics**: Built with Tailwind CSS, Radix UI primitives, Lucide icons, and responsive layouts.

---

## 🏛 Architecture

Flibo separates concerns cleanly between a responsive client interface, an API gateway, an asynchronous task engine, and modular scanner agents.


```
┌─────────────────────────────────────────────────────────────────────────┐
│                           CLIENT UI (React 19)                          │
│  Dashboard (/)  •  New Scan (/new-scan)  •  Details (/scan/:id)        │
│  History (/history)  •  Settings (/settings)                           │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │ HTTP fetch + event-feed polling
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                    API GATEWAY & SSR (src/server/api.ts)                │
│  • REST Endpoints (/api/scans, /api/settings, /api/health)              │
│  • Auth (Supabase JWT) · ownership checks · target guard · rate limits  │
│  • Dev Server Vite Plugin + Nitro Production SSR Handlers               │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │ Dispatches Scan Jobs
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│               STEP WORKER (src/server/worker.ts)                        │
│  • One agent per step · lease-based claim · self-healing re-kick        │
│  • Pause / Resume / Cancel via conditional DB updates                   │
│  • Appends logs/progress to the scan_events feed                        │
└───────┬─────────────────┬─────────────────┬─────────────────┬───────────┘
        │                 │                 │                 │
        ▼                 ▼                 ▼                 ▼
 ┌──────────────┐  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐
 │  Port Scan   │  │   DNS & CT   │  │   Web Tech   │  │ CVE Matcher  │
 │ (node:net)   │  │(node:dns/crt)│  │ (HTTP/TLS)   │  │(CVSS Engine) │
 └──────────────┘  └──────────────┘  └──────────────┘  └──────────────┘
        │                 │                 │                 │
        └─────────────────┴────────┬────────┴─────────────────┘
                                   │ Aggregates Findings
                                   ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                ATTACK VECTOR SYNTHESIS & RISK ENGINE                    │
│  • Correlates multi-agent discoveries into ranked threat chains         │
│  • Computes composite Risk Score (0 - 100) and severity breakdowns      │
│  • Persists to Supabase Postgres (or .data/flibo_db.json locally)       │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 🔍 Autonomous Recon Agents

| Agent | Module | Description & Capabilities |
| :--- | :--- | :--- |
| **Port Scan** | `ports.ts` | TCP connect scanning with raw sockets (`node:net`) from a worker pool. Presets `top-100` and `top-1000` are Nmap's most frequently open TCP ports (from `nmap-services`) plus 16 high-impact cloud service ports; custom lists like `80,443,8000-8080` are also accepted. Performs service identification, latency measurement, and banner grabbing across SSH, FTP, SMTP, HTTP, MySQL, and Redis. |
| **Subdomain Enum** | `dns.ts` | Resolves authoritative `A`, `AAAA`, `MX`, and `TXT` records using `node:dns/promises`. Audits email security policies (**SPF** and **DMARC**). Enumerates subdomains passively from Certificate Transparency logs (`crt.sh` and SSLMate CertSpotter, queried in parallel and cached, so one flaky log doesn't lose results) and actively validates common high-value infrastructure subdomains (`admin`, `staging`, `vpn`, `api`, `internal`). |
| **Tech Fingerprint** | `http.ts` | Probes HTTP and HTTPS endpoints. Audits critical browser security headers (**HSTS**, **Content-Security-Policy**, **X-Frame-Options Anti-Clickjacking**, **X-Content-Type-Options**). Identifies frontend and backend frameworks (React, Next.js, Vue, Nuxt, WordPress, Tailwind, Express) and inspects `/robots.txt` for disallowed administrative paths. |
| **Shodan Exposure** | `exposure.ts` | Passive: looks up the target's IPs in Shodan InternetDB (free, keyless) for ports, software CPEs and risk tags (compromised, end-of-life, self-signed, exposed database) without sending a probe. Its CPEs feed the CVE Matcher. |
| **CVE Matcher** | `cve.ts`, `intel/` | Fingerprints ~20 products (nginx, Apache, OpenSSH, OpenSSL, PHP, IIS, Tomcat, Exim, MySQL and others) to exact versions, pulls their CVEs from the NVD API 2.0 and checks NVD's affected-version ranges locally. Enriches matches with CISA KEV and EPSS, ranks by real-world risk, and lowers confidence for distro builds that may carry backported fixes. Products without a visible version are reported, not guessed. Feeds are cached in Supabase (`intel_cache`). |
| **JS Secrets** | `js_secrets.ts` | Downloads the site's own JavaScript (same site only, size-capped) and inline scripts and matches high-precision credential formats: AWS, Stripe, GitHub, Slack, OpenAI, Anthropic, SendGrid, Google API keys, private keys and Supabase `service_role` JWTs. Reports public source maps. Secrets are redacted before storage. |
| **OS Detection** | `os.ts` | Heuristic TCP/IP stack and banner analyzer identifying Linux (Ubuntu, Debian, RHEL/CentOS, Alpine), Windows Server, FreeBSD, and Cloud Native/Edge environments. |

---

## 📡 REST API Reference

All endpoints are served under `/api`. In public mode every endpoint except `health`, `config` and `targets/parse` requires `Authorization: Bearer <supabase access token>`, and users only ever see their own data.

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Status, mode (`local`/`public`), store, active scans |
| `GET` | `/api/config` | Mode, demo targets, limits, agent catalog |
| `GET` | `/api/me` | The signed-in user |
| `GET` / `POST` | `/api/scans` | List (`?search=&status=&limit=&offset=`) / create a scan |
| `GET` / `PATCH` / `DELETE` | `/api/scans/:id` | Detail with synthesis / rename, pin, tag / delete |
| `GET` | `/api/scans/:id/events?after=<seq>` | Incremental live feed (logs, progress, agent and status events) |
| `POST` | `/api/scans/:id/pause` · `/resume` · `/cancel` | Scan control |
| `POST` | `/api/scans/:id/agents/:agentId/retry` | Re-run one failed agent of a finished scan |
| `GET` | `/api/scans/:id/export?format=pdf\|sarif\|json\|csv\|markdown` | Download a report |
| `GET` | `/api/scans/:id/compliance` | One finished scan mapped to framework controls |
| `GET` | `/api/compliance` | Latest finished scan of each host mapped to framework controls |
| `GET` / `POST` | `/api/domains` | List / register a domain for ownership verification |
| `POST` | `/api/domains/:domain/verify` | Check the `_flibo-challenge.<domain>` TXT record |
| `DELETE` | `/api/domains/:domain` | Remove a domain |
| `GET` / `PUT` | `/api/settings` | Per-user preferences (API keys are returned masked) |
| `POST` | `/api/retention/cleanup` | Delete scans older than the retention setting |
| `POST` | `/api/targets/parse` | Classify target strings (URL, domain, IP, CIDR, email, hash) |

---

## 🚀 Getting Started

### Prerequisites
- **Node.js**: `v20.0.0` or higher (Recommended: `v22` / `v24`)
- **Package Manager**: `npm`, `yarn`, or `pnpm`

### Installation

1. **Clone the repository**:
   ```bash
   git clone https://github.com/exsploiter/Flibo.git
   cd Flibo
   ```

2. **Install dependencies**:
   ```bash
   npm install
   ```

3. **Start the development server**:
   ```bash
   npm run dev
   ```
   Open your browser and navigate to `http://localhost:3000`.

4. **Build for production**:
   ```bash
   npm run build
   ```

Without Supabase variables Flibo runs in **local mode**: no sign-in, data in `.data/flibo_db.json`, and no target restrictions. Only scan systems you are authorized to test.

---

## ☁️ Deploying to Vercel + Supabase (public mode)

1. **Create a Supabase project.** In the SQL editor, run [`supabase/migrations/0001_flibo.sql`](supabase/migrations/0001_flibo.sql), then [`0002_intel_cache.sql`](supabase/migrations/0002_intel_cache.sql), [`0003_scan_groups.sql`](supabase/migrations/0003_scan_groups.sql), [`0004_scan_diff.sql`](supabase/migrations/0004_scan_diff.sql), [`0005_ai_summary.sql`](supabase/migrations/0005_ai_summary.sql), [`0006_monitors.sql`](supabase/migrations/0006_monitors.sql) and [`0007_api_tokens.sql`](supabase/migrations/0007_api_tokens.sql).
2. **Configure auth** (Authentication → Sign In / Providers):
   - Enable **Anonymous sign-ins** (the "Try it as a guest" button).
   - Optionally enable **GitHub** and **Email**.
   - Under URL Configuration, set the Site URL to your Vercel URL and add it to the redirect allow-list.
3. **Import the repo into Vercel.** No build settings are needed: the build detects Vercel and emits Build Output API files.
4. **Add the environment variables** from [`.env.example`](.env.example): `VITE_SUPABASE_URL`, `VITE_SUPABASE_PUBLISHABLE_KEY`, `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `FLIBO_WORKER_SECRET`, `FLIBO_CRON_SECRET`. Optional: `GROQ_API_KEY` (AI analyst), `NVD_API_KEY` (faster CVE lookups), `SENTRY_DSN` and `VITE_SENTRY_DSN` (error monitoring).
5. **Deploy.** Keep Fluid Compute on (the default), so each agent step can use the function's full duration budget.
6. **Schedule monitors.** Something has to call `/api/internal/cron` every few minutes. The easiest is Supabase itself: enable the `pg_cron` and `pg_net` extensions and run the `cron.schedule(...)` snippet at the bottom of [`0006_monitors.sql`](supabase/migrations/0006_monitors.sql) with your URL and `FLIBO_CRON_SECRET`. (Vercel Cron works too, but the Hobby plan only runs once a day.) Without a scheduler, a user's due monitors still run whenever they open the app.

**Public API:** create a personal access token on the Developers page and send it as `Authorization: Bearer flb_...`. Read-only tokens can call GET endpoints; read & write tokens can also launch scans, triage findings and manage monitors. Tokens never reach settings, alert channels, verified domains or token management, are stored only as SHA-256 hashes, must expire in public mode, and are rate-limited per token. The OpenAPI 3.1 description is at `/api/openapi.json`.

**Asset inventory:** the Assets page lists every host (targets, discovered subdomains, IPs), service and technology seen across your finished scans, with first/last-seen dates, known CVEs per technology, and assets that disappeared. It is rebuilt from scan history on each request (`GET /api/assets`), so it can't drift from the evidence.

**Compliance:** the Compliance page and each scan's Compliance tab map findings to OWASP Top 10 (2021), CIS Controls v8, PCI DSS v4.0 and ISO/IEC 27001:2022. A control shows *issues found* when an open finding bears on it, *no issues observed* when the checks that can see it ran cleanly and found nothing, and *not assessed* when they failed, didn't run, or the control can't be seen from outside (OWASP A03 Injection, for example). Findings dismissed as false positives or marked fixed don't count. It is evidence mapping for an external scan, not an audit, and not a PCI ASV scan.

**Reports:** every finished scan can be exported as a PDF report (cover with key figures, executive summary, changes since the last scan, attack paths, findings with remediation, compliance mapping, agent coverage), or as SARIF 2.1.0 for GitHub code scanning (`gh api repos/OWNER/REPO/code-scanning/sarifs` or the `github/codeql-action/upload-sarif` action). Both are rendered on the server: `GET /api/scans/:id/export?format=pdf|sarif` (also `json`, `csv`, `markdown`).

**Monitors and alerts:** a monitor re-scans its targets on a schedule (hourly locally; every 6 h, daily or weekly in public mode). When a run finishes, Flibo compares it with the previous scan and, if there are new findings at or above the monitor's threshold, alerts Slack, Discord and/or a generic JSON webhook (configured in Settings → Alerts). Generic webhooks are signed: `X-Flibo-Signature: sha256=<HMAC-SHA256 of the raw body>`. Alert URLs are validated, and every delivery goes through the same egress guard as the scanners, so they can't reach private or metadata addresses.

**Error monitoring:** set `SENTRY_DSN` (server) and/or `VITE_SENTRY_DSN` (browser) to report unhandled errors to Sentry: API 500s, server-rendering failures, crashed scan steps, and browser errors and React crashes. Environment and release are taken from Vercel automatically. Only the error, a parsed stack trace, the request path and method, and a few tags are sent. There are no request bodies, cookies or user details, credentials are scrubbed from messages, and each process sends at most 30 events a minute. Agent failures such as an unreachable target are expected and are not reported. Without a DSN, nothing is sent.

**How scans run on serverless:** creating a scan starts step 1 in the background of that request. Each step claims a lease on the scan, runs one agent (at most 45–150 s depending on intensity), saves its findings, and then calls `/api/internal/scans/:id/step` to start the next step in a fresh invocation. If an invocation dies, its lease expires and the next status poll restarts the scan.

---

## 🧪 Testing

Flibo includes an automated test suite powered by [Vitest](https://vitest.dev/) covering scanner logic, CVE matching, attack vector synthesis, target parsing, change tracking, compliance mapping, reports, API tokens, monitors, error reporting, the store and the REST API routes. Tests need no network access and no secrets.

```bash
npm run test
```

**CI:** [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs on every push to `main` and `upgrade/**` and on every pull request. It type-checks, runs the tests (JUnit results are uploaded as an artifact), builds with the Vercel preset, and lints with ESLint. Formatting is not enforced yet: most of the older code predates the Prettier config.

---

## 📂 Project Structure

```
Flibo/
├── src/
│   ├── components/            # UI components (LogConsole, AppShell, UI primitives)
│   ├── lib/
│   │   ├── api.ts             # Typed API client (attaches the session token)
│   │   ├── store.ts           # Client cache of the user's scans (server is source of truth)
│   │   ├── runner.ts          # Live event-feed poller
│   │   ├── detect.ts          # Target parser and regex auto-detection
│   │   └── types.ts           # Shared data interfaces
│   ├── routes/                # TanStack Start file-based routing
│   │   ├── index.tsx          # Threat intelligence dashboard
│   │   ├── new-scan.tsx       # Scan creation & target configuration
│   │   ├── scan.$id.tsx       # Live scan details, logs, findings & tabs
│   │   ├── history.tsx        # Searchable scan history & re-runs
│   │   └── settings.tsx       # Integrations, API keys & retention setup
│   ├── server/                # Functional backend architecture
│   │   ├── api.ts             # REST API router (auth, ownership) and node adapter
│   │   ├── worker.ts          # Durable step-wise scan execution (leases, chaining)
│   │   ├── agents.ts          # Agent registry & time budgets
│   │   ├── guard.ts           # Target authorization, domain verification, limits
│   │   ├── net.ts             # Egress guard (public-address-only fetch/sockets), DNS
│   │   ├── auth.ts            # Supabase session verification
│   │   ├── store/             # Storage interface: Supabase & JSON implementations
│   │   ├── vite-plugin.ts     # Vite dev server middleware bridge
│   │   ├── types.ts           # Backend type definitions
│   │   └── scanner/           # Autonomous reconnaissance agents
│   │       ├── ports.ts       # TCP socket scanner & banner grabber
│   │       ├── dns.ts         # DNS resolution, SPF/DMARC & CT logs
│   │       ├── http.ts        # HTTP probing, security headers & tech stack
│   │       ├── cve.ts         # CVE matcher (NVD + CISA KEV + EPSS, see server/intel/)
│   │       ├── os.ts          # OS & TCP/IP stack fingerprinting
│   │       └── synthesis.ts   # Attack vector synthesis & risk scoring
│   ├── server.ts              # Nitro / SSR production server entry
│   └── test/                  # Automated unit and integration tests
├── package.json
├── vite.config.ts
└── README.md
```

---

## 🛡 Security & Responsible Disclosure

This tool is designed strictly for authorized security assessments, defensive reconnaissance, and educational purposes. Ensure you have explicit authorization from target owners before initiating scans. Unauthorized scanning of third-party networks may violate applicable laws.

---

## 📄 License

Distributed under the MIT License. See `LICENSE` for more information.
