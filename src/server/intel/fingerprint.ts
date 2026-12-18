import type { Finding } from "../types";

/**
 * Turns banners and headers collected by earlier agents into precise software
 * fingerprints (product + exact version) that can be matched against NVD.
 * Only versioned products are useful for CVE matching: "nginx" without a version
 * would match every nginx CVE ever published, which is noise, not intelligence.
 */

export interface ProductDef {
  /** Stable id, used in cache keys and finding ids. */
  id: string;
  name: string;
  /** NVD CPE vendor:product pairs. Some products changed vendor over time (nginx → f5). */
  cpes: string[];
  /** Must capture the version in group 1. Matched case-insensitively. */
  pattern: RegExp;
  /** Port to attach findings to when the evidence doesn't say. */
  defaultPort?: number;
}

export const PRODUCTS: ProductDef[] = [
  { id: "nginx", name: "nginx", cpes: ["f5:nginx", "nginx:nginx"], pattern: /\bnginx\/(\d+\.\d+(?:\.\d+)?)/i, defaultPort: 443 },
  { id: "apache-httpd", name: "Apache HTTP Server", cpes: ["apache:http_server"], pattern: /\bapache\/(\d+\.\d+\.\d+)/i, defaultPort: 443 },
  { id: "openssh", name: "OpenSSH", cpes: ["openbsd:openssh"], pattern: /\bopenssh[_ -](\d+\.\d+(?:\.\d+)?(?:p\d+)?)/i, defaultPort: 22 },
  { id: "dropbear", name: "Dropbear SSH", cpes: ["dropbear_ssh_project:dropbear_ssh"], pattern: /\bdropbear[_ -](?:sshd?[_ -])?(\d{4}\.\d+)/i, defaultPort: 22 },
  { id: "openssl", name: "OpenSSL", cpes: ["openssl:openssl"], pattern: /\bopenssl\/(\d+\.\d+\.\d+[a-z]{0,2})/i, defaultPort: 443 },
  { id: "php", name: "PHP", cpes: ["php:php"], pattern: /\bphp\/(\d+\.\d+\.\d+)/i, defaultPort: 443 },
  { id: "iis", name: "Microsoft IIS", cpes: ["microsoft:internet_information_services"], pattern: /\bmicrosoft-iis\/(\d+\.\d+)/i, defaultPort: 443 },
  { id: "tomcat", name: "Apache Tomcat", cpes: ["apache:tomcat"], pattern: /\b(?:apache[ -]tomcat|tomcat)\/(\d+\.\d+\.\d+)/i, defaultPort: 8080 },
  { id: "jetty", name: "Eclipse Jetty", cpes: ["eclipse:jetty"], pattern: /\bjetty\((\d+\.\d+\.\d+)/i, defaultPort: 8080 },
  { id: "lighttpd", name: "lighttpd", cpes: ["lighttpd:lighttpd"], pattern: /\blighttpd\/(\d+\.\d+\.\d+)/i, defaultPort: 80 },
  { id: "openresty", name: "OpenResty", cpes: ["openresty:openresty"], pattern: /\bopenresty\/(\d+\.\d+\.\d+(?:\.\d+)?)/i, defaultPort: 443 },
  { id: "exim", name: "Exim", cpes: ["exim:exim"], pattern: /\bexim (\d+\.\d+(?:\.\d+)?)/i, defaultPort: 25 },
  { id: "vsftpd", name: "vsftpd", cpes: ["vsftpd_project:vsftpd", "beasts:vsftpd"], pattern: /\bvsftpd (\d+\.\d+\.\d+)/i, defaultPort: 21 },
  { id: "proftpd", name: "ProFTPD", cpes: ["proftpd:proftpd"], pattern: /\bproftpd (\d+\.\d+\.\d+[a-z]?)/i, defaultPort: 21 },
  { id: "pure-ftpd", name: "Pure-FTPd", cpes: ["pureftpd:pure-ftpd"], pattern: /\bpure-ftpd (\d+\.\d+\.\d+)/i, defaultPort: 21 },
  { id: "mysql", name: "MySQL", cpes: ["oracle:mysql"], pattern: /\bmysql[^0-9]{0,20}?(\d+\.\d+\.\d+)(?!-mariadb)/i, defaultPort: 3306 },
  { id: "mariadb", name: "MariaDB", cpes: ["mariadb:mariadb"], pattern: /(\d+\.\d+\.\d+)-mariadb/i, defaultPort: 3306 },
  { id: "redis", name: "Redis", cpes: ["redis:redis"], pattern: /\bredis(?:_version:| server v=| )(\d+\.\d+\.\d+)/i, defaultPort: 6379 },
  { id: "wordpress", name: "WordPress", cpes: ["wordpress:wordpress"], pattern: /\bwordpress (\d+\.\d+(?:\.\d+)?)/i, defaultPort: 443 },
  { id: "drupal", name: "Drupal", cpes: ["drupal:drupal"], pattern: /\bdrupal (\d+\.\d+(?:\.\d+)?)/i, defaultPort: 443 },
  { id: "joomla", name: "Joomla!", cpes: ["joomla:joomla\\!"], pattern: /\bjoomla!? (\d+\.\d+(?:\.\d+)?)/i, defaultPort: 443 },
  { id: "varnish", name: "Varnish Cache", cpes: ["varnish-cache:varnish"], pattern: /\bvarnish\/(\d+\.\d+(?:\.\d+)?)/i, defaultPort: 80 },
];

/** Distro package markers: these builds often carry backported fixes the version number doesn't show. */
const BACKPORT_MARKERS = /ubuntu|debian|deb\d|\bel\d|centos|red ?hat|rhel|amzn|fedora|suse|alpine|raspbian|freebsd/i;

export interface Fingerprint {
  product: ProductDef;
  version: string;
  /** The text the version was read from (trimmed), for evidence. */
  evidence: string;
  port?: number | undefined;
  /** A distribution package: vendor may have backported fixes. */
  distroBuild: boolean;
}

/** Text fields worth reading for version strings. CVE findings themselves are excluded. */
function evidenceTexts(f: Finding): string[] {
  if (f.kind === "cve") return [];
  return [f.banner, f.service, f.version, f.title, f.evidence].filter(
    (s): s is string => typeof s === "string" && s.length > 0,
  );
}

/** CPE 2.2 / 2.3 identifiers with a version, e.g. from Shodan InternetDB. */
const CPE_RE = /cpe:(?:\/[aho]|2\.3:[aho]):([a-z0-9_.\-\\!]+):([a-z0-9_.\-\\!]+):(\d[a-z0-9._-]*)/gi;

export function extractFingerprints(findings: Finding[]): Fingerprint[] {
  const out = new Map<string, Fingerprint>();
  for (const f of findings) {
    for (const text of evidenceTexts(f)) {
      for (const m of text.matchAll(CPE_RE)) {
        const vp = `${m[1]}:${m[2]}`.toLowerCase();
        const product = PRODUCTS.find((p) => p.cpes.includes(vp));
        const version = m[3]?.toLowerCase();
        if (!product || !version) continue;
        const key = `${product.id}@${version}`;
        if (!out.has(key)) {
          out.set(key, {
            product,
            version,
            evidence: m[0],
            port: f.port,
            distroBuild: BACKPORT_MARKERS.test(text),
          });
        }
      }
      for (const product of PRODUCTS) {
        const m = text.match(product.pattern);
        const version = m?.[1];
        if (!version) continue;
        const key = `${product.id}@${version.toLowerCase()}`;
        const existing = out.get(key);
        const distroBuild = BACKPORT_MARKERS.test(text);
        if (existing) {
          existing.distroBuild ||= distroBuild;
          existing.port ??= f.port;
          continue;
        }
        out.set(key, {
          product,
          version: version.toLowerCase(),
          evidence: text.replace(/\s+/g, " ").trim().slice(0, 160),
          port: f.port,
          distroBuild,
        });
      }
    }
  }
  return [...out.values()];
}

/** Products seen without a version: reported so the user knows why no CVEs were matched. */
export function unversionedProducts(findings: Finding[], versioned: Fingerprint[]): string[] {
  const have = new Set(versioned.map((v) => v.product.id));
  const names = new Map<string, string>();
  const bare: [string, RegExp][] = [
    ["nginx", /\bnginx\b/i],
    ["apache-httpd", /\bapache\b(?!\/\d)/i],
    ["openssh", /\bopenssh\b/i],
    ["iis", /\bmicrosoft-iis\b/i],
    ["php", /\bphp\b/i],
    ["wordpress", /\bwordpress\b/i],
  ];
  for (const f of findings) {
    for (const text of evidenceTexts(f)) {
      for (const [id, re] of bare) {
        if (!have.has(id) && re.test(text)) {
          names.set(id, PRODUCTS.find((p) => p.id === id)?.name ?? id);
        }
      }
    }
  }
  return [...names.values()];
}
