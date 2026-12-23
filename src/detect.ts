import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { extractLeafCertPem, pkTlsSha3Hex, spkiFromCertificate, toBase64 } from "./bytes.js";

export type LinuxFamily = "debian" | "rhel" | "suse" | "arch" | "alpine" | "unknown";
export type WebServerKind = "nginx" | "apache2" | "httpd" | "caddy" | "haproxy";

export interface LinuxDistroInfo {
  id: string;
  idLike: string[];
  name: string;
  versionId: string;
  prettyName: string;
  family: LinuxFamily;
  packageManager: "apt" | "dnf" | "yum" | "zypper" | "pacman" | "apk" | "unknown";
  serviceManager: "systemd" | "openrc" | "sysvinit" | "unknown";
  systemdUnitDir: string;
}

export interface ServerTlsDirective {
  server: WebServerKind;
  configFile: string;
  line: number;
  certPath: string;
  keyPath?: string;
  serverNames: string[];
}

export interface DetectedWebServer {
  kind: WebServerKind;
  configDir: string;
  configDirExists: boolean;
  binaryFound: boolean;
  systemdUnitFound: boolean;
  directives: ServerTlsDirective[];
}

export interface DetectedCertificate {
  certPath: string;
  keyPath: string | null;
  subject: string;
  issuer: string;
  subjectAltNames: string[];
  serialNumber: string;
  validFrom: string;
  validTo: string;
  isExpired: boolean;
  isSelfSigned: boolean;
  isCa: boolean;
  keyType: string;
  pkTlsSha3_256: string;
  pkTlsSpkiBase64: string;
  servers: WebServerKind[];
  configSources: Array<{ server: WebServerKind; configFile: string; line: number }>;
  discoverySource: "server-config" | "letsencrypt" | "cert-root";
}

export interface DetectionReport {
  scannedRoot: string;
  scannedAt: string;
  os: LinuxDistroInfo;
  webServers: DetectedWebServer[];
  certificates: DetectedCertificate[];
  warnings: string[];
}

export interface DetectOptions {
  root?: string;
  extraCertRoots?: string[];
  includeCaCerts?: boolean;
}

const STANDARD_CERT_ROOTS = [
  "/etc/letsencrypt/live",
  "/etc/ssl/certs",
  "/etc/pki/tls/certs",
  "/etc/nginx/ssl",
  "/etc/apache2/ssl",
  "/etc/httpd/ssl",
  "/etc/caddy",
];

const SKIP_BUNDLE_NAMES = new Set([
  "ca-certificates.crt",
  "ca-bundle.crt",
  "ca-bundle.trust.crt",
  "tls-ca-bundle.pem",
]);

const CERT_EXTENSIONS = new Set([".pem", ".crt", ".cer", ".cert"]);

function resolveUnderRoot(rootDir: string, absPath: string): string {
  const cleanRoot = path.resolve(rootDir);
  if (cleanRoot === "/") return path.resolve(absPath);
  const stripped = absPath.replace(/^\/+/, "");
  return path.join(cleanRoot, stripped);
}

function toLogicalPath(rootDir: string, hostPath: string): string {
  const cleanRoot = path.resolve(rootDir);
  if (cleanRoot === "/") return path.resolve(hostPath);
  const rel = path.relative(cleanRoot, path.resolve(hostPath));
  if (rel.startsWith("..")) return path.resolve(hostPath);
  return "/" + rel.split(path.sep).join("/");
}

function parseOsRelease(content: string): Record<string, string> {
  const result: Record<string, string> = {};
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    result[key] = val;
  }
  return result;
}

export function detectLinuxOs(rootDir = "/"): LinuxDistroInfo {
  const osReleasePath = resolveUnderRoot(rootDir, "/etc/os-release");
  const fallbackOsReleasePath = resolveUnderRoot(rootDir, "/usr/lib/os-release");
  let fields: Record<string, string> = {};
  if (fs.existsSync(osReleasePath)) {
    fields = parseOsRelease(fs.readFileSync(osReleasePath, "utf8"));
  } else if (fs.existsSync(fallbackOsReleasePath)) {
    fields = parseOsRelease(fs.readFileSync(fallbackOsReleasePath, "utf8"));
  }

  const id = (fields.ID ?? "unknown").toLowerCase();
  const idLike = (fields.ID_LIKE ?? "")
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
  const tokens = new Set([id, ...idLike]);

  let family: LinuxFamily = "unknown";
  if (tokens.has("ubuntu") || tokens.has("debian")) {
    family = "debian";
  } else if (
    tokens.has("rhel") ||
    tokens.has("redhat") ||
    tokens.has("centos") ||
    tokens.has("fedora") ||
    tokens.has("rocky") ||
    tokens.has("almalinux") ||
    tokens.has("ol")
  ) {
    family = "rhel";
  } else if (tokens.has("suse") || tokens.has("opensuse") || tokens.has("sles")) {
    family = "suse";
  } else if (tokens.has("arch")) {
    family = "arch";
  } else if (tokens.has("alpine")) {
    family = "alpine";
  }

  let packageManager: LinuxDistroInfo["packageManager"] = "unknown";
  if (family === "debian") {
    packageManager = "apt";
  } else if (family === "rhel") {
    const hasDnf =
      fs.existsSync(resolveUnderRoot(rootDir, "/usr/bin/dnf")) ||
      fs.existsSync(resolveUnderRoot(rootDir, "/etc/dnf"));
    const hasYum =
      fs.existsSync(resolveUnderRoot(rootDir, "/usr/bin/yum")) ||
      fs.existsSync(resolveUnderRoot(rootDir, "/etc/yum.conf"));
    packageManager = hasDnf ? "dnf" : hasYum ? "yum" : "dnf";
  } else if (family === "suse") {
    packageManager = "zypper";
  } else if (family === "arch") {
    packageManager = "pacman";
  } else if (family === "alpine") {
    packageManager = "apk";
  }

  const hasSystemd =
    fs.existsSync(resolveUnderRoot(rootDir, "/run/systemd/system")) ||
    fs.existsSync(resolveUnderRoot(rootDir, "/etc/systemd/system")) ||
    fs.existsSync(resolveUnderRoot(rootDir, "/usr/lib/systemd/system")) ||
    fs.existsSync(resolveUnderRoot(rootDir, "/lib/systemd/system"));
  const hasOpenRc = fs.existsSync(resolveUnderRoot(rootDir, "/sbin/openrc"));
  const serviceManager: LinuxDistroInfo["serviceManager"] = hasSystemd
    ? "systemd"
    : hasOpenRc
      ? "openrc"
      : family === "debian" || family === "rhel"
        ? "systemd"
        : "unknown";

  return {
    id,
    idLike,
    name: fields.NAME ?? id,
    versionId: fields.VERSION_ID ?? "",
    prettyName: fields.PRETTY_NAME ?? fields.NAME ?? id,
    family,
    packageManager,
    serviceManager,
    systemdUnitDir: "/etc/systemd/system",
  };
}

function walkFiles(dir: string, maxDepth = 6): string[] {
  const results: string[] = [];
  if (!fs.existsSync(dir)) return results;

  const visit = (current: string, depth: number) => {
    if (depth > maxDepth) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        visit(full, depth + 1);
      } else if (entry.isFile() || entry.isSymbolicLink()) {
        try {
          const stat = fs.statSync(full);
          if (stat.isDirectory()) {
            if (depth + 1 <= maxDepth) visit(full, depth + 1);
          } else if (stat.isFile()) {
            results.push(full);
          }
        } catch {
          // Broken symlink or unreadable file
        }
      }
    }
  };

  visit(dir, 0);
  return results;
}

function unquote(val: string): string {
  const trimmed = val.trim().replace(/;$/, "").trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function parseNginxConfigs(rootDir: string, configDir: string): ServerTlsDirective[] {
  const hostDir = resolveUnderRoot(rootDir, configDir);
  const files = walkFiles(hostDir, 5);
  const directives: ServerTlsDirective[] = [];

  for (const file of files) {
    let content: string;
    try {
      content = fs.readFileSync(file, "utf8");
    } catch {
      continue;
    }
    const lines = content.split(/\r?\n/);
    const serverNames: string[] = [];
    let pendingCert: { certPath: string; line: number } | null = null;
    let pendingKey: string | undefined;

    const flush = () => {
      if (pendingCert) {
        directives.push({
          server: "nginx",
          configFile: toLogicalPath(rootDir, file),
          line: pendingCert.line,
          certPath: pendingCert.certPath,
          keyPath: pendingKey,
          serverNames: [...serverNames],
        });
        pendingCert = null;
        pendingKey = undefined;
      }
    };

    for (let i = 0; i < lines.length; i++) {
      const stripped = lines[i].replace(/#.*$/, "").trim();
      if (!stripped) continue;

      const snMatch = stripped.match(/^server_name\s+([^;]+);?/);
      if (snMatch) {
        const names = snMatch[1].trim().split(/\s+/).filter((n) => n && n !== "_");
        for (const n of names) {
          if (!serverNames.includes(n)) serverNames.push(n);
        }
      }

      const certMatch = stripped.match(/^ssl_certificate\s+([^;]+);?/);
      if (certMatch) {
        if (pendingCert) flush();
        const certPath = unquote(certMatch[1]);
        if (!certPath.startsWith("data:") && !certPath.startsWith("$")) {
          pendingCert = { certPath, line: i + 1 };
        }
      }

      const keyMatch = stripped.match(/^ssl_certificate_key\s+([^;]+);?/);
      if (keyMatch) {
        const keyPath = unquote(keyMatch[1]);
        if (!keyPath.startsWith("data:") && !keyPath.startsWith("$")) {
          pendingKey = keyPath;
          if (pendingCert) flush();
        }
      }

      if (stripped === "}") {
        flush();
      }
    }
    flush();
  }
  return directives;
}

function parseApacheConfigs(
  rootDir: string,
  configDir: string,
  kind: "apache2" | "httpd",
): ServerTlsDirective[] {
  const hostDir = resolveUnderRoot(rootDir, configDir);
  const files = walkFiles(hostDir, 5);
  const directives: ServerTlsDirective[] = [];

  for (const file of files) {
    let content: string;
    try {
      content = fs.readFileSync(file, "utf8");
    } catch {
      continue;
    }
    const lines = content.split(/\r?\n/);
    const serverNames: string[] = [];
    let pendingCert: { certPath: string; line: number } | null = null;
    let pendingKey: string | undefined;

    const flush = () => {
      if (pendingCert) {
        directives.push({
          server: kind,
          configFile: toLogicalPath(rootDir, file),
          line: pendingCert.line,
          certPath: pendingCert.certPath,
          keyPath: pendingKey,
          serverNames: [...serverNames],
        });
        pendingCert = null;
        pendingKey = undefined;
      }
    };

    for (let i = 0; i < lines.length; i++) {
      const stripped = lines[i].replace(/#.*$/, "").trim();
      if (!stripped) continue;

      const snMatch = stripped.match(/^(?:ServerName|ServerAlias)\s+(.+)$/i);
      if (snMatch) {
        for (const n of snMatch[1].trim().split(/\s+/)) {
          if (n && !serverNames.includes(n)) serverNames.push(n);
        }
      }

      const certMatch = stripped.match(/^SSLCertificateFile\s+(.+)$/i);
      if (certMatch) {
        if (pendingCert) flush();
        pendingCert = { certPath: unquote(certMatch[1]), line: i + 1 };
      }

      const keyMatch = stripped.match(/^SSLCertificateKeyFile\s+(.+)$/i);
      if (keyMatch) {
        pendingKey = unquote(keyMatch[1]);
        if (pendingCert) flush();
      }

      if (/^<\/VirtualHost>/i.test(stripped)) {
        flush();
      }
    }
    flush();
  }
  return directives;
}

function parseCaddyConfigs(rootDir: string, configDir: string): ServerTlsDirective[] {
  const hostDir = resolveUnderRoot(rootDir, configDir);
  const files = walkFiles(hostDir, 4);
  const directives: ServerTlsDirective[] = [];

  for (const file of files) {
    let content: string;
    try {
      content = fs.readFileSync(file, "utf8");
    } catch {
      continue;
    }
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const stripped = lines[i].replace(/#.*$/, "").trim();
      const match = stripped.match(/^tls\s+(\/\S+)\s+(\/\S+)/);
      if (match) {
        directives.push({
          server: "caddy",
          configFile: toLogicalPath(rootDir, file),
          line: i + 1,
          certPath: unquote(match[1]),
          keyPath: unquote(match[2]),
          serverNames: [],
        });
      }
    }
  }
  return directives;
}

function parseHaproxyConfigs(rootDir: string, configDir: string): ServerTlsDirective[] {
  const hostDir = resolveUnderRoot(rootDir, configDir);
  const files = walkFiles(hostDir, 4);
  const directives: ServerTlsDirective[] = [];

  for (const file of files) {
    let content: string;
    try {
      content = fs.readFileSync(file, "utf8");
    } catch {
      continue;
    }
    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const stripped = lines[i].replace(/#.*$/, "").trim();
      if (!/^bind\s+/i.test(stripped)) continue;
      const crtRegex = /\bcrt\s+([^\s]+)/gi;
      let m: RegExpExecArray | null;
      while ((m = crtRegex.exec(stripped)) !== null) {
        directives.push({
          server: "haproxy",
          configFile: toLogicalPath(rootDir, file),
          line: i + 1,
          certPath: unquote(m[1]),
          keyPath: unquote(m[1]),
          serverNames: [],
        });
      }
    }
  }
  return directives;
}

function detectWebServers(rootDir: string): DetectedWebServer[] {
  const specs: Array<{
    kind: WebServerKind;
    configDir: string;
    binaries: string[];
    units: string[];
    parse: (root: string, dir: string) => ServerTlsDirective[];
  }> = [
    {
      kind: "nginx",
      configDir: "/etc/nginx",
      binaries: ["/usr/sbin/nginx", "/usr/bin/nginx", "/sbin/nginx"],
      units: ["/etc/systemd/system/nginx.service", "/usr/lib/systemd/system/nginx.service", "/lib/systemd/system/nginx.service"],
      parse: parseNginxConfigs,
    },
    {
      kind: "apache2",
      configDir: "/etc/apache2",
      binaries: ["/usr/sbin/apache2", "/usr/bin/apache2"],
      units: ["/etc/systemd/system/apache2.service", "/usr/lib/systemd/system/apache2.service", "/lib/systemd/system/apache2.service"],
      parse: (r, d) => parseApacheConfigs(r, d, "apache2"),
    },
    {
      kind: "httpd",
      configDir: "/etc/httpd",
      binaries: ["/usr/sbin/httpd", "/usr/bin/httpd"],
      units: ["/etc/systemd/system/httpd.service", "/usr/lib/systemd/system/httpd.service", "/lib/systemd/system/httpd.service"],
      parse: (r, d) => parseApacheConfigs(r, d, "httpd"),
    },
    {
      kind: "caddy",
      configDir: "/etc/caddy",
      binaries: ["/usr/bin/caddy", "/usr/local/bin/caddy"],
      units: ["/etc/systemd/system/caddy.service", "/usr/lib/systemd/system/caddy.service", "/lib/systemd/system/caddy.service"],
      parse: parseCaddyConfigs,
    },
    {
      kind: "haproxy",
      configDir: "/etc/haproxy",
      binaries: ["/usr/sbin/haproxy", "/usr/bin/haproxy"],
      units: ["/etc/systemd/system/haproxy.service", "/usr/lib/systemd/system/haproxy.service", "/lib/systemd/system/haproxy.service"],
      parse: parseHaproxyConfigs,
    },
  ];

  const out: DetectedWebServer[] = [];
  for (const spec of specs) {
    const configDirExists = fs.existsSync(resolveUnderRoot(rootDir, spec.configDir));
    const binaryFound = spec.binaries.some((b) => fs.existsSync(resolveUnderRoot(rootDir, b)));
    const systemdUnitFound = spec.units.some((u) => fs.existsSync(resolveUnderRoot(rootDir, u)));
    const directives = configDirExists ? spec.parse(rootDir, spec.configDir) : [];

    if (configDirExists || binaryFound || systemdUnitFound || directives.length > 0) {
      out.push({
        kind: spec.kind,
        configDir: spec.configDir,
        configDirExists,
        binaryFound,
        systemdUnitFound,
        directives,
      });
    }
  }
  return out;
}

function parseSanList(sanStr: string | undefined): string[] {
  if (!sanStr) return [];
  return sanStr
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function guessKeyPath(rootDir: string, logicalCertPath: string): string | null {
  const dir = path.posix.dirname(logicalCertPath);
  const base = path.posix.basename(logicalCertPath);
  const stem = base.replace(/\.(pem|crt|cer|cert)$/i, "");

  const candidates = [
    path.posix.join(dir, "privkey.pem"),
    path.posix.join(dir, stem + ".key"),
    path.posix.join(dir, stem + "-key.pem"),
    path.posix.join(dir, "server.key"),
    logicalCertPath.replace(/\/certs\//, "/private/").replace(/\.(pem|crt|cer|cert)$/i, ".key"),
  ];

  for (const cand of candidates) {
    if (cand === logicalCertPath) continue;
    const hostCand = resolveUnderRoot(rootDir, cand);
    if (fs.existsSync(hostCand)) {
      return cand;
    }
  }

  try {
    const content = fs.readFileSync(resolveUnderRoot(rootDir, logicalCertPath), "utf8");
    if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(content)) {
      return logicalCertPath;
    }
  } catch {
    // ignore
  }
  return null;
}

function inspectCertificateFile(
  rootDir: string,
  logicalCertPath: string,
  discoverySource: DetectedCertificate["discoverySource"],
  configuredKeyPath?: string,
  includeCaCerts = false,
): DetectedCertificate | null {
  const hostPath = resolveUnderRoot(rootDir, logicalCertPath);
  if (!fs.existsSync(hostPath)) return null;

  let stat: fs.Stats;
  try {
    stat = fs.statSync(hostPath);
    if (!stat.isFile() || (discoverySource === "cert-root" && stat.size > 256 * 1024)) {
      return null;
    }
  } catch {
    return null;
  }

  let content: string;
  try {
    content = fs.readFileSync(hostPath, "utf8");
  } catch {
    return null;
  }

  const leafPem = extractLeafCertPem(content);
  if (!leafPem) return null;

  let x509: crypto.X509Certificate;
  try {
    x509 = new crypto.X509Certificate(leafPem);
  } catch {
    return null;
  }

  const sans = parseSanList(x509.subjectAltName);
  const keyPath = configuredKeyPath ?? guessKeyPath(rootDir, logicalCertPath);
  const hasHostSan = sans.some((s) => s.startsWith("DNS:") || s.startsWith("IP Address:"));
  if (x509.ca && discoverySource === "cert-root" && !includeCaCerts && !hasHostSan && !keyPath) {
    return null;
  }

  const pkTls = spkiFromCertificate(leafPem);
  const pkHash = pkTlsSha3Hex(pkTls);
  const validToMs = Date.parse(x509.validTo);
  const isExpired = Number.isFinite(validToMs) ? validToMs < Date.now() : false;
  const isSelfSigned = x509.subject === x509.issuer;

  return {
    certPath: logicalCertPath,
    keyPath,
    subject: x509.subject,
    issuer: x509.issuer,
    subjectAltNames: sans,
    serialNumber: x509.serialNumber,
    validFrom: x509.validFrom,
    validTo: x509.validTo,
    isExpired,
    isSelfSigned,
    isCa: x509.ca,
    keyType: x509.publicKey.asymmetricKeyType ?? "unknown",
    pkTlsSha3_256: pkHash,
    pkTlsSpkiBase64: toBase64(pkTls),
    servers: [],
    configSources: [],
    discoverySource,
  };
}

/**
 * Auto-detect Linux OS distribution, installed/configured web servers, and all active X.509 TLS certificates.
 * Strictly read-only: never modifies or negates any existing TLS certificate or server configuration.
 */
export function detectEnvironment(options: DetectOptions = {}): DetectionReport {
  const scannedRoot = path.resolve(options.root ?? "/");
  const warnings: string[] = [];
  const os = detectLinuxOs(scannedRoot);
  const webServers = detectWebServers(scannedRoot);
  const byCertPath = new Map<string, DetectedCertificate>();

  for (const ws of webServers) {
    for (const dir of ws.directives) {
      const existing = byCertPath.get(dir.certPath);
      if (existing) {
        if (!existing.servers.includes(dir.server)) existing.servers.push(dir.server);
        existing.configSources.push({
          server: dir.server,
          configFile: dir.configFile,
          line: dir.line,
        });
        if (!existing.keyPath && dir.keyPath) existing.keyPath = dir.keyPath;
        continue;
      }

      const cert = inspectCertificateFile(
        scannedRoot,
        dir.certPath,
        "server-config",
        dir.keyPath,
        true,
      );
      if (!cert) {
        warnings.push(
          "Referenced certificate not readable or invalid X.509: " +
            dir.certPath +
            " (" +
            dir.server +
            " " +
            dir.configFile +
            ":" +
            dir.line +
            ")",
        );
        continue;
      }
      cert.servers.push(dir.server);
      cert.configSources.push({
        server: dir.server,
        configFile: dir.configFile,
        line: dir.line,
      });
      byCertPath.set(dir.certPath, cert);
    }
  }

  const certRoots = [...STANDARD_CERT_ROOTS, ...(options.extraCertRoots ?? [])];
  for (const logicalRoot of certRoots) {
    const hostDir = resolveUnderRoot(scannedRoot, logicalRoot);
    if (!fs.existsSync(hostDir)) continue;
    const files = walkFiles(hostDir, 5);
    const isLetsEncrypt = logicalRoot.includes("letsencrypt");

    for (const hostFile of files) {
      const base = path.basename(hostFile);
      const ext = path.extname(base).toLowerCase();
      if (SKIP_BUNDLE_NAMES.has(base)) continue;
      if (!CERT_EXTENSIONS.has(ext)) continue;
      if (isLetsEncrypt && (base === "chain.pem" || base === "privkey.pem")) continue;

      const logicalPath = toLogicalPath(scannedRoot, hostFile);
      if (byCertPath.has(logicalPath)) continue;

      const cert = inspectCertificateFile(
        scannedRoot,
        logicalPath,
        isLetsEncrypt ? "letsencrypt" : "cert-root",
        undefined,
        options.includeCaCerts ?? false,
      );
      if (!cert) continue;

      const sameDirDup = Array.from(byCertPath.values()).find(
        (c) =>
          c.pkTlsSha3_256 === cert.pkTlsSha3_256 &&
          path.posix.dirname(c.certPath) === path.posix.dirname(cert.certPath),
      );
      if (sameDirDup) {
        if (
          sameDirDup.discoverySource !== "server-config" &&
          path.posix.basename(cert.certPath) === "fullchain.pem"
        ) {
          byCertPath.delete(sameDirDup.certPath);
          byCertPath.set(cert.certPath, cert);
        }
        continue;
      }

      byCertPath.set(logicalPath, cert);
    }
  }

  return {
    scannedRoot,
    scannedAt: new Date().toISOString(),
    os,
    webServers,
    certificates: Array.from(byCertPath.values()),
    warnings,
  };
}
