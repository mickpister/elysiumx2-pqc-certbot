import cryptoModule from "node:crypto";
/**
 * ElysiumX2 PQC Certbot - cross-distro Linux TLS leaf certificate auto-detection
 * and zero-certificate ECDSA P-384 leaf bootstrapping.
 *
 *  - detectLinuxDistro()            : classify the Linux flavour from /etc/os-release
 *  - detectExistingLeafCerts()      : scan every common distro certificate location + web server configs
 *  - generateStandaloneP384LeafCert(): create a real ECDSA P-384 + SHA-384 self-signed TLS 1.3 leaf
 *  - planFreePublicP384Issuance()   : plan the built-in native free public-CA issuance (Let's Encrypt, HTTP-01)
 *  - issueFreePublicP384Cert()      : run the built-in native issuer (no external certbot package needed)
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { extractLeafCertPem, pkTlsSha3Hex, spkiFromCertificate } from "./bytes.js";
import {
  DEFAULT_PUBLIC_CERT_DIR,
  checkLeafCertRenewal,
  detectWebrootForDomain,
  issueNativeLetsEncryptP384,
  prepareLeafKeyP384,
  type TaprootMergeIssueOptions,
} from "./letsencrypt-native.js";
import { loadOrCreateServerKeyring, readExistingKeyringSuite, type KemSuite } from "./crypto.js";
import {
  p384UncompressedFromCertificate,
  writeTaprootMergeMetadata,
  type TaprootMergeBindingInput,
  type TaprootMergeMetadata,
} from "./taproot-merge.js";

export type { TaprootMergeIssueOptions } from "./letsencrypt-native.js";

/**
 * Build Taproot-merge issuance options from simple binding fields. PQC public key hashes default to the
 * SHA-256 of the server keyring public keys in stateDir (created if missing, exactly as the wrapper does).
 */
export function buildTaprootMergeIssueOptions(input: {
  domain: string;
  ipv4?: string | null;
  ipv6?: string | null;
  port?: number | string;
  stateDir: string;
  kemSuite?: KemSuite;
  pqcMldsa65PubSha256?: string;
  pqcMlkem768PubSha256?: string;
  mergedPrivateKeyPem?: string;
  basePublicKeyQ0Hex?: string;
  metadataDirs?: string[];
}): TaprootMergeIssueOptions {
  let mldsa = input.pqcMldsa65PubSha256;
  let mlkem = input.pqcMlkem768PubSha256;
  if (!mldsa || !mlkem) {
    const effectiveSuite: KemSuite =
      input.kemSuite ?? readExistingKeyringSuite(input.stateDir) ?? "ML-KEM-1024";
    const { keyring } = loadOrCreateServerKeyring(input.stateDir, effectiveSuite);
    mldsa = mldsa || cryptoModule.createHash("sha256").update(keyring.mlDsaPublic).digest("hex");
    mlkem = mlkem || cryptoModule.createHash("sha256").update(keyring.mlKemPublic).digest("hex");
  }
  const binding: TaprootMergeBindingInput = {
    domain: input.domain,
    ipv4: input.ipv4 ?? "",
    ipv6: input.ipv6 ?? "",
    port: input.port ?? 443,
    pqcMldsa65PubSha256: mldsa,
    pqcMlkem768PubSha256: mlkem,
  };
  return {
    binding,
    mergedPrivateKeyPem: input.mergedPrivateKeyPem,
    basePublicKeyQ0Hex: input.basePublicKeyQ0Hex,
    metadataDirs: input.metadataDirs ?? [input.stateDir],
  };
}

export type LeafDistroFamily = "debian-ubuntu" | "rhel-fedora" | "suse" | "arch" | "alpine" | "other";
export type LeafPackageManager = "apt" | "dnf" | "yum" | "zypper" | "pacman" | "apk" | "unknown";
export type FreeCaClient = "certbot" | "lego" | "caddy";
export type FreePublicClient = FreeCaClient | "native";

export interface LeafDistroInfo {
  id: string;
  family: LeafDistroFamily;
  prettyName: string;
  packageManager: LeafPackageManager;
  tlsCertDirs: string[];
  webServerConfigDirs: string[];
}

export const MAX_LEAF_VALID_DAYS = 730;
export const DEFAULT_LEAF_VALID_DAYS = 365;
export const ELYSIUMX2_TLS_DIR = "/etc/elysiumx2-pqc/tls";

const COMMON_CERT_DIRS = [
  "/etc/letsencrypt/live",
  "/etc/nginx/ssl",
  "/etc/apache2/ssl",
  "/etc/httpd/ssl",
  "/var/lib/caddy/.local/share/caddy/certificates",
  "/root/.local/share/caddy/certificates",
  ELYSIUMX2_TLS_DIR,
  "/etc/elysiumx2-pqc/certs",
];
const COMMON_WEB_DIRS = ["/etc/nginx", "/etc/apache2", "/etc/httpd", "/etc/caddy", "/usr/local/etc/caddy"];

function familyDirs(family: LeafDistroFamily): { certs: string[]; web: string[] } {
  switch (family) {
    case "debian-ubuntu":
      return { certs: ["/etc/ssl/certs", "/etc/ssl/private", ...COMMON_CERT_DIRS], web: COMMON_WEB_DIRS };
    case "rhel-fedora":
      return { certs: ["/etc/pki/tls/certs", "/etc/pki/tls/private", ...COMMON_CERT_DIRS], web: COMMON_WEB_DIRS };
    case "suse":
      return { certs: ["/etc/ssl/certs", "/etc/ssl/private", ...COMMON_CERT_DIRS], web: COMMON_WEB_DIRS };
    case "arch":
      return { certs: ["/etc/ssl/certs", "/etc/ssl/private", "/etc/httpd/conf", ...COMMON_CERT_DIRS], web: COMMON_WEB_DIRS };
    case "alpine":
      return { certs: ["/etc/ssl/certs", "/etc/ssl/private", ...COMMON_CERT_DIRS], web: COMMON_WEB_DIRS };
    default:
      return {
        certs: ["/etc/ssl/certs", "/etc/ssl/private", "/etc/pki/tls/certs", "/etc/pki/tls/private", ...COMMON_CERT_DIRS],
        web: COMMON_WEB_DIRS,
      };
  }
}

function parseOsRelease(content: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const raw of content.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq === -1) continue;
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) val = val.slice(1, -1);
    out[line.slice(0, eq).trim()] = val;
  }
  return out;
}

const outsideRootHostPaths = new Set<string>();

function underRoot(rootDir: string, absPath: string): string {
  const clean = path.resolve(rootDir);
  if (clean === "/") return path.resolve(absPath);
  // Files discovered in extra absolute directories outside the scanned root are read as-is.
  if (outsideRootHostPaths.has(absPath)) return absPath;
  return path.join(clean, absPath.replace(/^\/+/, ""));
}

function logical(rootDir: string, hostPath: string): string {
  const clean = path.resolve(rootDir);
  if (clean === "/") return path.resolve(hostPath);
  const rel = path.relative(clean, path.resolve(hostPath));
  if (rel.startsWith("..")) return path.resolve(hostPath);
  return "/" + rel.split(path.sep).join("/");
}

function readOsRelease(rootDir: string): string {
  for (const p of ["/etc/os-release", "/usr/lib/os-release"]) {
    const full = underRoot(rootDir, p);
    try {
      if (fs.existsSync(full)) return fs.readFileSync(full, "utf8");
    } catch {
      // unreadable
    }
  }
  return "";
}

/**
 * Classify the Linux distribution from /etc/os-release content (or the live host when omitted).
 * Accepts an optional root directory through the second argument for tests / chroots.
 */
export function detectLinuxDistro(osReleaseContent?: string, rootDir = "/"): LeafDistroInfo {
  const content = osReleaseContent ?? readOsRelease(rootDir);
  const f = parseOsRelease(content);
  const id = (f.ID ?? "unknown").toLowerCase();
  const idLike = (f.ID_LIKE ?? "").toLowerCase().split(/\s+/).filter(Boolean);
  const tokens = new Set([id, ...idLike]);
  const has = (...names: string[]) => names.some((n) => tokens.has(n));

  let family: LeafDistroFamily = "other";
  if (has("ubuntu", "debian", "linuxmint", "pop", "raspbian", "kali")) family = "debian-ubuntu";
  else if (has("rhel", "redhat", "centos", "fedora", "rocky", "almalinux", "ol", "oracle", "amzn", "scientific", "eurolinux"))
    family = "rhel-fedora";
  else if (has("suse", "opensuse", "opensuse-leap", "opensuse-tumbleweed", "sles", "sled")) family = "suse";
  else if (has("arch", "archlinux", "manjaro", "endeavouros")) family = "arch";
  else if (has("alpine", "postmarketos")) family = "alpine";

  let packageManager: LeafPackageManager = "unknown";
  if (family === "debian-ubuntu") packageManager = "apt";
  else if (family === "rhel-fedora") {
    const hasDnf =
      fs.existsSync(underRoot(rootDir, "/usr/bin/dnf")) || fs.existsSync(underRoot(rootDir, "/etc/dnf"));
    const hasYum =
      fs.existsSync(underRoot(rootDir, "/usr/bin/yum")) || fs.existsSync(underRoot(rootDir, "/etc/yum.conf"));
    // RHEL/CentOS 7 ships yum only; everything newer prefers dnf.
    packageManager = hasDnf ? "dnf" : hasYum ? "yum" : "dnf";
    if (osReleaseContent !== undefined && !hasDnf && !hasYum) {
      const v = Number.parseInt(f.VERSION_ID ?? "", 10);
      if ((id === "centos" || id === "rhel" || id === "ol") && v === 7) packageManager = "yum";
    }
  } else if (family === "suse") packageManager = "zypper";
  else if (family === "arch") packageManager = "pacman";
  else if (family === "alpine") packageManager = "apk";

  const dirs = familyDirs(family);
  return {
    id,
    family,
    prettyName: f.PRETTY_NAME ?? f.NAME ?? id,
    packageManager,
    tlsCertDirs: dirs.certs,
    webServerConfigDirs: dirs.web,
  };
}

// ---------------------------------------------------------------- certificate inspection

export interface LeafCertEntry {
  certPath: string;
  keyPath?: string;
  source: string;
  subject?: string;
  expiresAt?: string;
  sans?: string[];
  isExpired?: boolean;
  isSelfSigned?: boolean;
  keyType?: string;
}

export interface DetectLeafOptions {
  /** Root directory to scan (default "/"). */
  root?: string;
  /** Optional /etc/os-release override. */
  osReleaseContent?: string;
  /** Extra directories to scan. */
  extraCertDirs?: string[];
  /** Include certificates that do not name the domain (default false). */
  includeUnmatched?: boolean;
  /** Include expired certificates as found (default true - an expired cert can still be wrapped/renewed). */
  includeExpired?: boolean;
}

export interface LeafDetectionResult {
  found: boolean;
  certs: LeafCertEntry[];
  distro: LeafDistroInfo;
  scannedDirs: string[];
  parsedConfigs: string[];
}

interface CertInfo {
  subject: string;
  issuer: string;
  sans: string[];
  expiresAt: string;
  isExpired: boolean;
  isSelfSigned: boolean;
  isCa: boolean;
  keyType: string;
}

function inspectCert(hostPath: string): CertInfo | null {
  let pem: string;
  try {
    const raw = fs.readFileSync(hostPath);
    const text = raw.toString("latin1");
    if (!text.includes("-----BEGIN CERTIFICATE-----")) {
      // Maybe DER
      pem = "-----BEGIN CERTIFICATE-----\n" + raw.toString("base64").replace(/(.{64})/g, "$1\n") + "\n-----END CERTIFICATE-----\n";
    } else {
      pem = extractLeafCertPem(raw.toString("utf8")) ?? "";
    }
    if (!pem) return null;
  } catch {
    return null;
  }
  try {
    const x = new cryptoModule.X509Certificate(pem);
    const sans: string[] = [];
    if (x.subjectAltName) {
      for (const part of x.subjectAltName.split(/,\s*/)) {
        const m = part.match(/^(DNS|IP Address):(.+)$/);
        if (m) sans.push(m[2].trim().replace(/^\[|\]$/g, ""));
      }
    }
    const cn = x.subject.match(/CN\s*=\s*([^,\n/]+)/)?.[1]?.trim();
    if (cn && !sans.includes(cn)) sans.push(cn);
    const notAfter = new Date(x.validTo);
    const pub = x.publicKey;
    let keyType = pub.asymmetricKeyType ?? "unknown";
    if (keyType === "ec") {
      const curve = (pub.asymmetricKeyDetails as { namedCurve?: string } | undefined)?.namedCurve ?? "";
      keyType = curve === "secp384r1" ? "ECDSA-P384" : curve === "prime256v1" ? "ECDSA-P256" : "EC-" + curve;
    } else if (keyType === "rsa") {
      keyType = "RSA-" + String((pub.asymmetricKeyDetails as { modulusLength?: number } | undefined)?.modulusLength ?? "");
    }
    const isCa = /CA:TRUE/i.test(
      (() => {
        try {
          return execFileSync("openssl", ["x509", "-in", hostPath, "-noout", "-ext", "basicConstraints"], {
            encoding: "utf8",
            stdio: ["ignore", "pipe", "ignore"],
          });
        } catch {
          return "";
        }
      })(),
    );
    return {
      subject: x.subject.replace(/\n/g, ", "),
      issuer: x.issuer.replace(/\n/g, ", "),
      sans,
      expiresAt: notAfter.toISOString(),
      isExpired: notAfter.getTime() < Date.now(),
      isSelfSigned: x.subject === x.issuer && x.verify(x.publicKey),
      isCa,
      keyType,
    };
  } catch {
    return null;
  }
}

// Lazy import to keep top-level imports tidy.

const SKIP_NAMES = new Set(["ca-certificates.crt", "ca-bundle.crt", "ca-bundle.trust.crt", "tls-ca-bundle.pem"]);
const CERT_EXT = new Set([".pem", ".crt", ".cer", ".cert"]);

function walk(dir: string, maxDepth = 6): string[] {
  const out: string[] = [];
  const visit = (cur: string, depth: number) => {
    if (depth > maxDepth) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(cur, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const full = path.join(cur, e.name);
      try {
        const st = fs.statSync(full);
        if (st.isDirectory()) visit(full, depth + 1);
        else if (st.isFile()) out.push(full);
      } catch {
        // broken symlink
      }
    }
  };
  if (fs.existsSync(dir)) visit(dir, 0);
  return out;
}

function findKeyFor(rootDir: string, certLogical: string): string | undefined {
  const dir = path.posix.dirname(certLogical);
  const base = path.posix.basename(certLogical);
  const stem = base.replace(/\.(pem|crt|cer|cert)$/i, "");
  const candidates = [
    path.posix.join(dir, "privkey.pem"),
    path.posix.join(dir, stem + ".key"),
    path.posix.join(dir, stem + ".key.pem"),
    path.posix.join(dir, "privkey.key"),
    path.posix.join(dir, base + ".key"),
  ];
  if (stem === "fullchain" || stem === "cert") candidates.unshift(path.posix.join(dir, "privkey.pem"));
  // Debian /etc/ssl/certs -> /etc/ssl/private ; RHEL /etc/pki/tls/certs -> /etc/pki/tls/private
  for (const [from, to] of [
    ["/etc/ssl/certs", "/etc/ssl/private"],
    ["/etc/pki/tls/certs", "/etc/pki/tls/private"],
  ]) {
    if (dir === from || dir.startsWith(from + "/")) {
      const rel = dir.slice(from.length);
      candidates.push(path.posix.join(to + rel, stem + ".key"));
      candidates.push(path.posix.join(to + rel, stem + ".pem"));
    }
  }
  for (const c of candidates) {
    try {
      if (fs.existsSync(c) && fs.statSync(c).isFile() && outsideRootHostPaths.has(certLogical)) return c;
      if (fs.existsSync(underRoot(rootDir, c)) && fs.statSync(underRoot(rootDir, c)).isFile()) return c;
    } catch {
      // missing
    }
  }
  return undefined;
}

function sanMatchesDomain(sans: string[], domain: string): boolean {
  const d = domain.toLowerCase();
  for (const s of sans) {
    const n = s.toLowerCase();
    if (n === d) return true;
    if (n.startsWith("*.")) {
      const suffix = n.slice(1); // ".example.com"
      if (d.endsWith(suffix) && !d.slice(0, d.length - suffix.length).includes(".")) return true;
    }
  }
  return false;
}

interface ConfigRef {
  certPath: string;
  keyPath?: string;
  serverNames: string[];
  source: string;
}

function parseWebConfigs(rootDir: string, configDirs: string[]): { refs: ConfigRef[]; parsed: string[] } {
  const refs: ConfigRef[] = [];
  const parsed: string[] = [];
  for (const dir of configDirs) {
    for (const file of walk(underRoot(rootDir, dir), 5)) {
      let content: string;
      try {
        const st = fs.statSync(file);
        if (st.size > 2 * 1024 * 1024) continue;
        content = fs.readFileSync(file, "utf8");
      } catch {
        continue;
      }
      if (!/ssl_certificate\s|SSLCertificateFile\s/i.test(content)) continue;
      const logicalFile = logical(rootDir, file);
      parsed.push(logicalFile);
      const isApache = /SSLCertificateFile\s/i.test(content);
      let names: string[] = [];
      let cert: { p: string; ref: ConfigRef } | null = null;
      const flush = () => {
        if (cert) {
          cert.ref.serverNames = [...names];
          refs.push(cert.ref);
          cert = null;
        }
      };
      for (const rawLine of content.split(/\r?\n/)) {
        const line = rawLine.replace(/#.*$/, "").trim();
        if (!line) continue;
        const sn = line.match(/^(?:server_name|ServerName|ServerAlias)\s+([^;]+);?/i);
        if (sn) for (const n of sn[1].trim().split(/\s+/)) if (n && n !== "_" && !names.includes(n.toLowerCase())) names.push(n.toLowerCase());
        const c = line.match(/^(?:ssl_certificate|SSLCertificateFile)\s+("?)([^";]+)\1\s*;?/i);
        if (c && !/^ssl_certificate_key/i.test(line)) {
          flush();
          const p = c[2].trim();
          if (!p.startsWith("data:") && !p.startsWith("$")) {
            cert = { p, ref: { certPath: p, source: (isApache ? "apache-config:" : "nginx-config:") + logicalFile, serverNames: [] } };
          }
          continue;
        }
        const k = line.match(/^(?:ssl_certificate_key|SSLCertificateKeyFile)\s+("?)([^";]+)\1\s*;?/i);
        if (k && cert) {
          cert.ref.keyPath = k[2].trim();
        }
        if (line === "}" || /^<\/VirtualHost>/i.test(line)) {
          flush();
          if (!isApache || /^<\/VirtualHost>/i.test(line)) names = [];
        }
        if (/^<VirtualHost/i.test(line)) names = [];
      }
      flush();
    }
  }
  return { refs, parsed };
}

/**
 * Robustly scan all common Linux certificate locations (Debian/Ubuntu, RHEL/Rocky/Alma/Fedora/CentOS,
 * SUSE, Arch, Alpine) plus Nginx / Apache / httpd config directives for a TLS leaf certificate
 * belonging to the given domain.
 */
export function detectExistingLeafCerts(domain: string, options: DetectLeafOptions = {}): LeafDetectionResult {
  const rootDir = options.root ?? "/";
  const distro = detectLinuxDistro(options.osReleaseContent, rootDir);
  const d = domain.trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
  const dirs = Array.from(new Set([...distro.tlsCertDirs, ...COMMON_CERT_DIRS]));
  // Extra dirs may be absolute host paths (e.g. a custom --state-dir) and are scanned as given.
  const extraHostDirs = (options.extraCertDirs ?? []).map((d) => path.resolve(d));
  const found = new Map<string, LeafCertEntry>();
  const scannedDirs: string[] = [];

  const consider = (certLogical: string, source: string, keyHint?: string, names?: string[]) => {
    if (found.has(certLogical)) return;
    const base = path.posix.basename(certLogical);
    if (SKIP_NAMES.has(base) || base === "chain.pem" || base === "privkey.pem") return;
    const hostPath = underRoot(rootDir, certLogical);
    if (!fs.existsSync(hostPath)) return;
    const info = inspectCert(hostPath);
    if (!info) return;
    if (info.isCa && !info.isSelfSigned) return; // skip pure CA certs
    const namesAll = [...info.sans, ...(names ?? [])];
    const pathHint = certLogical.toLowerCase().includes("/" + d + "/") || base.toLowerCase().startsWith(d + ".");
    const matches = !d || sanMatchesDomain(namesAll, d) || (pathHint && info.sans.length === 0);
    if (!matches && !options.includeUnmatched) return;
    if (info.isExpired && options.includeExpired === false) return;
    const keyPath = keyHint && fs.existsSync(underRoot(rootDir, keyHint)) ? keyHint : findKeyFor(rootDir, certLogical);
    found.set(certLogical, {
      certPath: certLogical,
      ...(keyPath ? { keyPath } : {}),
      source,
      subject: info.subject,
      expiresAt: info.expiresAt,
      sans: info.sans,
      isExpired: info.isExpired,
      isSelfSigned: info.isSelfSigned,
      keyType: info.keyType,
    });
  };

  // 1. Let's Encrypt style per-domain live dir first (highest priority)
  if (d) {
    const le = "/etc/letsencrypt/live/" + d + "/fullchain.pem";
    consider(le, "letsencrypt", "/etc/letsencrypt/live/" + d + "/privkey.pem");
    consider(ELYSIUMX2_TLS_DIR + "/" + d + "/fullchain.pem", "elysiumx2-bootstrap", ELYSIUMX2_TLS_DIR + "/" + d + "/privkey.pem");
  }

  // 2. Web server configuration directives
  const cfg = parseWebConfigs(rootDir, distro.webServerConfigDirs);
  for (const ref of cfg.refs) consider(ref.certPath, ref.source, ref.keyPath, ref.serverNames);

  // 3. Directory scans
  for (const dir of [...dirs, ...extraHostDirs]) {
    const hostDir = extraHostDirs.includes(dir) && !dirs.includes(dir) ? dir : underRoot(rootDir, dir);
    if (!fs.existsSync(hostDir)) continue;
    scannedDirs.push(dir);
    for (const file of walk(hostDir, 6)) {
      const ext = path.extname(file).toLowerCase();
      if (!CERT_EXT.has(ext)) continue;
      const lp = logical(rootDir, file);
      if (path.resolve(lp) === path.resolve(file) && !file.startsWith(path.resolve(rootDir) + path.sep)) {
        outsideRootHostPaths.add(lp);
      }
      let source = "cert-dir:" + dir;
      if (lp.startsWith("/etc/letsencrypt/")) source = "letsencrypt";
      else if (lp.includes("/caddy/certificates/")) source = "caddy";
      else if (lp.startsWith(ELYSIUMX2_TLS_DIR + "/")) source = "elysiumx2-bootstrap";
      consider(lp, source);
    }
  }

  // De-duplicate Let's Encrypt cert.pem when fullchain.pem exists in the same dir
  for (const key of Array.from(found.keys())) {
    if (path.posix.basename(key) === "cert.pem" && found.has(path.posix.join(path.posix.dirname(key), "fullchain.pem"))) {
      found.delete(key);
    }
  }

  const certs = Array.from(found.values()).sort((a, b) => Number(Boolean(a.isExpired)) - Number(Boolean(b.isExpired)));
  return { found: certs.length > 0, certs, distro, scannedDirs, parsedConfigs: cfg.parsed };
}

// ---------------------------------------------------------------- standalone P-384 generation

export interface StandaloneP384Options {
  domain: string;
  allowedHosts?: string[];
  boundIpv4?: string[];
  boundIpv6?: string[];
  outDir: string;
  validDays?: number;
  /** Optional Taproot-style single-key merge: the self-signed leaf is signed over Q_merged. */
  taprootMerge?: TaprootMergeIssueOptions;
  /** Optional pre-merged ECDSA P-384 private key PEM (alternative to taprootMerge generation). */
  mergedPrivateKeyPem?: string;
}

export interface StandaloneP384Result {
  certPath: string;
  keyPath: string;
  pkTlsSha3Hex: string;
  algorithm: "ECDSA-P384";
  selfSigned: true;
  validDays: number;
  sans: string[];
  expiresAt: string;
  taprootMerge?: TaprootMergeMetadata;
  taprootMergePath?: string;
}

function isIpv4(s: string): boolean {
  const m = s.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  return Boolean(m && m.slice(1).every((o) => Number(o) <= 255));
}
function isIpv6(s: string): boolean {
  return /^[0-9a-f:]+$/i.test(s) && s.includes(":") && !s.includes("/");
}
function isHostName(s: string): boolean {
  return /^(\*\.)?(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/i.test(s);
}

export function normalizeLeafValidDays(validDays?: number): number {
  if (validDays === undefined || !Number.isFinite(validDays)) return DEFAULT_LEAF_VALID_DAYS;
  return Math.min(MAX_LEAF_VALID_DAYS, Math.max(1, Math.floor(validDays)));
}

/** Build the X.509 subjectAltName list (DNS: + IP:) for a leaf certificate. */
export function buildLeafSans(domain: string, allowedHosts: string[] = [], ipv4: string[] = [], ipv6: string[] = []): string[] {
  const sans: string[] = [];
  const addDns = (h: string) => {
    const n = h.trim().toLowerCase().replace(/\.$/, "");
    if (n && isHostName(n) && !sans.includes("DNS:" + n)) sans.push("DNS:" + n);
  };
  addDns(domain);
  for (const h of allowedHosts) addDns(h);
  for (const ip of ipv4) {
    const n = ip.trim();
    if (isIpv4(n) && !sans.includes("IP:" + n)) sans.push("IP:" + n);
  }
  for (const ip of ipv6) {
    const n = ip.trim().replace(/^\[|\]$/g, "");
    if (isIpv6(n) && !sans.includes("IP:" + n)) sans.push("IP:" + n);
  }
  if (!sans.some((s) => s.startsWith("DNS:"))) throw new Error("A valid domain name is required to generate a leaf certificate");
  return sans;
}

/**
 * Generate a real maximum-strength ECDSA P-384 (secp384r1) + SHA-384 TLS 1.3 leaf certificate
 * and private key (0600) with OpenSSL, including proper X.509v3 SANs.
 */
export function generateStandaloneP384LeafCert(options: StandaloneP384Options): StandaloneP384Result {
  const domain = options.domain.trim().toLowerCase().replace(/^\*\./, "");
  const sans = buildLeafSans(domain, options.allowedHosts ?? [], options.boundIpv4 ?? [], options.boundIpv6 ?? []);
  const validDays = normalizeLeafValidDays(options.validDays);
  const outDir = path.resolve(options.outDir);
  let standaloneMerge: TaprootMergeMetadata | null = null;
  fs.mkdirSync(outDir, { recursive: true, mode: 0o700 });
  const safeName = domain.replace(/[^a-z0-9.-]/g, "_");
  const keyPath = path.join(outDir, "privkey.pem");
  const certPath = path.join(outDir, "fullchain.pem");
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "elysiumx2-p384-"));
  try {
    const cnf = path.join(tmp, "leaf.cnf");
    fs.writeFileSync(
      cnf,
      [
        "[req]",
        "distinguished_name = dn",
        "prompt = no",
        "x509_extensions = v3_leaf",
        "",
        "[dn]",
        "CN = " + safeName,
        "O = ElysiumX2 Standalone PQC",
        "",
        "[v3_leaf]",
        "basicConstraints = critical, CA:FALSE",
        "keyUsage = critical, digitalSignature",
        "extendedKeyUsage = serverAuth",
        "subjectAltName = " + sans.join(", "),
        "subjectKeyIdentifier = hash",
        "",
      ].join("\n"),
      { mode: 0o600 },
    );
    const tmpKey = path.join(tmp, "privkey.pem");
    const tmpCert = path.join(tmp, "fullchain.pem");
    let mergeOpts = options.taprootMerge;
    if (!mergeOpts && options.mergedPrivateKeyPem) throw new Error("mergedPrivateKeyPem requires taprootMerge binding options");
    if (mergeOpts?.mergedPrivateKeyPem === undefined && options.mergedPrivateKeyPem) mergeOpts = { ...mergeOpts!, mergedPrivateKeyPem: options.mergedPrivateKeyPem };
    if (mergeOpts) {
      const prepared = prepareLeafKeyP384(mergeOpts);
      standaloneMerge = prepared.taprootMerge;
      fs.writeFileSync(tmpKey, prepared.privateKey.export({ type: "pkcs8", format: "pem" }) as string, { mode: 0o600 });
    } else {
      execFileSync("openssl", ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp384r1", "-out", tmpKey], {
        stdio: ["ignore", "ignore", "pipe"],
      });
    }
    execFileSync(
      "openssl",
      ["req", "-new", "-x509", "-key", tmpKey, "-sha384", "-days", String(validDays), "-config", cnf, "-out", tmpCert],
      { stdio: ["ignore", "ignore", "pipe"] },
    );
    fs.copyFileSync(tmpKey, keyPath);
    fs.copyFileSync(tmpCert, certPath);
    fs.chmodSync(keyPath, 0o600);
    fs.chmodSync(certPath, 0o644);
  } finally {
    try {
      for (const f of fs.readdirSync(tmp)) fs.rmSync(path.join(tmp, f), { force: true });
      fs.rmSync(tmp, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
  const pem = fs.readFileSync(certPath, "utf8");
  const x = new cryptoModule.X509Certificate(pem);
  let taprootMergePath: string | undefined;
  if (standaloneMerge) {
    if (p384UncompressedFromCertificate(pem) !== standaloneMerge.merged_public_key_q_hex) throw new Error("Standalone leaf public key does not match the Taproot-merged key");
    taprootMergePath = writeTaprootMergeMetadata(outDir, standaloneMerge);
    for (const d of options.taprootMerge?.metadataDirs ?? []) writeTaprootMergeMetadata(d, standaloneMerge);
  }
  return {
    certPath,
    keyPath,
    pkTlsSha3Hex: pkTlsSha3Hex(spkiFromCertificate(pem)),
    algorithm: "ECDSA-P384",
    selfSigned: true,
    validDays,
    sans,
    expiresAt: new Date(x.validTo).toISOString(),
    ...(standaloneMerge ? { taprootMerge: standaloneMerge, taprootMergePath } : {}),
  };
}

// ---------------------------------------------------------------- free public CA issuance

export interface FreePublicPlanOptions {
  domain: string;
  allowedHosts?: string[];
  email?: string;
  webroot?: string;
  distro?: LeafDistroInfo;
  /** "http-01" (default) or "dns-01". */
  challenge?: "http-01" | "dns-01";
  /** Override client detection (tests). */
  installedClients?: FreeCaClient[];
  staging?: boolean;
  mode?: "auto" | "webroot" | "standalone";
  root?: string;
  certDirLogical?: string;
}

export interface FreePublicPlan {
  domain: string;
  client: FreePublicClient | null;
  installedClients: FreeCaClient[];
  challenge: "http-01" | "dns-01";
  challengeMode: "webroot" | "standalone";
  webroot: string | null;
  staging: boolean;
  distro: string;
  command: string[];
  commandLine: string;
  expectedCertPath: string;
  expectedKeyPath: string;
  installCommand: string | null;
  distroInstallCommands: Record<string, string>;
  fallback: { mode: "self-signed"; reason: string };
  notes: string[];
}

const CLIENT_PACKAGES: Record<FreeCaClient, Record<LeafPackageManager | "default", string>> = {
  certbot: {
    apt: "sudo apt-get update && sudo apt-get install -y certbot",
    dnf: "sudo dnf install -y certbot",
    yum: "sudo yum install -y epel-release && sudo yum install -y certbot",
    zypper: "sudo zypper install -y certbot",
    pacman: "sudo pacman -S --needed certbot",
    apk: "sudo apk add certbot",
    unknown: "Install certbot with your distribution's package manager",
    default: "Install certbot with your distribution's package manager",
  },
  lego: {
    apt: "sudo apt-get install -y lego",
    dnf: "sudo dnf install -y lego",
    yum: "sudo yum install -y lego",
    zypper: "sudo zypper install -y lego",
    pacman: "sudo pacman -S --needed lego",
    apk: "sudo apk add lego",
    unknown: "Install lego from its official project releases",
    default: "",
  },
  caddy: {
    apt: "sudo apt-get install -y caddy",
    dnf: "sudo dnf install -y caddy",
    yum: "sudo yum install -y caddy",
    zypper: "sudo zypper install -y caddy",
    pacman: "sudo pacman -S --needed caddy",
    apk: "sudo apk add caddy",
    unknown: "Install Caddy from https://caddyserver.com/docs/install",
    default: "",
  },
};

function which(bin: string): boolean {
  const dirs = (process.env.PATH ?? "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin").split(":");
  for (const d of [...dirs, "/snap/bin", "/usr/local/bin"]) {
    try {
      fs.accessSync(path.join(d, bin), fs.constants.X_OK);
      return true;
    } catch {
      // not here
    }
  }
  return false;
}

export function detectFreeCaClients(): FreeCaClient[] {
  return (["certbot", "lego", "caddy"] as FreeCaClient[]).filter((c) => which(c));
}

function shellQuote(s: string): string {
  return /^[A-Za-z0-9_@%+=:,./-]+$/.test(s) ? s : "'" + s.replace(/'/g, "'\\''") + "'";
}

function domainsFor(domain: string, allowedHosts: string[] = []): string[] {
  const out: string[] = [];
  for (const h of [domain, ...allowedHosts]) {
    const n = h.trim().toLowerCase().replace(/\.$/, "");
    if (n && isHostName(n) && !out.includes(n)) out.push(n);
  }
  return out;
}

/** Build the non-destructive free public CA issuance plan (ECDSA P-384) using the built-in native issuer. */
export function planFreePublicP384Issuance(options: FreePublicPlanOptions): FreePublicPlan {
  const domain = options.domain.trim().toLowerCase().replace(/^\*\./, "");
  const distro = options.distro ?? detectLinuxDistro();
  const installed = options.installedClients ?? detectFreeCaClients();
  const challenge = options.challenge ?? "http-01";
  const names = domainsFor(domain, options.allowedHosts);
  const email = options.email?.trim();
  const staging = options.staging === true;
  const detectedWebroot = options.webroot ? null : detectWebrootForDomain(domain, options.root ?? "/");
  const webroot = options.webroot ?? detectedWebroot ?? undefined;
  const challengeMode: "webroot" | "standalone" =
    options.mode === "standalone" ? "standalone" : options.mode === "webroot" ? "webroot" : webroot ? "webroot" : "standalone";
  const base = options.certDirLogical ?? DEFAULT_PUBLIC_CERT_DIR;
  const expectedCertPath = path.posix.join(base, domain, "fullchain.pem");
  const expectedKeyPath = path.posix.join(base, domain, "privkey.pem");

  const command = ["elysiumx2-pqc-certbot", "issue-public", "--domain", domain, "--key-type", "ecdsa", "--elliptic-curve", "secp384r1"];
  for (const n of names.slice(1)) command.push("--san", n);
  if (challengeMode === "webroot" && webroot) command.push("--webroot", webroot);
  else command.push("--standalone");
  if (email) command.push("--email", email);
  if (staging) command.push("--staging");
  command.push("--agree-tos");

  const notes: string[] = [
    "Uses the built-in ElysiumX2 native free public-CA issuance (Let's Encrypt): no certbot, lego or other package needs to be installed on any Linux distribution.",
    challengeMode === "webroot"
      ? "Zero-downtime webroot mode: the domain-check file is written into " + String(webroot) + "/.well-known/ and removed right after verification."
      : "Built-in standalone mode: a temporary responder answers Let's Encrypt free HTTP-01 domain verification on TCP port 80 and shuts down right after.",
    "HTTP-01 needs inbound TCP port 80 reachable from the internet and the domain's DNS pointing at this server.",
    "The ECDSA P-384 certificate is renewed automatically around day 60 of its 90-day lifetime.",
    "Existing certificates and web server configuration are never modified.",
  ];
  if (challenge === "dns-01") notes.push("DNS-01 is not offered by the built-in issuer; Let's Encrypt free HTTP-01 domain verification is used instead.");
  if (installed.length) notes.push("Previously installed clients detected (" + installed.join(", ") + ") are left untouched and not required.");

  return {
    domain,
    client: "native",
    installedClients: installed,
    challenge: "http-01",
    challengeMode,
    webroot: challengeMode === "webroot" ? webroot ?? null : null,
    staging,
    command,
    commandLine: command.map(shellQuote).join(" "),
    expectedCertPath,
    expectedKeyPath,
    installCommand: null,
    distroInstallCommands: {},
    distro: distro.prettyName,
    fallback: {
      mode: "self-signed",
      reason:
        "If the server is offline, has no public domain, or port 80 is blocked, ElysiumX2 can instantly generate a standalone self-signed ECDSA P-384 certificate instead (offline / localhost / LAN-only fallback; full Green Lock in ElysiumX2 Browser).",
    },
    notes,
  };
}

export interface FreePublicIssueOptions extends FreePublicPlanOptions {
  stateDir?: string;
  /** Actually execute the issuance (default true). When false, only the plan is returned. */
  execute?: boolean;
  timeoutMs?: number;
  root?: string;
  /** Must be true to accept the Let's Encrypt Terms of Service. */
  agreeTos?: boolean;
  /** Custom directory URL (testing) . */
  directoryUrl?: string;
  accountDir?: string;
  /** Physical output base directory (default <root>/etc/elysiumx2-pqc/certs). */
  certDir?: string;
  httpPort?: number;
  pollTimeoutMs?: number;
  pollIntervalMs?: number;
  /** Optional Taproot-style single-key merge (ELYSIUMX2-MERGE-V1): Let's Encrypt signs Q_merged directly. */
  taprootMerge?: TaprootMergeIssueOptions;
}

export interface FreePublicIssueResult {
  ok: boolean;
  plan: FreePublicPlan;
  certPath?: string;
  keyPath?: string;
  pkTlsSha3Hex?: string;
  algorithm?: "ECDSA-P384";
  selfSigned?: false;
  error?: string;
  fallbackOffered: boolean;
  challengeMode?: "webroot" | "standalone";
  staging?: boolean;
  issuer?: string;
  validTo?: string;
  renewal?: ReturnType<typeof checkLeafCertRenewal>;
  native: true;
  taprootMerge?: TaprootMergeMetadata;
  taprootMergePath?: string;
}

/**
 * Option 1: built-in ElysiumX2 native free public-CA issuance (Let's Encrypt) of a real,
 * publicly trusted ECDSA P-384 certificate. Zero external certbot package required.
 */
export async function issueFreePublicP384Cert(options: FreePublicIssueOptions): Promise<FreePublicIssueResult> {
  const plan = planFreePublicP384Issuance(options);
  const rootDir = options.root ?? "/";
  if (options.execute === false) return { ok: false, plan, error: "not executed (plan only)", fallbackOffered: false, native: true };
  if (options.agreeTos !== true) {
    return {
      ok: false,
      plan,
      error: "Please agree to the Let's Encrypt Terms of Service to request a free publicly trusted certificate.",
      fallbackOffered: true,
      native: true,
    };
  }
  const under = (abs: string) => (path.resolve(rootDir) === "/" ? abs : path.join(path.resolve(rootDir), abs.replace(/^\/+/, "")));
  try {
    const r = await issueNativeLetsEncryptP384({
      domain: plan.domain,
      allowedHosts: options.allowedHosts,
      agreeTos: true,
      email: options.email,
      staging: options.staging,
      directoryUrl: options.directoryUrl,
      accountDir: options.accountDir ?? path.join(under("/etc/elysiumx2-pqc/account")),
      certDir: options.certDir ?? under(DEFAULT_PUBLIC_CERT_DIR),
      stateDir: options.stateDir,
      webroot: plan.challengeMode === "webroot" ? plan.webroot ?? undefined : undefined,
      mode: plan.challengeMode,
      httpPort: options.httpPort,
      root: rootDir,
      pollTimeoutMs: options.pollTimeoutMs ?? options.timeoutMs,
      pollIntervalMs: options.pollIntervalMs,
      taprootMerge: options.taprootMerge,
    });
    const pem = fs.readFileSync(r.certPath, "utf8");
    return {
      ok: true,
      plan,
      certPath: r.certPath,
      keyPath: r.keyPath,
      pkTlsSha3Hex: pkTlsSha3Hex(spkiFromCertificate(extractLeafCertPem(pem) ?? pem)),
      algorithm: "ECDSA-P384",
      selfSigned: false,
      fallbackOffered: false,
      challengeMode: r.challengeMode,
      staging: r.staging,
      issuer: r.issuer,
      validTo: r.validTo,
      renewal: checkLeafCertRenewal(r.certPath),
      native: true,
      ...(r.taprootMerge ? { taprootMerge: r.taprootMerge, taprootMergePath: r.taprootMergePath } : {}),
    };
  } catch (err) {
    return {
      ok: false,
      plan,
      error: "Free public CA issuance failed: " + (err instanceof Error ? err.message : String(err)).slice(0, 2000),
      fallbackOffered: true,
      native: true,
    };
  }
}

export { checkLeafCertRenewal, detectWebrootForDomain } from "./letsencrypt-native.js";
