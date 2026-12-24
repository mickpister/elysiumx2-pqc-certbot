import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { URL } from "node:url";
import { hex, randomBytes, sha3, spkiFromCertificate } from "./bytes.js";
import { loadOrCreateServerKeyring, type KemSuite } from "./crypto.js";
import { signChildDelegation as signChildDelegationHybrid } from "./delegation.js";
import {
  buildUnsignedDelegationPayload,
  endpointFirewallHash,
  formatDnsAnchorRecord,
  formatIpv6DnsAnchorRecord,
  isIpv6Literal,
  formatVerifyChallengeRecord,
  normalizeEndpointFirewallPolicy,
  signChildDelegation,
  verifyChildDelegation,
  type ChildDelegation,
  type EndpointFirewallPolicy,
} from "./delegation.js";
import {
  DEFAULT_FALLBACK_TCP_PORT,
  DEFAULT_UNIX_SOCKET_PATH,
  IPV6_NOT_DETECTED_MESSAGE,
  detectExistingInstallation,
  detectIpv6Status,
  discoverEnvironment,
  type AaaaLookupFn,
  type FullDiscoveryReport,
  type Ipv6Status,
} from "./discover.js";
import {
  buildThirdPartyDnsLinks,
  checkIpv6ParallelVerification,
  checkTwoGateDnsVerification,
  type AaaaResolverLookupFn,
  type TxtLookupFn,
} from "./dns-verify.js";
import {
  formatDownloadedParentFilename,
  generateParentBundle,
  isInsideUploadStagingDir,
  isProtectedBackupFilename,
  matchesExpectedBackupFilename,
  parseParentBundleContent,
  searchParentBundles,
  shredFile,
  zeroizeParentBundle,
  type ParentBundleResult,
} from "./parent-bundle.js";
import { generateWrapArtifacts, provisionServiceUser, restoreWrapperRuntimeOwnership } from "./systemd.js";
import { renderWizardHtml } from "./wizard-ui.js";
import { persistServerKeyring } from "./crypto.js";
import {
  applySuccessorAnchor,
  promoteStagedCutoverWithJournal,
  recoverInterruptedPromotion,
  recoverPromotionOrRefuse,
  type StoredLockState,
  PhaseEngine,
  PhaseError,
  type PhasePolicyInput,
} from "./wizard/phases.js";
import { ANCHOR_DOWNLOAD_FILENAME } from "./ipfs-pin.js";
import {
  ANCHOR_SIG_ALG,
  ANCHOR_PROTOCOL_VERSION,
  appendIpfsBindingToDnsRecord,
  ANCHOR_STATE_FILENAME,
  canonicalJsonBytes,
  computeCidV1Raw,
  hybridParentFromSecrets,
  signIpfsAnchor,
  zeroizeHybridParentRoot,
  type SignedIpfsAnchor,
} from "./ipfs-anchor.js";
import { extractHybridParentSecretsFromBundle } from "./parental-root.js";
import {
  renderTls13ApacheSnippet,
  renderTls13CaddySnippet,
  renderTls13NginxSnippet,
} from "./tls13-compat.js";
import type { HybridDelegationFields } from "./delegation.js";
import { PqcTunnelClient, startWrapperServer } from "./wrapper.js";
import {
  detectLinuxFirewall,
  generatePortShieldSnippets,
  normalizePortShieldConfig,
  portShieldConfigToSaved,
  PORT_SHIELD_DEFAULT_BAN_LOG,
  type PortShieldConfig,
} from "./port-shield.js";
import {
  ELYSIUMX2_TLS_DIR,
  detectExistingLeafCerts,
  detectLinuxDistro,
  generateStandaloneP384LeafCert,
  issueFreePublicP384Cert,
  buildTaprootMergeIssueOptions,
  planFreePublicP384Issuance,
} from "./leaf-cert.js";
import { installRenewalTimer, tryReloadWebServer } from "./letsencrypt-native.js";
import { checkTaprootKeyringCoherence, checkTaprootSubdomainBindingWarnings } from "./taproot-merge.js";
import dns from "node:dns/promises";

export const FIRST_RUN_DEFAULT_PORT = 9598;
export const FIRST_RUN_MAX_PORT = 9608;
export const MODIFY_PORT_MIN = 9599;
export const MODIFY_PORT_MAX = 9699;

export const DEFAULT_DNS_TIMEOUT_SECONDS = 7200; // 2 hours
export const DEFAULT_SCRUB_TIMEOUT_SECONDS = 450; // 7m 30s
export const DEFAULT_MODIFY_UPLOAD_TIMEOUT_SECONDS = 600; // 10 minutes (practical for air-gapped USB workflows)
export const DEFAULT_PARENT_UPLOAD_DIR = "/tmp/elysiumx2-parent-upload";

export interface BootstrappedLeaf {
  mode: "self-signed" | "public-free";
  domain: string;
  certPath: string;
  keyPath?: string;
  pkTlsSha3Hex: string;
  algorithm: "ECDSA-P384";
  selfSigned: boolean;
  validDays?: number;
  sans?: string[];
  taprootMerge?: import("./taproot-merge.js").TaprootMergeMetadata;
}

export interface WizardOptions {
  stateDir?: string;
  /** Override the public CA directory URL for the built-in native issuer (tests / private CAs). */
  publicCaDirectoryUrl?: string;
  /** Port for the built-in standalone HTTP-01 responder (default 80). */
  publicCaHttpPort?: number;
  rootDir?: string;
  host?: string;
  /** Explicit port override (mainly for tests). If omitted: 9598..9608 for first-run, random 9599..9699 for modify mode. */
  port?: number;
  dnsTimeoutSeconds?: number;
  scrubTimeoutSeconds?: number;
  /** T8: Fixed deadline (seconds) after Gate 2 passes before activation must occur (defaults to scrubTimeoutSeconds). */
  postGate2TimeoutSeconds?: number;
  modifyUploadTimeoutSeconds?: number;
  /** Skip automatic provisionServiceUser() during activation (mainly for non-root tests). */
  skipProvisionUser?: boolean;
  dnsQuorumRequired?: number;
  dnsLookupFn?: TxtLookupFn;
  /** v2.0.1: injectable domain AAAA lookup for the IPv6 auto-detection gate (defaults to system resolver). */
  aaaaLookupFn?: AaaaLookupFn;
  /** v2.0.1: injectable per-resolver AAAA lookup for parallel IPv6 Gate 2 verification. */
  aaaaResolverLookupFn?: AaaaResolverLookupFn;
  /** v2.0.1: injectable host interfaces for the IPv6 auto-detection gate (defaults to os.networkInterfaces()). */
  networkInterfaces?: NodeJS.Dict<os.NetworkInterfaceInfo[]>;
  uploadDir?: string;
  /** Existing TLS cert path to wrap (auto-detected or self-signed standalone cert generated if absent). */
  certPath?: string;
  upstreamUrl?: string;
  onShutdown?: (reason: string) => void;
  /** Injectable outbound HTTPS fetch for IPFS pinning / gateway read-back (tests mock this). */
  ipfsFetchFn?: import("./ipfs-pin.js").FetchLike;
  /** Injectable stdout sink for the IPFS lock warning banner. */
  stdout?: (line: string) => void;
}

export interface RunningWizard {
  server: https.Server;
  mode: "first-run" | "modify";
  host: string;
  port: number;
  url: string;
  token: string;
  sshTunnelCommand: string;
  tempDir: string;
  ephemeralCertPath: string;
  ephemeralKeyPath: string;
  dnsTimeoutSeconds: number;
  scrubTimeoutSeconds: number;
  modifyUploadTimeoutSeconds: number;
  isClosed: () => boolean;
  getShutdownReason: () => string | null;
  scrubAndClose: (reason: string) => Promise<void>;
}

interface EphemeralTlsFiles {
  dir: string;
  certPath: string;
  keyPath: string;
  certPem: string;
  keyPem: string;
}

function generateEphemeralSelfSignedTls(cn = "elysiumx2-wizard-ephemeral"): EphemeralTlsFiles {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "elysiumx2-wizard-tls-"));
  fs.writeFileSync(path.join(dir, "wizard.pid"), String(process.pid), { mode: 0o600 });
  fs.chmodSync(dir, 0o700);
  const keyPath = path.join(dir, "ephemeral-wizard.key");
  const certPath = path.join(dir, "ephemeral-wizard.crt");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-nodes",
      "-days",
      "1",
      "-subj",
      "/CN=" + cn,
      "-keyout",
      keyPath,
      "-out",
      certPath,
    ],
    { stdio: "ignore" },
  );
  fs.chmodSync(keyPath, 0o600);
  fs.chmodSync(certPath, 0o600);
  return {
    dir,
    certPath,
    keyPath,
    certPem: fs.readFileSync(certPath, "utf8"),
    keyPem: fs.readFileSync(keyPath, "utf8"),
  };
}

function isPortAvailable(host: string, port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const tester = net.createServer();
    tester.once("error", () => resolve(false));
    tester.once("listening", () => {
      tester.close(() => resolve(true));
    });
    tester.listen(port, host);
  });
}

async function pickWizardPort(mode: "first-run" | "modify", host: string, explicitPort?: number): Promise<number> {
  if (explicitPort !== undefined) return explicitPort;
  if (mode === "first-run") {
    for (let p = FIRST_RUN_DEFAULT_PORT; p <= FIRST_RUN_MAX_PORT; p++) {
      if (await isPortAvailable(host, p)) return p;
    }
    throw new Error(`No free port available in ${FIRST_RUN_DEFAULT_PORT}-${FIRST_RUN_MAX_PORT}`);
  }
  // Modify Mode MUST use a fresh, distinct ephemeral port in 9599..9699 (NEVER 9598)
  const candidates: number[] = [];
  for (let p = MODIFY_PORT_MIN; p <= MODIFY_PORT_MAX; p++) candidates.push(p);
  for (let i = candidates.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [candidates[i], candidates[j]] = [candidates[j], candidates[i]];
  }
  for (const p of candidates) {
    if (await isPortAvailable(host, p)) return p;
  }
  throw new Error(`No free ephemeral modify port available in ${MODIFY_PORT_MIN}-${MODIFY_PORT_MAX}`);
}

function readJsonBody(req: http.IncomingMessage, maxBytes = 4 * 1024 * 1024): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (c: Buffer) => {
      total += c.length;
      if (total > maxBytes) {
        reject(new Error("Request body too large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw) as Record<string, unknown>);
      } catch {
        reject(new Error("Invalid JSON body"));
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res: http.ServerResponse, status: number, body: unknown, extraHeaders: Record<string, string> = {}): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(payload),
    "cache-control": "no-store",
    ...extraHeaders,
  });
  res.end(payload);
}

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    out[part.slice(0, eq).trim()] = decodeURIComponent(part.slice(eq + 1).trim());
  }
  return out;
}

function timingSafeTokenEqual(a: string, b: string): boolean {
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}


export const MODIFY_ACTIONS: Array<{ id: string; label: string }> = [
  { id: "ipv4", label: "Add / Edit IPv4 Addresses" },
  { id: "subdomains", label: "Add / Edit Subdomains / URLs" },
  { id: "ipv6", label: "Add / Edit IPv6 Authorization" },
  { id: "ports", label: "Add / Edit Authorized Ports (incl. RPC)" },
  { id: "rotate", label: "Rotate Tier-2 Child Certificate" },
];

export interface Ipv6Request {
  requested: boolean;
  boundIpv6: string[];
  boundTcp6Ports: number[] | null;
  ipv4Ips: string[];
}

/** Split a requested endpoint set into IPv4 bound_ips and parallel IPv6 authorization inputs. */
export function splitIpv6Request(body: Record<string, unknown>, fallbackIps: string[] = []): Ipv6Request {
  const rawIps = Array.isArray(body.boundIps) ? body.boundIps.map(String) : fallbackIps;
  const ipv4Ips: string[] = [];
  const inlineV6: string[] = [];
  for (const ip of rawIps) {
    const clean = ip.trim();
    if (!clean) continue;
    if (isIpv6Literal(clean) && !clean.toLowerCase().startsWith("::ffff:")) inlineV6.push(clean);
    else ipv4Ips.push(clean);
  }
  const explicitV6 = Array.isArray(body.boundIpv6) ? body.boundIpv6.map(String).map((s) => s.trim()).filter(Boolean) : [];
  const boundIpv6 = Array.from(new Set([...explicitV6, ...inlineV6]));
  const boundTcp6Ports = Array.isArray(body.boundTcp6Ports)
    ? body.boundTcp6Ports.map(Number).filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535)
    : null;
  const requested =
    body.enableIpv6 === true ||
    body.ipv6Authorization === true ||
    explicitV6.length > 0 ||
    inlineV6.length > 0 ||
    (boundTcp6Ports !== null && boundTcp6Ports.length > 0);
  return { requested, boundIpv6, boundTcp6Ports, ipv4Ips };
}

/**
 * Start the Ephemeral HTTPS Setup / Modify Wizard Daemon.
 * - First-Run: port 9598 (auto-step 9598..9608), 5-screen GUI, 2-hour DNS gate, 450s auto-scrub.
 * - Modify Mode (existing child cert detected): distinct random port 9599..9699, strict 600s upload/auth timeout.
 */

/**
 * Sweep orphaned /tmp/elysiumx2-wizard-tls-* directories left behind by SIGKILL or crashes.
 * Never removes an active wizard's directory (checks wizard.pid liveness) and never shreds *-downloaded.py.
 */
export function cleanupOrphanedWizardTempDirs(
  tmpRoot = os.tmpdir(),
  opts?: { excludeDir?: string; forceAll?: boolean },
): number {
  let cleaned = 0;
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(tmpRoot, { withFileTypes: true });
  } catch {
    return 0;
  }
  const excludeAbs = opts?.excludeDir ? path.resolve(opts.excludeDir) : "";
  for (const entry of entries) {
    if (!entry.isDirectory() || !entry.name.startsWith("elysiumx2-wizard-tls-")) continue;
    const fullDir = path.resolve(tmpRoot, entry.name);
    if (excludeAbs && fullDir === excludeAbs) continue;
    let shouldSweep = Boolean(opts?.forceAll);
    if (!shouldSweep) {
      const pidFile = path.join(fullDir, "wizard.pid");
      if (fs.existsSync(pidFile)) {
        const pidNum = Number(fs.readFileSync(pidFile, "utf8").trim());
        if (Number.isInteger(pidNum) && pidNum > 0) {
          try {
            process.kill(pidNum, 0);
            shouldSweep = false; // still alive
          } catch {
            shouldSweep = true; // dead PID -> orphaned
          }
        } else {
          shouldSweep = true;
        }
      } else {
        try {
          const st = fs.statSync(fullDir);
          if (Date.now() - st.mtimeMs > 10 * 60_000) shouldSweep = true;
        } catch {
          shouldSweep = false;
        }
      }
    }
    if (!shouldSweep) continue;
    try {
      for (const child of fs.readdirSync(fullDir)) {
        const childPath = path.join(fullDir, child);
        if (!isProtectedBackupFilename(childPath)) {
          shredFile(childPath, 3);
        }
      }
      fs.rmSync(fullDir, { recursive: true, force: true });
      cleaned++;
    } catch {
      // ignore permission errors on other users' tmp dirs
    }
  }
  return cleaned;
}

export async function startWizardDaemon(options: WizardOptions = {}): Promise<RunningWizard> {
  const stateDir = path.resolve(options.stateDir ?? "/etc/elysiumx2-pqc");
  const rootDir = options.rootDir ?? "/";
  const host = options.host ?? "0.0.0.0";
  const uploadDir = options.uploadDir ?? DEFAULT_PARENT_UPLOAD_DIR;
  const dnsTimeoutSeconds = options.dnsTimeoutSeconds ?? DEFAULT_DNS_TIMEOUT_SECONDS;
  // T9: Complete any promotion interrupted by a crash before inspecting existing installation.
  // Refuse to start on a rejected/half-promoted journal instead of silently continuing.
  const startupRecovery = recoverPromotionOrRefuse(stateDir, "wizard");
  if (startupRecovery.recovered) restoreWrapperRuntimeOwnership(stateDir);

  const scrubTimeoutSeconds = options.scrubTimeoutSeconds ?? DEFAULT_SCRUB_TIMEOUT_SECONDS;
  const postGate2TimeoutSeconds = options.postGate2TimeoutSeconds ?? scrubTimeoutSeconds;
  const modifyUploadTimeoutSeconds = options.modifyUploadTimeoutSeconds ?? DEFAULT_MODIFY_UPLOAD_TIMEOUT_SECONDS;

  const discovery: FullDiscoveryReport = discoverEnvironment({ root: rootDir, stateDir });
  const mode: "first-run" | "modify" = discovery.existingInstall.installed ? "modify" : "first-run";
  const probeIpv6 = (domain?: string | null): Promise<Ipv6Status> =>
    detectIpv6Status({
      rootDir,
      rootDomain: domain ?? null,
      aaaaLookupFn: options.aaaaLookupFn,
      interfaces: options.networkInterfaces,
    });
  const chosenPort = await pickWizardPort(mode, host, options.port);

  // Throwaway single-session self-signed TLS cert (completely separate from Tier-1 Parent Root)
  const ephemeralTls = generateEphemeralSelfSignedTls(`elysiumx2-${mode}-wizard`);
  cleanupOrphanedWizardTempDirs(os.tmpdir(), { excludeDir: ephemeralTls.dir });
  const sessionToken = crypto.randomBytes(32).toString("hex");
  const cookieName = "elysiumx2_wizard_session";

  // Ephemeral working state
  let closed = false;
  let shutdownReason: string | null = null;
  let dnsTimer: NodeJS.Timeout | null = null;
  let scrubTimer: NodeJS.Timeout | null = null;
  let scrubGraceTimer: NodeJS.Timeout | null = null;
  let scrubTimerStartedAt: number | null = null;
  let modifyTimer: NodeJS.Timeout | null = null;
  let modifyPostAuthTimer: NodeJS.Timeout | null = null;
  let pendingUploadFiles: string[] = [];
  let activeParentDownloads = 0;
  let scrubDeferredForDownload = false;
  let downloadCompleted = false;
  let expectedDownloadedFilename: string | null = null;
  let parentBundleBuf: Buffer | null = null;
  const getPendingStagedCutover = (): {
    hasStagedDelegation: boolean;
    hasStagedAnchor: boolean;
    domain: string | null;
    epSha3: string | null;
    cid: string | null;
    epoch: number | null;
    expiresAt: string | null;
    dnsAnchorRecord: string | null;
  } | null => {
    const stagedDelPath = path.join(stateDir, "staged-child-delegation.json");
    if (!fs.existsSync(stagedDelPath)) return null;
    try {
      const del = JSON.parse(fs.readFileSync(stagedDelPath, "utf8")) as ChildDelegation;
      const stagedMetaPath = path.join(stateDir, "staged-ipfs-anchor-meta.json");
      const hasStagedAnchor = fs.existsSync(path.join(stateDir, "staged-ipfs-anchor.json")) && fs.existsSync(stagedMetaPath);
      let cid: string | null = null;
      let epoch: number | null = null;
      let expiresAt: string | null = null;
      if (hasStagedAnchor) {
        const meta = JSON.parse(fs.readFileSync(stagedMetaPath, "utf8")) as { cid?: string; epoch?: number; expires_at?: string };
        cid = meta.cid ?? null;
        epoch = meta.epoch ?? null;
        expiresAt = meta.expires_at ?? null;
      }
      const dnsAnchorRecord = hasStagedAnchor && cid
        ? `_elysiumx2-pqc.${del.domain} IN TXT "v=elysiumx2-pqc-v2; alg=${ANCHOR_SIG_ALG}; child_dsa_sha3=${del.pk_child_dsa_sha3_256}${del.ep_sha3 ? "; ep_sha3=" + del.ep_sha3 : ""}; ipfs_cid=${cid}${epoch ? "; ipfs_epoch=" + epoch : ""}${expiresAt ? "; ipfs_exp=" + expiresAt : ""}"`
        : null;
      return {
        hasStagedDelegation: true,
        hasStagedAnchor,
        domain: del.domain ?? null,
        epSha3: del.ep_sha3 ?? null,
        cid,
        epoch,
        expiresAt,
        dnsAnchorRecord,
      };
    } catch {
      return null;
    }
  };

    const refreshExistingInstall = (): void => {
    discovery.existingInstall = detectExistingInstallation(stateDir);
  };

  // First-run state
  let pendingConfig: {
    mode: "wrap" | "standalone" | "dual";
    rootDomain: string;
    endpointFirewall: EndpointFirewallPolicy;
    epSha3: string;
    transport: "unix" | "tcp";
    transportValue: string;
    kemSuite: KemSuite;
    useTpm: boolean;
    verifyToken: string;
    childDsaSha3: string;
    gate1Record: string;
    gate2Record: string;
    ipv6Enabled: boolean;
    gate2Ipv6Record: string | null;
  } | null = null;
  // Modify Mode post-authentication state: authenticated parent key is held ONLY in RAM
  // (the uploaded .py file on disk is multi-pass shredded immediately after authentication).
  let modifyParentKeyBuf: Buffer | null = null;
  let modifyHybridSecrets: { ecdsaSecret: Uint8Array; mldsaSeed: Uint8Array } | null = null;
  let gate2PostPassTimer: NodeJS.Timeout | null = null;
  let gate2DeadlineAt: number | null = null;
  let modifyAuthMethod: "upload" | "airgap" | null = null;
  let modifyAppliedCount = 0;
  let modifyPendingSigned: ChildDelegation | null = null;
  let dnsVerified = false;
  let parentBundle: ParentBundleResult | null = null;
  let parentBundleShredded = false;
  let issuedArtifactsReady = false;
  let modifyAuthenticated = false;

  // Optional ElysiumX² Port Shield selection (OFF by default), persisted into wrapper.json at activation.
  let portShieldConfig: PortShieldConfig = normalizePortShieldConfig({ enabled: false });
  const firewallDetection = detectLinuxFirewall();

  // Zero-certificate ECDSA P-384 leaf bootstrap (free public CA issuance or standalone self-signed).
  const leafDistro = detectLinuxDistro(undefined, rootDir);
  const leafScanRoot = path.resolve(rootDir);
  const bootstrappedLeafByDomain = new Map<string, BootstrappedLeaf>();
  const underLeafRoot = (abs: string): string =>
    leafScanRoot === "/" ? abs : path.join(leafScanRoot, abs.replace(/^\/+/, ""));
  // Bootstrapped leaves live in <stateDir>/tls/<domain>/ (= /etc/elysiumx2-pqc/tls/<domain>/ by default).
  const bootstrapOutDir = (domain: string): string => path.join(stateDir, "tls", domain.replace(/[^a-z0-9.-]/g, "_"));
  const bootstrapTlsRoot = path.join(stateDir, "tls");
  // Native free public-CA issuance output: <stateDir>/certs/<domain>/ (= /etc/elysiumx2-pqc/certs/<domain>/ by default).
  const bootstrapCertsRoot = path.join(stateDir, "certs");
  const resolveLeafForDomain = (
    domain: string,
    fw?: EndpointFirewallPolicy,
  ): { certPath: string; source: string; keyPath?: string; generated: boolean } => {
    if (options.certPath && fs.existsSync(options.certPath)) {
      return { certPath: options.certPath, source: "explicit --cert", generated: false };
    }
    const boot = bootstrappedLeafByDomain.get(domain);
    if (boot && fs.existsSync(boot.certPath)) {
      return { certPath: boot.certPath, source: "bootstrap:" + boot.mode, keyPath: boot.keyPath, generated: false };
    }
    const det = detectExistingLeafCerts(domain, { root: rootDir, extraCertDirs: [bootstrapTlsRoot, bootstrapCertsRoot] });
    const usable = det.certs.find((c) => !c.isExpired) ?? det.certs[0];
    if (usable) {
      const hostCert = fs.existsSync(usable.certPath) && path.isAbsolute(usable.certPath) && leafScanRoot !== "/" && !fs.existsSync(underLeafRoot(usable.certPath))
        ? usable.certPath
        : underLeafRoot(usable.certPath);
      return { certPath: hostCert, source: usable.source, keyPath: usable.keyPath, generated: false };
    }
    // No existing TLS certificate for this domain: build a real ECDSA P-384 (secp384r1 + SHA-384) leaf.
    const gen = generateStandaloneP384LeafCert({
      domain,
      allowedHosts: fw?.allowed_hosts ?? [domain],
      boundIpv4: (fw?.bound_ips ?? []).filter((ip) => !ip.includes("/")),
      boundIpv6: fw?.bound_ipv6 ?? [],
      outDir: bootstrapOutDir(domain),
      validDays: 365,
    });
    fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    return { certPath: gen.certPath, source: "auto-generated-standalone-ecdsa-p384", keyPath: gen.keyPath, generated: true };
  };

  // 8-phase hybrid PQC + optional IPFS Cybersecurity Lock engine (first-run)
  const phases = new PhaseEngine({
    stateDir,
    workDir: ephemeralTls.dir,
    dnsLookupFn: options.dnsLookupFn,
    dnsQuorumRequired: options.dnsQuorumRequired,
    fetchFn: options.ipfsFetchFn,
    stdout: options.stdout,
  });

  // Response-flush guard: the hard scrub timer starts immediately at activation, but if it (or any other
  // scrub trigger) fires while an HTTP response is still being produced/written (e.g. a slow
  // /api/phases/activate on a loaded CI runner with a short test scrub timeout), destroying the sockets
  // right away would sever that response mid-write ("socket hang up"). The scrub is therefore deferred
  // until every in-flight response has fully flushed, bounded by a short hard cap so the scrub
  // guarantee (RAM zeroization + daemon shutdown) is never weakened or postponed indefinitely.
  let inFlightResponses = 0;
  let deferredScrubReason: string | null = null;
  let deferredScrubCapTimer: NodeJS.Timeout | null = null;
  const SCRUB_RESPONSE_FLUSH_CAP_MS = 10_000;

  const scrubAndClose = async (reason: string): Promise<void> => {
    if (closed) return;
    if (inFlightResponses > 0) {
      if (deferredScrubReason === null) {
        deferredScrubReason = reason;
        deferredScrubCapTimer = setTimeout(() => {
          deferredScrubCapTimer = null;
          const r = deferredScrubReason ?? reason;
          deferredScrubReason = null;
          inFlightResponses = 0;
          void scrubAndClose(r);
        }, SCRUB_RESPONSE_FLUSH_CAP_MS);
        deferredScrubCapTimer.unref?.();
      }
      return;
    }
    if (deferredScrubCapTimer) {
      clearTimeout(deferredScrubCapTimer);
      deferredScrubCapTimer = null;
    }
    deferredScrubReason = null;
    closed = true;
    shutdownReason = reason;

    if (dnsTimer) {
      clearTimeout(dnsTimer);
      dnsTimer = null;
    }
    if (scrubTimer) {
      clearTimeout(scrubTimer);
      scrubTimer = null;
    }
    if (scrubGraceTimer) {
      clearTimeout(scrubGraceTimer);
      scrubGraceTimer = null;
    }
    if (modifyTimer) {
      clearTimeout(modifyTimer);
      modifyTimer = null;
    }
    if (modifyPostAuthTimer) {
      clearTimeout(modifyPostAuthTimer);
      modifyPostAuthTimer = null;
    }
    if (gate2PostPassTimer) {
      clearTimeout(gate2PostPassTimer);
      gate2PostPassTimer = null;
      gate2DeadlineAt = null;
    }

    // 1. Zeroize RAM parent bundle Buffer and shred any non-protected temp file
    if (parentBundleBuf) {
      parentBundleBuf.fill(0);
      parentBundleBuf = null;
    }
    if (parentBundle && !parentBundleShredded) {
      zeroizeParentBundle(parentBundle);
      parentBundleShredded = true;
    }

    // 2. Zeroize RAM modify parent key Buffer and shred any non-protected temp upload files
    for (const f of pendingUploadFiles) {
      shredFile(f, 3);
    }
    pendingUploadFiles = [];
    if (modifyParentKeyBuf) {
      modifyParentKeyBuf.fill(0);
      modifyParentKeyBuf = null;
    }
    if (modifyHybridSecrets) {
      modifyHybridSecrets.ecdsaSecret.fill(0);
      modifyHybridSecrets.mldsaSeed.fill(0);
      modifyHybridSecrets = null;
    }
    modifyPendingSigned = null;
    phases.zeroizeSecrets();

    // 3. Shred temporary wizard self-signed TLS cert & key
    shredFile(ephemeralTls.keyPath, 3);
    shredFile(ephemeralTls.certPath, 3);
    try {
      fs.rmSync(ephemeralTls.dir, { recursive: true, force: true });
    } catch {
      // ignore
    }

    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      // Ensure keep-alive sockets close promptly
      if (typeof server.closeAllConnections === "function") {
        server.closeAllConnections();
      }
    });

    if (options.onShutdown) {
      options.onShutdown(reason);
    }
  };


  const triggerScrubWithDownloadGrace = (reason: string): void => {
    if (closed) return;
    if (activeParentDownloads > 0) {
      scrubDeferredForDownload = true;
      if (!scrubGraceTimer) {
        scrubGraceTimer = setTimeout(() => {
          void scrubAndClose(reason + " (after 15s download-in-flight grace cap)");
        }, 15_000);
      }
      return;
    }
    void scrubAndClose(reason);
  };

  const ensureScrubTimerStarted = (): { startedNow: boolean; remainingSeconds: number } => {
    if (!scrubTimer) {
      scrubTimerStartedAt = Date.now();
      scrubTimer = setTimeout(() => {
        triggerScrubWithDownloadGrace("450-second parent .py auto-scrub timer reached 0");
      }, scrubTimeoutSeconds * 1000);
      return { startedNow: true, remainingSeconds: scrubTimeoutSeconds };
    }
    const elapsedSec = scrubTimerStartedAt ? Math.floor((Date.now() - scrubTimerStartedAt) / 1000) : 0;
    return { startedNow: false, remainingSeconds: Math.max(0, scrubTimeoutSeconds - elapsedSec) };
  };

  const startModifyPostAuthTimer = (): void => {
    if (modifyTimer) {
      clearTimeout(modifyTimer);
      modifyTimer = null;
    }
    if (!modifyPostAuthTimer) {
      modifyPostAuthTimer = setTimeout(() => {
        void scrubAndClose("450-second Modify Mode post-auth hard timeout expired; parent key zeroized");
      }, scrubTimeoutSeconds * 1000);
    }
  };

  // Helper: check session token from query, header, or cookie
  const isAuthorized = (req: http.IncomingMessage, reqUrl: URL): { ok: boolean; setCookie?: string } => {
    const qToken = reqUrl.searchParams.get("token");
    if (qToken && timingSafeTokenEqual(qToken, sessionToken)) {
      return {
        ok: true,
        setCookie: `${cookieName}=${sessionToken}; HttpOnly; Secure; SameSite=Strict; Path=/`,
      };
    }
    const headerToken = typeof req.headers["x-elysiumx2-token"] === "string" ? req.headers["x-elysiumx2-token"] : "";
    if (headerToken && timingSafeTokenEqual(headerToken, sessionToken)) {
      return { ok: true };
    }
    const cookies = parseCookies(req.headers.cookie);
    if (cookies[cookieName] && timingSafeTokenEqual(cookies[cookieName], sessionToken)) {
      return { ok: true };
    }
    return { ok: false };
  };

  const server = https.createServer(
    {
      key: ephemeralTls.keyPem,
      cert: ephemeralTls.certPem,
      minVersion: "TLSv1.2",
    },
    (req, res) => {
      inFlightResponses++;
      let responseSettled = false;
      const settleResponse = (): void => {
        if (responseSettled) return;
        responseSettled = true;
        inFlightResponses = Math.max(0, inFlightResponses - 1);
        if (inFlightResponses === 0 && deferredScrubReason !== null && !closed) {
          const r = deferredScrubReason;
          deferredScrubReason = null;
          // Run after the socket has fully flushed this response.
          setImmediate(() => void scrubAndClose(r));
        }
      };
      res.once("finish", settleResponse);
      res.once("close", settleResponse);
      void (async () => {
        try {
          const reqUrl = new URL(req.url ?? "/", "https://localhost");
          const pathname = reqUrl.pathname;
          const auth = isAuthorized(req, reqUrl);
          if (!auth.ok) {
            sendJson(res, 401, { error: "Unauthorized: valid 256-bit one-time session token required" });
            return;
          }

          const cookieHeaders: Record<string, string> = auth.setCookie ? { "set-cookie": auth.setCookie } : {};

          // 1. Main GUI HTML
          if (req.method === "GET" && pathname === "/") {
            const html = renderWizardHtml({
              mode,
              port: actualPort,
              dnsTimeoutSeconds,
              scrubTimeoutSeconds,
              modifyUploadTimeoutSeconds,
              portShieldFirewall: firewallDetection.detected,
            });
            res.writeHead(200, {
              "content-type": "text/html; charset=utf-8",
              "content-length": Buffer.byteLength(html),
              "cache-control": "no-store",
              ...cookieHeaders,
            });
            res.end(html);
            return;
          }

          // 2. Discovery JSON
          if (req.method === "GET" && pathname === "/api/discover") {
            refreshExistingInstall();
            const ipv6DomainParam = reqUrl.searchParams.get("domain");
            const ipv6Status = await probeIpv6(
              ipv6DomainParam ?? (mode === "modify" ? discovery.existingInstall.domain : null),
            );
            sendJson(res, 200, {
              ...discovery,
              ipv6Status,
              wizardMode: mode,
              wizardPort: actualPort,
              dnsTimeoutSeconds,
              scrubTimeoutSeconds,
              postGate2TimeoutSeconds,
              postGate2DeadlineAt: gate2DeadlineAt,
              modifyUploadTimeoutSeconds,
              pendingStagedCutover: getPendingStagedCutover(),
              leafDistro,
              leafDetection: ipv6DomainParam ? detectExistingLeafCerts(ipv6DomainParam, { root: rootDir, extraCertDirs: [bootstrapTlsRoot, bootstrapCertsRoot] }) : null,
            }, cookieHeaders);
            return;
          }

          // 2b. Cross-distro leaf TLS certificate detection for a domain
          if (req.method === "GET" && pathname === "/api/leaf-detect") {
            const domain = (reqUrl.searchParams.get("domain") ?? "").trim().toLowerCase().replace(/^\*\./, "");
            if (!domain) {
              sendJson(res, 400, { error: "domain is required" }, cookieHeaders);
              return;
            }
            const det = detectExistingLeafCerts(domain, { root: rootDir, extraCertDirs: [bootstrapTlsRoot, bootstrapCertsRoot] });
            const boot = bootstrappedLeafByDomain.get(domain) ?? null;
            const plan = det.found ? null : planFreePublicP384Issuance({ domain, distro: det.distro });
            sendJson(res, 200, {
              domain,
              found: det.found,
              certs: det.certs,
              distro: det.distro,
              scannedDirs: det.scannedDirs,
              parsedConfigs: det.parsedConfigs,
              bootstrapped: boot,
              needsBootstrap: !det.found && !boot,
              publicPlan: plan,
            }, cookieHeaders);
            return;
          }

          // 2c. Zero-certificate ECDSA P-384 leaf bootstrap
          if (req.method === "POST" && pathname === "/api/bootstrap-leaf") {
            if (mode !== "first-run") {
              sendJson(res, 400, { error: "bootstrap-leaf is only available in first-run mode" }, cookieHeaders);
              return;
            }
            const body = await readJsonBody(req);
            const leafMode = body.mode === "public-free" ? "public-free" : body.mode === "self-signed" ? "self-signed" : null;
            const domain = String(body.domain ?? "").trim().toLowerCase().replace(/^\*\./, "");
            if (!leafMode) {
              sendJson(res, 400, { error: "mode must be 'self-signed' or 'public-free'" }, cookieHeaders);
              return;
            }
            if (!domain || !/^[a-z0-9.-]+$/.test(domain)) {
              sendJson(res, 400, { error: "A valid domain is required" }, cookieHeaders);
              return;
            }
            const allowedHosts = Array.isArray(body.allowedHosts) ? body.allowedHosts.map(String) : [domain];
            const boundIpv4 = Array.isArray(body.boundIpv4) ? body.boundIpv4.map(String) : [];
            const boundIpv6 = Array.isArray(body.boundIpv6) ? body.boundIpv6.map(String) : [];
            const email = typeof body.email === "string" && body.email.trim() ? body.email.trim() : undefined;
            const webroot = typeof body.webroot === "string" && body.webroot.trim() ? body.webroot.trim() : undefined;
            const challenge = body.challenge === "dns-01" ? "dns-01" : "http-01";
            const validDays = typeof body.validDays === "number" ? body.validDays : undefined;
            // Optional Taproot-style single-key ECDSA P-384 merge (ELYSIUMX2-MERGE-V1), opt-in per request.
            const taprootMerge =
              body.taprootMerge === true
                ? buildTaprootMergeIssueOptions({
                    domain,
                    ipv4: typeof body.taprootIpv4 === "string" && body.taprootIpv4.trim() ? body.taprootIpv4 : boundIpv4[0] ?? "",
                    ipv6: typeof body.taprootIpv6 === "string" && body.taprootIpv6.trim() ? body.taprootIpv6 : boundIpv6[0] ?? "",
                    port: typeof body.taprootPort === "number" || typeof body.taprootPort === "string" ? body.taprootPort : 443,
                    stateDir,
                    kemSuite: body.kemSuite === "ML-KEM-768" ? "ML-KEM-768" : (phases.policyView?.kemSuite ?? "ML-KEM-1024"),
                  })
                : undefined;

            const selfSign = () => {
              const gen = generateStandaloneP384LeafCert({
                domain,
                allowedHosts,
                boundIpv4,
                boundIpv6,
                outDir: bootstrapOutDir(domain),
                validDays,
                taprootMerge,
              });
              const rec: BootstrappedLeaf = {
                mode: "self-signed",
                domain,
                certPath: gen.certPath,
                keyPath: gen.keyPath,
                pkTlsSha3Hex: gen.pkTlsSha3Hex,
                algorithm: "ECDSA-P384",
                selfSigned: true,
                validDays: gen.validDays,
                sans: gen.sans,
                ...(gen.taprootMerge ? { taprootMerge: gen.taprootMerge } : {}),
              };
              bootstrappedLeafByDomain.set(domain, rec);
              return rec;
            };

            if (leafMode === "self-signed") {
              try {
                const rec = selfSign();
                sendJson(res, 200, {
                  ok: true,
                  ...rec,
                  distro: leafDistro,
                  message:
                    "Standalone self-signed ECDSA P-384 (secp384r1 + SHA-384) TLS 1.3 leaf certificate generated locally. It will be wrapped with ElysiumX2 PQC at activation.",
                  legacyBrowserNote:
                    "ElysiumX2 Browser shows a full Green Lock. Chrome, Safari, Firefox and Edge show their standard self-signed warning unless you choose the free publicly trusted option.",
                }, cookieHeaders);
              } catch (err) {
                sendJson(res, 500, { error: err instanceof Error ? err.message : String(err) }, cookieHeaders);
              }
              return;
            }

            const issued = await issueFreePublicP384Cert({
              domain,
              allowedHosts,
              email,
              webroot,
              challenge,
              distro: leafDistro,
              root: rootDir,
              execute: body.dryRun !== true,
              agreeTos: body.agreeTos === true,
              staging: body.staging === true,
              mode: body.challengeMode === "standalone" || body.challengeMode === "webroot" ? body.challengeMode : "auto",
              stateDir,
              certDir: path.join(stateDir, "certs"),
              certDirLogical: path.join(stateDir, "certs"),
              accountDir: path.join(stateDir, "account") + (body.staging === true ? "/staging" : ""),
              directoryUrl: options.publicCaDirectoryUrl,
              httpPort: options.publicCaHttpPort,
              pollIntervalMs: options.publicCaDirectoryUrl ? 200 : undefined,
              taprootMerge,
            });
            if (issued.ok && issued.certPath) {
              const rec: BootstrappedLeaf = {
                mode: "public-free",
                domain,
                certPath: fs.existsSync(issued.certPath) ? issued.certPath : underLeafRoot(issued.certPath),
                keyPath: issued.keyPath ? (fs.existsSync(issued.keyPath) ? issued.keyPath : underLeafRoot(issued.keyPath)) : undefined,
                pkTlsSha3Hex: issued.pkTlsSha3Hex ?? "",
                algorithm: "ECDSA-P384",
                selfSigned: false,
                ...(issued.taprootMerge ? { taprootMerge: issued.taprootMerge } : {}),
              };
              bootstrappedLeafByDomain.set(domain, rec);
              let renewalTimer: ReturnType<typeof installRenewalTimer> | null = null;
              if (!options.publicCaDirectoryUrl) {
                try {
                  renewalTimer = installRenewalTimer({ stateDir });
                } catch {
                  renewalTimer = null;
                }
              }
              sendJson(res, 200, {
                ok: true,
                ...rec,
                renewalTimer,
                plan: issued.plan,
                distro: leafDistro,
                challengeMode: issued.challengeMode,
                staging: issued.staging,
                issuer: issued.issuer,
                validTo: issued.validTo,
                renewal: issued.renewal,
                message: issued.staging
                  ? "Staging certificate issued by the built-in ElysiumX2 native free public-CA issuance (Let's Encrypt staging). Staging certificates are for testing and are NOT trusted by browsers."
                  : "Free publicly trusted ECDSA P-384 certificate issued by the built-in ElysiumX2 native free public-CA issuance (Let's Encrypt). Chrome, Safari, Firefox and Edge show no warnings.",
              }, cookieHeaders);
              return;
            }
            let fallback: BootstrappedLeaf | null = null;
            if (body.fallbackToSelfSigned === true) {
              try {
                fallback = selfSign();
              } catch {
                fallback = null;
              }
            }
            sendJson(res, 200, {
              ok: false,
              mode: "public-free",
              domain,
              error: issued.error,
              plan: issued.plan,
              installCommand: issued.plan.installCommand,
              commandLine: issued.plan.commandLine,
              fallbackOffered: true,
              fallback,
              distro: leafDistro,
            }, cookieHeaders);
            return;
          }

          // 3. Heartbeat & Unload Disconnect
          if (req.method === "POST" && pathname === "/api/session/heartbeat") {
            sendJson(res, 200, { ok: true, mode, dnsVerified, issuedArtifactsReady, modifyAuthenticated }, cookieHeaders);
            return;
          }

          // 4. First-Run Screen 2 -> Screen 3: Prepare Two-Gate ElysiumX2 DNS Verification (2-hour window)
          if (req.method === "POST" && pathname === "/api/prepare-dns") {
            if (mode !== "first-run") {
              sendJson(res, 400, { error: "prepare-dns is only available in first-run mode" }, cookieHeaders);
              return;
            }
            const body = await readJsonBody(req);
            const rootDomain = String(body.rootDomain ?? "").trim().toLowerCase().replace(/^\*\./, "");
            if (!rootDomain) {
              sendJson(res, 400, { error: "rootDomain is required" }, cookieHeaders);
              return;
            }
            const allowedHosts = Array.isArray(body.allowedHosts) ? body.allowedHosts.map(String) : [rootDomain];
            const v6req = splitIpv6Request(body);
            const boundPorts = Array.isArray(body.boundPorts) ? body.boundPorts.map(Number) : [80, 443];
            // STRICT IPv6 AUTO-DETECTION GATE (server-side): refuse any IPv6 authorization unless
            // global IPv6 is live on the host AND the root domain publishes an AAAA record.
            const ipv6Status = await probeIpv6(rootDomain);
            if (v6req.requested && !ipv6Status.detected) {
              sendJson(res, 400, {
                error: IPV6_NOT_DETECTED_MESSAGE,
                ipv6Status,
                ipv6AuthorizationRejected: true,
              }, cookieHeaders);
              return;
            }
            const ipv6Enabled = v6req.requested && ipv6Status.detected;
            const boundIpv6 = ipv6Enabled
              ? (v6req.boundIpv6.length ? v6req.boundIpv6 : ipv6Status.globalAddresses)
              : [];
            const boundTcp6Ports = ipv6Enabled
              ? (v6req.boundTcp6Ports && v6req.boundTcp6Ports.length
                  ? v6req.boundTcp6Ports
                  : ipv6Status.tcp6Ports.length
                    ? ipv6Status.tcp6Ports.map((p) => p.port)
                    : boundPorts)
              : [];
            const kemSuite: KemSuite = body.kemSuite === "ML-KEM-768" ? "ML-KEM-768" : "ML-KEM-1024";
            const transport: "unix" | "tcp" = body.transport === "tcp" ? "tcp" : "unix";
            const transportValue =
              typeof body.transportValue === "string" && body.transportValue.trim()
                ? body.transportValue.trim()
                : transport === "unix"
                  ? DEFAULT_UNIX_SOCKET_PATH
                  : `127.0.0.1:${DEFAULT_FALLBACK_TCP_PORT}`;

            const endpointFirewall = normalizeEndpointFirewallPolicy({
              root_domain: rootDomain,
              allowed_hosts: allowedHosts,
              bound_ips: v6req.ipv4Ips,
              bound_ports: boundPorts,
              scope: "SESSION_AUTH_ONLY",
              ...(ipv6Enabled ? { bound_ipv6: boundIpv6, bound_tcp6_ports: boundTcp6Ports } : {}),
            });
            const epSha3 = endpointFirewallHash(endpointFirewall);

            // Ensure child keyring exists in stateDir so Gate 2 TXT contains the real child_dsa_sha3
            const { keyring } = loadOrCreateServerKeyring(stateDir, kemSuite);
            const childDsaSha3 = hex(sha3(keyring.mlDsaPublic));
            const verifyToken = hex(randomBytes(16));

            const gate1Host = `_elysiumx2-verify.${rootDomain}`;
            const gate2Host = `_elysiumx2-pqc.${rootDomain}`;
            const gate1Record = formatVerifyChallengeRecord(rootDomain, verifyToken);
            const gate2Record = formatDnsAnchorRecord(rootDomain, childDsaSha3, epSha3);

            pendingConfig = {
              mode: body.mode === "standalone" || body.mode === "dual" ? body.mode : "wrap",
              rootDomain,
              endpointFirewall,
              epSha3,
              transport,
              transportValue,
              kemSuite,
              useTpm: Boolean(body.useTpm),
              verifyToken,
              childDsaSha3,
              gate1Record,
              gate2Record,
              ipv6Enabled,
              gate2Ipv6Record:
                ipv6Enabled && endpointFirewall.ep_v6_sha3
                  ? formatIpv6DnsAnchorRecord(
                      rootDomain,
                      endpointFirewall.ep_v6_sha3,
                      endpointFirewall.bound_tcp6_ports ?? [],
                      childDsaSha3,
                    )
                  : null,
            };
            dnsVerified = false;

            // Start hard 2-hour (7200s) DNS verification timeout
            if (dnsTimer) clearTimeout(dnsTimer);
            dnsTimer = setTimeout(() => {
              if (!dnsVerified) {
                void scrubAndClose("2-hour DNS verification timer expired");
              }
            }, dnsTimeoutSeconds * 1000);

            sendJson(res, 200, {
              rootDomain,
              epSha3,
              verifyToken,
              childDsaSha3,
              gate1Host,
              gate2Host,
              gate1Record,
              gate2Record,
              gate1Links: buildThirdPartyDnsLinks(gate1Host),
              gate2Links: buildThirdPartyDnsLinks(gate2Host),
              dnsTimeoutSeconds,
              ipv6Enabled,
              ipv6Status,
              endpointFirewall,
              gate2Ipv6Host: ipv6Enabled ? `_elysiumx2-pqc-v6.${rootDomain}` : null,
              gate2Ipv6Record: pendingConfig.gate2Ipv6Record,
              gate2Ipv6Links: ipv6Enabled ? buildThirdPartyDnsLinks(`_elysiumx2-pqc-v6.${rootDomain}`) : null,
              aaaaLinks: ipv6Enabled
                ? {
                    dnsChecker: `https://dnschecker.org/#AAAA/${encodeURIComponent(rootDomain)}`,
                    googleDig: `https://toolbox.googleapps.com/apps/dig/#AAAA/${encodeURIComponent(rootDomain)}`,
                    mxToolbox: `https://mxtoolbox.com/SuperTool.aspx?action=aaaa%3a${encodeURIComponent(rootDomain)}&run=toolpage`,
                  }
                : null,
            }, cookieHeaders);
            return;
          }

          // 5. First-Run Screen 3: Poll 15 External DNS Resolvers (Gate 1 -> Gate 2)
          if (req.method === "POST" && pathname === "/api/dns-check") {
            if (!pendingConfig) {
              sendJson(res, 400, { error: "Call /api/prepare-dns first" }, cookieHeaders);
              return;
            }
            const result = await checkTwoGateDnsVerification({
              rootDomain: pendingConfig.rootDomain,
              verifyToken: pendingConfig.verifyToken,
              childDsaSha3: pendingConfig.childDsaSha3,
              epSha3: pendingConfig.epSha3,
              quorumRequired: options.dnsQuorumRequired,
              lookupFn: options.dnsLookupFn,
            });
            let ipv6Gate = null;
            const fw = pendingConfig.endpointFirewall;
            if (pendingConfig.ipv6Enabled && fw.ep_v6_sha3) {
              ipv6Gate = await checkIpv6ParallelVerification({
                rootDomain: pendingConfig.rootDomain,
                boundIpv6: fw.bound_ipv6 ?? [],
                tcp6Ports: fw.bound_tcp6_ports ?? [],
                ipv6Sha3: fw.ep_v6_sha3,
                childDsaSha3: pendingConfig.childDsaSha3,
                quorumRequired: options.dnsQuorumRequired,
                lookupFn: options.dnsLookupFn,
                aaaaLookupFn: options.aaaaResolverLookupFn,
              });
            }
            const allPassed = result.allPassed && (!ipv6Gate || ipv6Gate.passed);
            if (allPassed) {
              dnsVerified = true;
              if (dnsTimer) {
                clearTimeout(dnsTimer);
                dnsTimer = null;
              }
            }
            sendJson(res, 200, { ...result, allPassed, ipv6Required: pendingConfig.ipv6Enabled, ipv6: ipv6Gate }, cookieHeaders);
            return;
          }

          // 6. First-Run Screen 4: Issue Tier-2 Child Cert + Generate .py Parent Bundle + Live Green-Lock Self-Test
          if (req.method === "POST" && pathname === "/api/issue") {
            if (!pendingConfig) {
              sendJson(res, 400, { error: "Call /api/prepare-dns first" }, cookieHeaders);
              return;
            }
            // STRICT GATE ENFORCEMENT: refuse issuance until BOTH Gate 1 and Gate 2 DNS records pass quorum
            if (!dnsVerified) {
              sendJson(res, 403, {
                error: "Two-gate ElysiumX2 DNS verification (Gate 1 ownership + Gate 2 PQC anchor) must pass before issuing the Tier-2 child certificate",
                dnsVerified: false,
              }, cookieHeaders);
              return;
            }

            // Generate USB-portable .py Tier-1 Parent Root bundle in ephemeral temp dir
            parentBundle = generateParentBundle({
              rootDomain: pendingConfig.rootDomain,
              endpointFirewall: pendingConfig.endpointFirewall,
              outputDir: ephemeralTls.dir,
              inMemory: true,
            });
            parentBundleBuf = parentBundle.contentBuffer ?? Buffer.from(parentBundle.content, "utf8");
            parentBundleShredded = false;
            downloadCompleted = false;
            expectedDownloadedFilename = parentBundle.downloadedFilename ?? formatDownloadedParentFilename(pendingConfig.rootDomain, parentBundle.shortId);
            ensureScrubTimerStarted();

            // Resolve or generate leaf certificate PEM for wrapping/standalone mode
            const leafChoice = resolveLeafForDomain(pendingConfig.rootDomain, pendingConfig.endpointFirewall);
            const certPath = leafChoice.certPath;

            let listenHost = "127.0.0.1";
            let listenPort = DEFAULT_FALLBACK_TCP_PORT;
            let socketPath: string | undefined;
            if (pendingConfig.transport === "unix") {
              socketPath = pendingConfig.transportValue;
            } else {
              const lastColon = pendingConfig.transportValue.lastIndexOf(":");
              if (lastColon !== -1) {
                listenHost = pendingConfig.transportValue.slice(0, lastColon) || "127.0.0.1";
                listenPort = Number(pendingConfig.transportValue.slice(lastColon + 1)) || DEFAULT_FALLBACK_TCP_PORT;
              }
            }

            const artifacts = generateWrapArtifacts({
              certPath,
              standaloneParentKeyPem: parentBundle.parentKeyPem,
              domain: pendingConfig.rootDomain,
              upstreamUrl: options.upstreamUrl ?? "http://127.0.0.1:80",
              listenHost,
              listenPort,
              socketPath,
              endpointFirewall: pendingConfig.endpointFirewall,
              stateDir,
              rootDir,
              kemSuite: pendingConfig.kemSuite,
            });

            // Live local Green-Lock + v1 fallback self-test using a temporary Unix socket responder
            const testSockPath = path.join(ephemeralTls.dir, "selftest.sock");
            const testServer = await startWrapperServer({
              ...artifacts.config,
              socketPath: testSockPath,
              tlsMode: false,
            });
            const selfTestChecks: Array<{ label: string; passed: boolean }> = [];
            try {
              const leafPem = fs.readFileSync(artifacts.leafCertPath, "utf8");
              const pkTls = spkiFromCertificate(leafPem);

              // v2 Green-Lock client over Unix socket
              const v2Client = new PqcTunnelClient("http://localhost", {
                kemSuite: pendingConfig.kemSuite,
                protocolVersion: "v2",
                requireDelegation: true,
                socketPath: testSockPath,
              });
              const v2Conn = await v2Client.connect(pkTls);
              selfTestChecks.push({ label: "Discovery v1+v2 + Endpoint Firewall Policy", passed: Boolean(v2Conn.discovery.ep_sha3 === pendingConfig.epSha3) });
              selfTestChecks.push({ label: "Tier-2 Child Delegation Signature", passed: Boolean(v2Conn.discovery.child_delegation) });
              selfTestChecks.push({ label: "Live Schnorr ZK-PoK + ML-KEM Handshake (v2 Green Lock)", passed: true });
              v2Client.close();

              // v1 Maroon/Green backward-compat client
              const v1Client = new PqcTunnelClient("http://localhost", {
                kemSuite: pendingConfig.kemSuite,
                protocolVersion: "v1",
                socketPath: testSockPath,
              });
              await v1Client.connect(pkTls);
              selfTestChecks.push({ label: "v1 Protocol Backward Compatibility", passed: true });
              v1Client.close();
            } finally {
              await testServer.close();
            }

            issuedArtifactsReady = true;
            restoreWrapperRuntimeOwnership(stateDir);

            sendJson(res, 200, {
              ok: true,
              domain: artifacts.domain,
              leafCert: { certPath: leafChoice.certPath, source: leafChoice.source, keyPath: leafChoice.keyPath ?? null },
              epSha3: artifacts.epSha3,
              dnsAnchorRecord: artifacts.dnsAnchorRecord,
              configPath: artifacts.configPath,
              nginxSnippet: artifacts.nginxSnippet,
              apacheSnippet: artifacts.apacheSnippet,
              caddySnippet: artifacts.caddySnippet,
              selfTestChecks,
              expiresAt: artifacts.delegationPath && fs.existsSync(artifacts.delegationPath) ? (JSON.parse(fs.readFileSync(artifacts.delegationPath, "utf8")) as { valid_until?: string }).valid_until ?? null : null,
              bundleFilename: parentBundle.filename,
              downloadedFilename: expectedDownloadedFilename,
              bundleSha256: parentBundle.sha256,
            }, cookieHeaders);
            return;
          }

          // 7. First-Run Screen 5: Sync 450-second auto-scrub timer display (timer already started at activation; cannot delay expiry)
          if (req.method === "POST" && pathname === "/api/start-scrub-timer") {
            if (!issuedArtifactsReady || !parentBundle) {
              sendJson(res, 400, { error: "Tier-2 issuance and self-test must pass before starting the 450-second scrub timer" }, cookieHeaders);
              return;
            }
            const st = ensureScrubTimerStarted();
            sendJson(res, 200, {
              ok: true,
              scrubTimeoutSeconds,
              remainingSeconds: st.remainingSeconds,
              alreadyRunning: !st.startedNow,
            }, cookieHeaders);
            return;
          }

          // 8. Download Parent .py Bundle directly from mutable RAM Buffer with automatic protected *-downloaded.py filename & download-in-flight protection
          if (req.method === "GET" && pathname === "/api/download-parent") {
            if (!parentBundle || parentBundleShredded || !parentBundleBuf || parentBundleBuf.length === 0) {
              sendJson(res, 410, { error: "Parent .py bundle has already been securely scrubbed from RAM" }, cookieHeaders);
              return;
            }
            const dlName =
              expectedDownloadedFilename ??
              parentBundle.downloadedFilename ??
              formatDownloadedParentFilename(
                phases.policyView?.rootDomain ?? pendingConfig?.rootDomain ?? "domain",
                parentBundle.shortId,
              );
            const buf = parentBundleBuf;
            activeParentDownloads++;
            let finished = false;
            const releaseDownload = (completedCleanly: boolean) => {
              if (finished) return;
              finished = true;
              activeParentDownloads = Math.max(0, activeParentDownloads - 1);
              if (completedCleanly) {
                downloadCompleted = true;
                expectedDownloadedFilename = dlName;
              }
              if (scrubDeferredForDownload && activeParentDownloads === 0) {
                void scrubAndClose("450-second parent .py auto-scrub timer reached 0 (completed after in-flight download flushed)");
              }
            };
            res.once("finish", () => releaseDownload(true));
            res.once("close", () => releaseDownload(false));
            res.writeHead(200, {
              "content-type": "text/x-python; charset=utf-8",
              "content-disposition": `attachment; filename="${dlName}"`,
              "x-elysiumx2-protected-backup-filename": dlName,
              "content-length": buf.length,
              "cache-control": "no-store",
              ...cookieHeaders,
            });
            res.end(buf);
            return;
          }

          // 9. Confirm backup saved -> 3-part proof gate (downloadCompleted + exact *-downloaded.py filename + exact SHA-256)
          if (req.method === "POST" && pathname === "/api/confirm-scrub") {
            const body = await readJsonBody(req);
            if (!body.confirmed) {
              sendJson(res, 400, { error: "Explicit checkbox confirmation is required" }, cookieHeaders);
              return;
            }
            if (parentBundle && !parentBundleShredded) {
              if (!downloadCompleted) {
                sendJson(
                  res,
                  400,
                  {
                    error: "Download must complete cleanly before scrubbing the server RAM copy. Nothing was deleted; the download and 450-second timer remain active.",
                    expectedFilename: expectedDownloadedFilename,
                  },
                  cookieHeaders,
                );
                return;
              }
              const suppliedName = typeof body.verifiedFilename === "string" ? path.basename(body.verifiedFilename.trim()) : "";
              if (!expectedDownloadedFilename || !suppliedName || !matchesExpectedBackupFilename(suppliedName, expectedDownloadedFilename)) {
                sendJson(
                  res,
                  400,
                  {
                    error: `Protected backup filename verification failed. Do not rename the downloaded file; expected "${expectedDownloadedFilename}". Nothing was deleted.`,
                    expectedFilename: expectedDownloadedFilename,
                  },
                  cookieHeaders,
                );
                return;
              }
              const suppliedSha = typeof body.verifiedSha256 === "string" ? body.verifiedSha256.trim().toLowerCase() : "";
              if (!suppliedSha || suppliedSha !== parentBundle.sha256.toLowerCase()) {
                sendJson(
                  res,
                  400,
                  {
                    error: "SHA-256 verification of the downloaded parent .py file is required before scrubbing. Nothing was deleted; the download and 450-second timer remain active.",
                    expectedSha256Prefix: parentBundle.sha256.slice(0, 12),
                  },
                  cookieHeaders,
                );
                return;
              }
            }
            const filename = expectedDownloadedFilename ?? parentBundle?.filename ?? "parent .py bundle";
            sendJson(res, 200, {
              ok: true,
              message: `Multi-pass shredded ${filename}, zeroized Tier-1 parent root keys in RAM, wiped temporary port ${actualPort} TLS cert, and shut down wizard daemon.`,
            }, cookieHeaders);
            setImmediate(() => void scrubAndClose("admin confirmed backup saved & authorized immediate shred"));
            return;
          }

          // --- MODIFY MODE ROUTES ---
          if (req.method === "POST" && pathname === "/api/modify/unsigned-request") {
            if (mode !== "modify" || !discovery.existingInstall.config) {
              sendJson(res, 400, { error: "Modify mode requires an existing installation" }, cookieHeaders);
              return;
            }
            const body = await readJsonBody(req);
            const existing = discovery.existingInstall;
            const cfg = existing.config!;
            const rootDomain = existing.domain ?? "localhost";
            const v6req = splitIpv6Request(body);
            const ipv6Status = await probeIpv6(rootDomain);
            if (v6req.requested && !ipv6Status.detected) {
              sendJson(res, 400, {
                error: IPV6_NOT_DETECTED_MESSAGE,
                ipv6Status,
                ipv6AuthorizationRejected: true,
              }, cookieHeaders);
              return;
            }
            const prevV6 = existing.endpointFirewall?.bound_ipv6 ?? [];
            const useV6 = v6req.requested
              ? (v6req.boundIpv6.length ? v6req.boundIpv6 : ipv6Status.globalAddresses)
              : body.disableIpv6 === true
                ? []
                : prevV6;
            const newFirewall = normalizeEndpointFirewallPolicy({
              root_domain: rootDomain,
              allowed_hosts: Array.isArray(body.allowedHosts) && body.allowedHosts.length ? body.allowedHosts.map(String) : (existing.endpointFirewall?.allowed_hosts ?? [rootDomain]),
              bound_ips: Array.isArray(body.boundIps) ? v6req.ipv4Ips : (existing.endpointFirewall?.bound_ips ?? []),
              bound_ports: Array.isArray(body.boundPorts) ? body.boundPorts.map(Number) : (existing.endpointFirewall?.bound_ports ?? [80, 443]),
              scope: "SESSION_AUTH_ONLY",
              ...(useV6.length
                ? {
                    bound_ipv6: useV6,
                    bound_tcp6_ports:
                      v6req.boundTcp6Ports && v6req.boundTcp6Ports.length
                        ? v6req.boundTcp6Ports
                        : (existing.endpointFirewall?.bound_tcp6_ports ?? ipv6Status.tcp6Ports.map((p) => p.port)),
                  }
                : {}),
            });
            const leafPem = fs.readFileSync(cfg.certPath, "utf8");
            const { keyring } = loadOrCreateServerKeyring(stateDir, cfg.kemSuite ?? "ML-KEM-1024");
            const unsignedDelegation = buildUnsignedDelegationPayload({
              leafCertPem: leafPem,
              keyring,
              domain: rootDomain,
              endpointFirewall: newFirewall,
              parentRootSpkiBase64: existing.childDelegation?.parent_root_spki,
            });
            sendJson(res, 200, { unsignedDelegation }, cookieHeaders);
            return;
          }

          if (req.method === "POST" && pathname === "/api/modify/apply-signed") {
            if (mode !== "modify" || !discovery.existingInstall.config) {
              sendJson(res, 400, { error: "Modify mode requires an existing installation" }, cookieHeaders);
              return;
            }
            const body = await readJsonBody(req);
            // T2: Accept EITHER a full stage-cutover bundle (with staged_child_delegation + successor_anchor_canonical)
            // OR a plain signed ChildDelegation JSON.
            const rawBundle =
              (body.cutoverBundle && typeof body.cutoverBundle === "object"
                ? (body.cutoverBundle as Record<string, unknown>)
                : body.signedDelegation &&
                    typeof body.signedDelegation === "object" &&
                    typeof (body.signedDelegation as Record<string, unknown>).staged_child_delegation === "object"
                  ? (body.signedDelegation as Record<string, unknown>)
                  : typeof body.staged_child_delegation === "object"
                    ? (body as Record<string, unknown>)
                    : null);
            const signed = (rawBundle
              ? rawBundle.staged_child_delegation
              : body.signedDelegation) as ChildDelegation | undefined;
            const bundledSuccessorCanonical =
              rawBundle && typeof rawBundle.successor_anchor_canonical === "string"
                ? rawBundle.successor_anchor_canonical.trim()
                : null;

            if (!signed || typeof signed !== "object") {
              sendJson(res, 400, { error: "signedDelegation or stage-cutover bundle JSON object is required" }, cookieHeaders);
              return;
            }
            const cfg = discovery.existingInstall.config;
            const leafPem = fs.readFileSync(cfg.certPath, "utf8");
            const pkTls = spkiFromCertificate(leafPem);
            const existingSpkiB64 = discovery.existingInstall.childDelegation?.parent_root_spki;
            const trustedParentSpki = existingSpkiB64 ? new Uint8Array(Buffer.from(existingSpkiB64, "base64")) : undefined;

            if (signed.endpoint_firewall?.bound_ipv6?.length) {
              const ipv6Status = await probeIpv6(signed.domain);
              const prevV6 = discovery.existingInstall.endpointFirewall?.bound_ipv6 ?? [];
              const addsV6 = signed.endpoint_firewall.bound_ipv6.some((ip) => !prevV6.includes(ip));
              if (!ipv6Status.detected && addsV6) {
                sendJson(res, 400, {
                  error: IPV6_NOT_DETECTED_MESSAGE,
                  ipv6Status,
                  ipv6AuthorizationRejected: true,
                }, cookieHeaders);
                return;
              }
            }
            const check = verifyChildDelegation(signed, pkTls, Date.now(), { trustedParentSpki });
            if (!check.valid) {
              sendJson(res, 403, { error: "Signed child delegation rejected: " + check.reason }, cookieHeaders);
              return;
            }

            modifyAuthenticated = true;
            modifyAuthMethod = "airgap";
            // T2: Air-gapped flow holds NO parent private key in RAM, so cancel the initial upload timer
            // and do NOT impose the 450-second parent-key scrub timer while waiting on IPFS pinning + DNS propagation.
            if (modifyTimer) {
              clearTimeout(modifyTimer);
              modifyTimer = null;
            }

            const ipfsStatePath = path.join(stateDir, "ipfs-lock-state.json");
            let ipfsState: { cid?: string; epoch?: number; expires_at?: string } | null = null;
            if (fs.existsSync(ipfsStatePath)) {
              try {
                ipfsState = JSON.parse(fs.readFileSync(ipfsStatePath, "utf8")) as { cid?: string; epoch?: number; expires_at?: string };
              } catch {
                ipfsState = null;
              }
            }
            const ipfsLockActive = Boolean(ipfsState?.cid);
            const liveDelegationPath = cfg.delegationPath ?? path.join(stateDir, "child-delegation.json");

            if (ipfsLockActive) {
              // Staged cutover: write to staged-child-delegation.json so live server remains on current epoch.
              const stagedDelegationPath = path.join(stateDir, "staged-child-delegation.json");
              fs.writeFileSync(stagedDelegationPath, JSON.stringify(signed, null, 2) + "\n", { mode: 0o644 });
              restoreWrapperRuntimeOwnership(stateDir);

              // T2: If a full stage-cutover bundle was pasted, verify & stage the matching successor anchor together (Gate A).
              if (bundledSuccessorCanonical) {
                try {
                  const succRes = applySuccessorAnchor(
                    stateDir,
                    new TextEncoder().encode(bundledSuccessorCanonical),
                    Date.now(),
                    { stageOnly: true, expectedDelegation: signed },
                  );
                  restoreWrapperRuntimeOwnership(stateDir);
                  refreshExistingInstall();
                  const dom = succRes.domain || signed.domain;
                  const childFp = succRes.childPubFp || signed.pk_child_dsa_sha3_256;
                  const ep = succRes.epSha3 || signed.ep_sha3 || "";
                  const dnsTxt = `_elysiumx2-pqc.${dom} IN TXT "v=elysiumx2-pqc-v2; alg=${ANCHOR_SIG_ALG}; child_dsa_sha3=${childFp}${ep ? "; ep_sha3=" + ep : ""}; ipfs_cid=${succRes.cid}; ipfs_epoch=${succRes.epoch}; ipfs_exp=${succRes.expiresAt}"`;
                  sendJson(res, 200, {
                    ok: true,
                    staged: true,
                    gateAComplete: true,
                    ipfsLockActive: true,
                    cid: succRes.cid,
                    prevCid: succRes.prevCid,
                    epoch: succRes.epoch,
                    expiresAt: succRes.expiresAt,
                    currentIpfsCid: ipfsState?.cid ?? null,
                    currentIpfsEpoch: ipfsState?.epoch ?? 1,
                    nextIpfsEpoch: succRes.epoch,
                    epSha3: ep || null,
                    childPubFp: childFp,
                    dnsAnchorRecord: dnsTxt,
                    successorAnchorCanonical: bundledSuccessorCanonical,
                    stagedDelegationPath,
                    delegationPath: liveDelegationPath,
                    validUntil: signed.valid_until,
                    message:
                      "Full stage-cutover bundle verified and STAGED (Gate A complete; live server untouched). Pin the successor anchor to IPFS, update DNS TXT with the record below, then click Gate B (or resume later) to promote live.",
                  }, cookieHeaders);
                  return;
                } catch (err) {
                  // Clean up staged delegation if bundled successor failed verification
                  try { fs.unlinkSync(stagedDelegationPath); } catch { /* ignore */ }
                  const status = err instanceof PhaseError ? err.status : 422;
                  sendJson(res, status, { error: err instanceof Error ? err.message : String(err) }, cookieHeaders);
                  return;
                }
              }

              refreshExistingInstall();
              sendJson(res, 200, {
                ok: true,
                staged: true,
                gateAComplete: false,
                ipfsLockActive: true,
                currentIpfsCid: ipfsState?.cid ?? null,
                currentIpfsEpoch: ipfsState?.epoch ?? 1,
                nextIpfsEpoch: (ipfsState?.epoch ?? 1) + 1,
                epSha3: signed.ep_sha3 ?? null,
                childPubFp: signed.pk_child_dsa_sha3_256,
                dnsAnchorRecord: null,
                stagedDelegationPath,
                delegationPath: liveDelegationPath,
                validUntil: signed.valid_until,
                message:
                  "Air-gapped signed Tier-2 child delegation verified and STAGED (live child-delegation.json untouched). Next: pin the epoch+1 IPFS successor anchor, submit it to Gate A (/api/modify/ipfs-successor), update DNS TXT, then promote via Gate B (/api/modify/promote-staged).",
              }, cookieHeaders);
              return;
            }

            fs.writeFileSync(liveDelegationPath, JSON.stringify(signed, null, 2) + "\n", { mode: 0o644 });
            restoreWrapperRuntimeOwnership(stateDir);
            if (signed.endpoint_firewall) {
              cfg.endpointFirewall = signed.endpoint_firewall;
              fs.writeFileSync(path.join(stateDir, "wrapper.json"), JSON.stringify(cfg, null, 2) + "\n", { mode: 0o600 });
            }
            refreshExistingInstall();
            const dnsAnchorRecord = formatDnsAnchorRecord(signed.domain, signed.pk_child_dsa_sha3_256, signed.ep_sha3);

            sendJson(res, 200, {
              ok: true,
              staged: false,
              ipfsLockActive: false,
              currentIpfsCid: null,
              currentIpfsEpoch: null,
              epSha3: signed.ep_sha3 ?? null,
              childPubFp: signed.pk_child_dsa_sha3_256,
              message: "Air-gapped signed Tier-2 child delegation verified and installed. Ephemeral modify daemon shutting down.",
              dnsAnchorRecord,
            }, cookieHeaders);
            setImmediate(() => void scrubAndClose("air-gapped modify completed"));
            return;
          }

          if (req.method === "POST" && pathname === "/api/modify/upload-sign") {
            if (mode !== "modify" || !discovery.existingInstall.config) {
              sendJson(res, 400, { error: "Modify mode requires an existing installation" }, cookieHeaders);
              return;
            }
            const body = await readJsonBody(req);
            let content = typeof body.content === "string" ? body.content : "";
            let rawName = typeof body.filename === "string" ? path.basename(body.filename) : "uploaded-parent.py";
            let serverSidePath: string | null = null;
            if (!content && typeof body.serverPath === "string" && body.serverPath.trim()) {
              // Authenticate with a .py the admin dropped on the server (e.g. /tmp/elysiumx2-parent-upload/)
              serverSidePath = path.resolve(body.serverPath.trim());
              if (!fs.existsSync(serverSidePath) || !fs.statSync(serverSidePath).isFile()) {
                sendJson(res, 400, { error: "serverPath does not point to an existing .py file" }, cookieHeaders);
                return;
              }
              content = fs.readFileSync(serverSidePath, "utf8");
              rawName = path.basename(serverSidePath);
            }
            if (!content) {
              sendJson(res, 400, { error: "Parent .py file content is required" }, cookieHeaders);
              return;
            }

            try {
              const parsed = parseParentBundleContent(content);
              const existingSpkiB64 = discovery.existingInstall.childDelegation?.parent_root_spki;
              if (existingSpkiB64 && parsed.metadata.parent_root_spki !== existingSpkiB64) {
                throw new Error("Uploaded .py parent root key does not match this server's authorized Tier-1 Parent Root");
              }

              // Hold authenticated parent key ONLY in mutable RAM Buffers; never write uploaded copy to disk.
              if (modifyParentKeyBuf) modifyParentKeyBuf.fill(0);
              modifyParentKeyBuf = Buffer.from(parsed.parentKeyPem, "utf8");
              if (modifyHybridSecrets) {
                modifyHybridSecrets.ecdsaSecret.fill(0);
                modifyHybridSecrets.mldsaSeed.fill(0);
              }
              modifyHybridSecrets = extractHybridParentSecretsFromBundle(content);
              modifyAuthMethod = "upload";
              modifyAuthenticated = true;
              startModifyPostAuthTimer();

              // T4: Protect *-downloaded.py everywhere EXCEPT inside the dedicated upload staging folder.
              // Accurately report what happened to the file.
              let shreddedFromDisk = false;
              let diskStatusMessage: string;
              if (serverSidePath) {
                const inStaging = isInsideUploadStagingDir(serverSidePath, uploadDir);
                if (inStaging) {
                  shreddedFromDisk = shredFile(serverSidePath, 3, {
                    allowUploadStagingDir: true,
                    uploadStagingDir: uploadDir,
                  });
                  diskStatusMessage = shreddedFromDisk
                    ? "Staging copy " + rawName + " in " + uploadDir + " was multi-pass shredded from disk; parent key held in RAM only for this session."
                    : "WARNING: Failed to shred staging copy " + rawName + " from " + uploadDir + "; delete it manually. Parent key held in RAM only for this session.";
                } else if (isProtectedBackupFilename(serverSidePath)) {
                  shreddedFromDisk = false;
                  diskStatusMessage =
                    "Protected backup " + rawName + " outside the upload staging folder was NOT deleted from disk; move or remove it offline yourself. Parent key held in RAM only for this session.";
                } else {
                  shreddedFromDisk = shredFile(serverSidePath, 3);
                  diskStatusMessage = shreddedFromDisk
                    ? "Server file " + rawName + " was multi-pass shredded from disk; parent key held in RAM only for this session."
                    : "Server file " + rawName + " could not be shredded from disk; remove it manually. Parent key held in RAM only for this session.";
                }
              } else {
                diskStatusMessage =
                  "Browser-uploaded " + rawName + " was read directly into RAM (never written to server disk) and will be zeroized on Finish or after " + scrubTimeoutSeconds + " seconds.";
              }
              refreshExistingInstall();
              const existing = discovery.existingInstall;
              const ipv6Status = await probeIpv6(existing.domain);
              sendJson(res, 200, {
                ok: true,
                authenticated: true,
                shreddedFromDisk,
                nextStep: "modify-actions",
                message: "Parent .py authenticated. " + diskStatusMessage + " Choose a Modify Action.",
                actions: MODIFY_ACTIONS.map((a) => ({
                  ...a,
                  disabled: a.id === "ipv6" && !ipv6Status.detected,
                  ...(a.id === "ipv6" && !ipv6Status.detected ? { disabledReason: IPV6_NOT_DETECTED_MESSAGE } : {}),
                })),
                currentFirewall: existing.endpointFirewall,
                domain: existing.domain,
                expiresAt: existing.expiresAt,
                dnsAnchorRecord: existing.dnsAnchorRecord,
                ipv6Status,
              }, cookieHeaders);
            } catch (err) {
              sendJson(res, 403, { error: err instanceof Error ? err.message : String(err) }, cookieHeaders);
            }
            return;
          }

          // v2.0.1 Modify Actions Panel: apply a chosen action, re-sign with the authenticated parent key
          if (req.method === "POST" && pathname === "/api/modify/apply-action") {
            if (mode !== "modify" || !discovery.existingInstall.config) {
              sendJson(res, 400, { error: "Modify mode requires an existing installation" }, cookieHeaders);
              return;
            }
            if (!modifyAuthenticated || !modifyParentKeyBuf || modifyParentKeyBuf.length === 0) {
              sendJson(res, 403, {
                error: "Authenticate with your parent .py root certificate (upload) before applying Modify Actions",
              }, cookieHeaders);
              return;
            }
            const body = await readJsonBody(req);
            const action = String(body.action ?? "");
            if (!MODIFY_ACTIONS.some((a) => a.id === action)) {
              sendJson(res, 400, {
                error: "action must be one of: " + MODIFY_ACTIONS.map((a) => a.id).join(", "),
              }, cookieHeaders);
              return;
            }
            const cfg = discovery.existingInstall.config;
            const current = discovery.existingInstall.endpointFirewall;
            const rootDomain = discovery.existingInstall.domain ?? current?.root_domain ?? "localhost";
            const ipv6Status = await probeIpv6(rootDomain);

            const currentV6 = current?.bound_ipv6 ?? [];
            const v6req = splitIpv6Request(body);
            const wantsV6Change = action === "ipv6" || v6req.requested;
            if (wantsV6Change && !ipv6Status.detected && body.disableIpv6 !== true) {
              sendJson(res, 400, {
                error: IPV6_NOT_DETECTED_MESSAGE,
                ipv6Status,
                ipv6AuthorizationRejected: true,
              }, cookieHeaders);
              return;
            }

            const nextHosts =
              action === "subdomains" && Array.isArray(body.allowedHosts) && body.allowedHosts.length
                ? body.allowedHosts.map(String)
                : (current?.allowed_hosts ?? [rootDomain]);
            const nextIps =
              action === "ipv4" && Array.isArray(body.boundIps)
                ? v6req.ipv4Ips
                : (current?.bound_ips ?? []).filter((ip) => !(isIpv6Literal(ip) && !ip.toLowerCase().startsWith("::ffff:")));
            const nextPorts =
              action === "ports" && Array.isArray(body.boundPorts)
                ? body.boundPorts.map(Number)
                : (current?.bound_ports ?? [80, 443]);

            let nextV6 = currentV6;
            let nextTcp6: number[] = current?.bound_tcp6_ports ?? [];
            if (body.disableIpv6 === true) {
              nextV6 = [];
              nextTcp6 = [];
            } else if (action === "ipv6") {
              nextV6 = v6req.boundIpv6.length ? v6req.boundIpv6 : ipv6Status.globalAddresses;
              nextTcp6 =
                v6req.boundTcp6Ports && v6req.boundTcp6Ports.length
                  ? v6req.boundTcp6Ports
                  : ipv6Status.tcp6Ports.length
                    ? ipv6Status.tcp6Ports.map((p) => p.port)
                    : nextPorts;
            }

            const newFirewall = normalizeEndpointFirewallPolicy({
              root_domain: rootDomain,
              allowed_hosts: nextHosts,
              bound_ips: nextIps,
              bound_ports: nextPorts,
              scope: "SESSION_AUTH_ONLY",
              ...(nextV6.length ? { bound_ipv6: nextV6, bound_tcp6_ports: nextTcp6 } : {}),
            });

            const leafPem = fs.readFileSync(cfg.certPath, "utf8");
            const { keyring } = loadOrCreateServerKeyring(stateDir, cfg.kemSuite ?? "ML-KEM-1024");
            const signed = signChildDelegation({
              leafCertPem: leafPem,
              parentKeyPem: modifyParentKeyBuf.toString("utf8"),
              keyring,
              domain: rootDomain,
              endpointFirewall: newFirewall,
              standaloneParentRoot: true,
            });

            const delegationPath = cfg.delegationPath ?? path.join(stateDir, "child-delegation.json");
            const ipfsStatePath = path.join(stateDir, "ipfs-lock-state.json");
            let ipfsState: { alg_suite?: string; cid?: string; epoch?: number; expires_at?: string; validity_days?: number } | null = null;
            if (fs.existsSync(ipfsStatePath)) {
              try {
                ipfsState = JSON.parse(fs.readFileSync(ipfsStatePath, "utf8")) as {
                  alg_suite?: string;
                  cid?: string;
                  epoch?: number;
                  expires_at?: string;
                  validity_days?: number;
                };
              } catch {
                ipfsState = null;
              }
            }
            const ipfsLockActive = Boolean(ipfsState?.cid);
            const baseDnsAnchorRecordV6 = newFirewall.ep_v6_sha3
              ? formatIpv6DnsAnchorRecord(
                  signed.domain,
                  newFirewall.ep_v6_sha3,
                  newFirewall.bound_tcp6_ports ?? [],
                  signed.pk_child_dsa_sha3_256,
                )
              : null;
            // IPv6 parity: when IPFS lock is active the v6 record must carry the (successor) ipfs_cid binding too.
            let dnsAnchorRecordV6 = baseDnsAnchorRecordV6;

            // T3: When IPFS Cybersecurity Lock is active, NEVER overwrite live child-delegation.json or wrapper.json
            // and NEVER emit a DNS record mixing the NEW ep_sha3 with the OLD ipfs_cid.
            if (ipfsLockActive) {
              const stagedDelegationPath = path.join(stateDir, "staged-child-delegation.json");
              fs.writeFileSync(stagedDelegationPath, JSON.stringify(signed, null, 2) + "\n", { mode: 0o644 });
              restoreWrapperRuntimeOwnership(stateDir);

              const currentAnchorFile = path.join(stateDir, ANCHOR_STATE_FILENAME);
              if (modifyHybridSecrets && fs.existsSync(currentAnchorFile)) {
                const curBytes = new Uint8Array(fs.readFileSync(currentAnchorFile));
                const curCid = computeCidV1Raw(curBytes);
                const curAnchor = JSON.parse(Buffer.from(curBytes).toString("utf8")) as SignedIpfsAnchor;
                const validityDays = Math.max(1, Math.min(730, Number(ipfsState?.validity_days ?? 90)));
                const curIssuedMs = Date.parse(curAnchor.payload.issued_at);
                const nowMs = Math.max(Date.now(), Number.isFinite(curIssuedMs) ? curIssuedMs + 1 : 0);
                const issuedAt = new Date(nowMs).toISOString();
                const expiresAt = new Date(nowMs + validityDays * 86_400_000).toISOString();
                const newSubdomains = Array.from(
                  new Set(
                    (newFirewall.allowed_hosts ?? [])
                      .map((h) => h.trim().toLowerCase().replace(/\.$/, ""))
                      .filter((h) => h && h !== rootDomain.toLowerCase()),
                  ),
                ).sort();

                const hybridRoot = hybridParentFromSecrets(
                  new Uint8Array(modifyHybridSecrets.ecdsaSecret),
                  new Uint8Array(modifyHybridSecrets.mldsaSeed),
                );
                let signedAnchorBytes: Uint8Array;
                try {
                  const built = signIpfsAnchor(
                    {
                      alg_suite: ANCHOR_SIG_ALG,
                      child_pub_fp: signed.pk_child_dsa_sha3_256,
                      domain: curAnchor.payload.domain,
                      ep_sha3: signed.ep_sha3 ?? "",
                      ep_v6_sha3: newFirewall.ep_v6_sha3 ?? null,
                      epoch: curAnchor.payload.epoch + 1,
                      expires_at: expiresAt,
                      issued_at: issuedAt,
                      parent_mldsa65_pub_b64: curAnchor.payload.parent_mldsa65_pub_b64,
                      parent_pub_b64: curAnchor.payload.parent_pub_b64,
                      parent_pub_fp: curAnchor.payload.parent_pub_fp,
                      prev_cid: curCid,
                      private_ports_salted_hash: curAnchor.payload.private_ports_salted_hash ?? null,
                      protocol_version: ANCHOR_PROTOCOL_VERSION,
                      subdomains: newSubdomains,
                    },
                    hybridRoot,
                  );
                  signedAnchorBytes = canonicalJsonBytes(built);
                } finally {
                  zeroizeHybridParentRoot(hybridRoot);
                }

                const succRes = applySuccessorAnchor(stateDir, signedAnchorBytes, nowMs, {
                  stageOnly: true,
                  expectedDelegation: signed,
                });
                restoreWrapperRuntimeOwnership(stateDir);
                if (baseDnsAnchorRecordV6) {
                  dnsAnchorRecordV6 = appendIpfsBindingToDnsRecord(baseDnsAnchorRecordV6, {
                    cid: succRes.cid,
                    expiresAt: succRes.expiresAt,
                    epoch: succRes.epoch,
                  });
                }
                const dom = succRes.domain || signed.domain;
                const childFp = succRes.childPubFp || signed.pk_child_dsa_sha3_256;
                const ep = succRes.epSha3 || signed.ep_sha3 || "";
                const dnsAnchorRecord = `_elysiumx2-pqc.${dom} IN TXT "v=elysiumx2-pqc-v2; alg=${ANCHOR_SIG_ALG}; child_dsa_sha3=${childFp}${ep ? "; ep_sha3=" + ep : ""}; ipfs_cid=${succRes.cid}; ipfs_epoch=${succRes.epoch}; ipfs_exp=${succRes.expiresAt}"`;
                modifyAppliedCount += 1;
                refreshExistingInstall();
                sendJson(res, 200, {
                  ok: true,
                  action,
                  staged: true,
                  gateAComplete: true,
                  ipfsLockActive: true,
                  appliedCount: modifyAppliedCount,
                  message:
                    "Action '" + action + "' STAGED with matching epoch+" + succRes.epoch + " IPFS successor anchor (live server untouched). Pin the successor anchor to IPFS, publish the updated DNS TXT record (contains NEW ep_sha3 + NEW ipfs_cid), then run Gate B (/api/modify/promote-staged) to promote live.",
                  endpointFirewall: newFirewall,
                  epSha3: ep || null,
                  epV6Sha3: newFirewall.ep_v6_sha3 ?? null,
                  cid: succRes.cid,
                  prevCid: succRes.prevCid,
                  epoch: succRes.epoch,
                  expiresAt: succRes.expiresAt,
                  validUntil: signed.valid_until,
                  dnsAnchorRecord,
                  dnsAnchorRecordV6,
                  successorAnchorCanonical: Buffer.from(signedAnchorBytes).toString("utf8"),
                  stagedDelegationPath,
                  delegationPath,
                  ipv6Status,
                }, cookieHeaders);
                return;
              }

              // Legacy Ed25519-only .py without embedded hybrid secrets: stage delegation only and omit DNS record until Gate A matches
              modifyAppliedCount += 1;
              refreshExistingInstall();
              sendJson(res, 200, {
                ok: true,
                action,
                staged: true,
                gateAComplete: false,
                ipfsLockActive: true,
                appliedCount: modifyAppliedCount,
                message:
                  "Action '" + action + "' STAGED (live server untouched). Because IPFS Lock is active and no hybrid parent keys were present in this bundle, sign and submit a matching epoch+1 successor anchor via Gate A (/api/modify/ipfs-successor) before updating DNS.",
                endpointFirewall: newFirewall,
                epSha3: signed.ep_sha3 ?? null,
                epV6Sha3: newFirewall.ep_v6_sha3 ?? null,
                validUntil: signed.valid_until,
                dnsAnchorRecord: null,
                dnsAnchorRecordV6,
                stagedDelegationPath,
                delegationPath,
                ipv6Status,
              }, cookieHeaders);
              return;
            }

            fs.writeFileSync(delegationPath, JSON.stringify(signed, null, 2) + "\n", { mode: 0o644 });
            restoreWrapperRuntimeOwnership(stateDir);
            cfg.endpointFirewall = newFirewall;
            fs.writeFileSync(path.join(stateDir, "wrapper.json"), JSON.stringify(cfg, null, 2) + "\n", { mode: 0o600 });
            const dnsAnchorRecord = formatDnsAnchorRecord(signed.domain, signed.pk_child_dsa_sha3_256, signed.ep_sha3);
            refreshExistingInstall();
            fs.writeFileSync(
              path.join(stateDir, "dns-anchor.txt"),
              dnsAnchorRecord + "\n" + (dnsAnchorRecordV6 ? dnsAnchorRecordV6 + "\n" : ""),
              { mode: 0o644 },
            );
            discovery.existingInstall = detectExistingInstallation(stateDir);
            modifyAppliedCount += 1;

            sendJson(res, 200, {
              ok: true,
              action,
              staged: false,
              ipfsLockActive: false,
              appliedCount: modifyAppliedCount,
              message:
                (action === "rotate"
                  ? "Tier-2 Child Certificate rotated (fresh issued_at / valid_until) and re-signed by the parent .py root."
                  : "Action '" + action + "' applied and the Endpoint-Bound Tier-2 Child Certificate re-signed by the parent .py root.") +
                " Live Unix-socket responder picks up the new delegation automatically." +
                (dnsAnchorRecordV6 ? " Update the _elysiumx2-pqc and _elysiumx2-pqc-v6 DNS TXT anchors." : " Update the _elysiumx2-pqc DNS TXT anchor."),
              endpointFirewall: newFirewall,
              epSha3: signed.ep_sha3 ?? null,
              epV6Sha3: newFirewall.ep_v6_sha3 ?? null,
              validUntil: signed.valid_until,
              dnsAnchorRecord,
              dnsAnchorRecordV6,
              delegationPath,
              ipv6Status,
            }, cookieHeaders);
            return;
          }

          // v2.0.1: finish Modify Mode -> zeroize RAM parent key, shred leftovers, shut down daemon
          if (req.method === "POST" && pathname === "/api/modify/finish") {
            if (mode !== "modify") {
              sendJson(res, 400, { error: "Modify mode requires an existing installation" }, cookieHeaders);
              return;
            }
            sendJson(res, 200, {
              ok: true,
              appliedCount: modifyAppliedCount,
              message: "Modify session finished: parent root key zeroized from RAM, temporary daemon TLS cert wiped, ephemeral modify daemon shut down.",
            }, cookieHeaders);
            setImmediate(() => void scrubAndClose("modify actions finished; parent key zeroized"));
            return;
          }

          if (req.method === "POST" && pathname === "/api/modify/search-upload") {
            const searchedDirs = [uploadDir, "/tmp", os.homedir()];
            const found = searchParentBundles(searchedDirs);
            sendJson(res, 200, { found, searchedDirs }, cookieHeaders);
            return;
          }


          // ================= 8-PHASE HYBRID PQC + OPTIONAL IPFS CYBERSECURITY LOCK =================
          if (pathname.startsWith("/api/phases/")) {
            if (mode !== "first-run" && pathname !== "/api/phases/status") {
              sendJson(res, 400, { error: "Phase endpoints are only available in first-run mode" }, cookieHeaders);
              return;
            }
            try {
              if (pathname === "/api/phases/status") {
                sendJson(res, 200, phases.status(), cookieHeaders);
                return;
              }
              // Phase 1: policy & security profile (no keys exist yet)
              if (req.method === "POST" && pathname === "/api/phases/policy") {
                const body = await readJsonBody(req);
                const rootDomain = String(body.rootDomain ?? "").trim().toLowerCase().replace(/^\*\./, "");
                const v6req = splitIpv6Request(body);
                const ipv6Status = await probeIpv6(rootDomain || null);
                if (v6req.requested && !ipv6Status.detected) {
                  sendJson(res, 400, { error: IPV6_NOT_DETECTED_MESSAGE, ipv6Status, ipv6AuthorizationRejected: true }, cookieHeaders);
                  return;
                }
                const ipv6Enabled = v6req.requested && ipv6Status.detected;
                const boundPorts = Array.isArray(body.boundPorts) ? body.boundPorts.map(Number) : [80, 443];
                const v6 = ipv6Enabled
                  ? {
                      bound_ipv6: v6req.boundIpv6.length ? v6req.boundIpv6 : ipv6Status.globalAddresses,
                      bound_tcp6_ports:
                        v6req.boundTcp6Ports && v6req.boundTcp6Ports.length
                          ? v6req.boundTcp6Ports
                          : ipv6Status.tcp6Ports.length
                            ? ipv6Status.tcp6Ports.map((p) => p.port)
                            : boundPorts,
                    }
                  : null;
                if (body.portShield !== undefined || body.port_shield !== undefined) {
                  const rawShield = (body.portShield ?? body.port_shield) as Record<string, unknown>;
                  portShieldConfig = normalizePortShieldConfig({
                    ...(rawShield && typeof rawShield === "object" ? rawShield : { enabled: rawShield === true }),
                    banLogPath:
                      (rawShield && typeof rawShield === "object" && (rawShield.banLogPath ?? rawShield.ban_log_path)) ||
                      (rawShield && typeof rawShield === "object" && rawShield.enabled === true
                        ? path.join(stateDir, "port-shield-bans.log")
                        : undefined),
                  });
                }
                const input: PhasePolicyInput = {
                  rootDomain,
                  allowedHosts: Array.isArray(body.allowedHosts) ? body.allowedHosts.map(String) : undefined,
                  boundIps: v6req.ipv4Ips,
                  boundPorts,
                  privatePorts: Array.isArray(body.privatePorts) ? body.privatePorts.map(Number) : [],
                  validity: (body.validity as string | number | undefined) ?? "90d",
                  ipfsLockEnabled: body.ipfsLockEnabled === true,
                  ipfsWarningAcknowledged: body.ipfsWarningAcknowledged === true,
                  kemSuite: body.kemSuite === "ML-KEM-768" ? "ML-KEM-768" : "ML-KEM-1024",
                  mode: body.mode === "standalone" || body.mode === "dual" ? body.mode : "wrap",
                  transport: body.transport === "tcp" ? "tcp" : "unix",
                  transportValue: typeof body.transportValue === "string" ? body.transportValue : undefined,
                  useTpm: Boolean(body.useTpm),
                };
                const out = phases.setPolicy(input, v6);
                (out as Record<string, unknown>).portShield = portShieldConfigToSaved(portShieldConfig);
                (out as Record<string, unknown>).portShieldFirewall = firewallDetection;
                if (dnsTimer) clearTimeout(dnsTimer);
                dnsTimer = setTimeout(() => {
                  if (!phases.gate2Passed) void scrubAndClose("2-hour DNS verification timer expired");
                }, dnsTimeoutSeconds * 1000);
                sendJson(res, 200, { ...out, ipv6Enabled, ipv6Status, dnsTimeoutSeconds }, cookieHeaders);
                return;
              }
              // Phase 2: Gate 1
              if (req.method === "POST" && pathname === "/api/phases/gate1-check") {
                sendJson(res, 200, await phases.checkGate1(), cookieHeaders);
                return;
              }
              // Phase 3: in-memory keygen + anchor
              if (req.method === "POST" && pathname === "/api/phases/keygen") {
                sendJson(res, 200, phases.keygen(), cookieHeaders);
                return;
              }
              if (req.method === "GET" && pathname === "/api/phases/anchor-download") {
                const dl = phases.anchorDownload();
                res.writeHead(200, {
                  "content-type": "application/json",
                  "content-disposition": 'attachment; filename="' + ANCHOR_DOWNLOAD_FILENAME + '"',
                  "content-length": dl.bytes.length,
                  "x-elysiumx2-anchor-cid": dl.cid,
                  "cache-control": "no-store",
                  ...cookieHeaders,
                });
                res.end(Buffer.from(dl.bytes));
                return;
              }
              // Phase 4: pinning
              if (req.method === "POST" && pathname === "/api/phases/ipfs-pin") {
                const body = await readJsonBody(req);
                const out = await phases.pin({
                  pinataJwt: typeof body.pinataJwt === "string" && body.pinataJwt ? body.pinataJwt : undefined,
                  filebaseToken: typeof body.filebaseToken === "string" && body.filebaseToken ? body.filebaseToken : undefined,
                  manualCid: typeof body.manualCid === "string" && body.manualCid ? body.manualCid : undefined,
                });
                sendJson(res, out.pinVerified ? 200 : 424, out, cookieHeaders);
                return;
              }
              // Phase 5: Gate 2
              if (req.method === "POST" && pathname === "/api/phases/gate2-prepare") {
                sendJson(res, 200, phases.prepareGate2(), cookieHeaders);
                return;
              }
              if (req.method === "POST" && pathname === "/api/phases/gate2-check") {
                const out = await phases.checkGate2();
                if (out.gate2Passed) {
                  if (dnsTimer) {
                    clearTimeout(dnsTimer);
                    dnsTimer = null;
                  }
                  // T8: Start a fixed deadline immediately when Gate 2 passes so abandoned parent keys
                  // in RAM are guaranteed to be zeroized and the daemon shut down if the user closes the page.
                  if (!gate2PostPassTimer && !issuedArtifactsReady) {
                    gate2DeadlineAt = Date.now() + postGate2TimeoutSeconds * 1000;
                    gate2PostPassTimer = setTimeout(() => {
                      if (!issuedArtifactsReady) {
                        void scrubAndClose("Post-Gate-2 activation deadline expired; parent keys zeroized");
                      }
                    }, postGate2TimeoutSeconds * 1000);
                  }
                }
                sendJson(res, 200, {
                  ...out,
                  postGate2DeadlineSeconds: out.gate2Passed ? postGate2TimeoutSeconds : null,
                  postGate2DeadlineAt: gate2DeadlineAt,
                }, cookieHeaders);
                return;
              }
              // Phase 6 + 7: custody export, issuance, activation
              if (req.method === "POST" && pathname === "/api/phases/activate") {
                if (!phases.gate2Passed || !phases.policyView || !phases.childKeyring) {
                  sendJson(res, 403, { error: "Gate 2 DNS anchor must be verified before activation" }, cookieHeaders);
                  return;
                }
                const pol = phases.policyView;
                const leafChoice = resolveLeafForDomain(pol.rootDomain, pol.endpointFirewall);

                // Pre-activation Taproot coherence gate: refuse activation if taproot-merge.json PQC hashes mismatch childKeyring
                const taprootCheck = checkTaprootKeyringCoherence(stateDir, phases.childKeyring, leafChoice.certPath);
                if (taprootCheck.present && !taprootCheck.ok) {
                  sendJson(res, 409, { error: taprootCheck.reason ?? "taproot PQC key mismatch" }, cookieHeaders);
                  return;
                }
                const taprootWarnings = taprootCheck.metadata
                  ? checkTaprootSubdomainBindingWarnings(
                      taprootCheck.metadata,
                      pol.endpointFirewall.allowed_hosts ?? [pol.rootDomain],
                      [...(pol.endpointFirewall.bound_ips ?? []), ...(pol.endpointFirewall.bound_ipv6 ?? [])],
                    )
                  : [];

                const bundle = phases.exportParent({ inMemory: true });
                parentBundle = bundle;
                parentBundleBuf = bundle.contentBuffer ?? Buffer.from(bundle.content, "utf8");
                parentBundleShredded = false;
                downloadCompleted = false;
                expectedDownloadedFilename =
                  bundle.downloadedFilename ?? formatDownloadedParentFilename(pol.rootDomain, bundle.hybridParentPubFp);
                if (gate2PostPassTimer) {
                  clearTimeout(gate2PostPassTimer);
                  gate2PostPassTimer = null;
                  gate2DeadlineAt = null;
                }
                // Hard 450-second scrub timer starts IMMEDIATELY at activation (not waiting for Screen 5).
                ensureScrubTimerStarted();

                // Persist the RAM-generated Tier-2 child keyring (created only after Gate 1)
                persistServerKeyring(stateDir, phases.childKeyring);
                const certPath = leafChoice.certPath;
                const socketPath = pol.transport === "unix" ? pol.transportValue ?? DEFAULT_UNIX_SOCKET_PATH : undefined;
                const fw = pol.endpointFirewall;
                const hybridFields: HybridDelegationFields = {
                  expires_at: phases.expiresAt!,
                  alg_suite: ANCHOR_SIG_ALG,
                  protocol_version: ANCHOR_PROTOCOL_VERSION,
                  bound_ips: fw.bound_ips,
                  bound_ports: fw.bound_ports,
                  ...(fw.bound_ipv6 ? { bound_ipv6: fw.bound_ipv6, bound_tcp6_ports: fw.bound_tcp6_ports ?? [] } : {}),
                  ...(pol.ipfsLockEnabled && phases.cid ? { ipfs_cid: phases.cid, ipfs_epoch: phases.epoch } : {}),
                };
                const leafPem = fs.readFileSync(certPath, "utf8");
                const signedDelegation = signChildDelegationHybrid({
                  leafCertPem: leafPem,
                  parentKeyPem: bundle.parentKeyPem,
                  keyring: phases.childKeyring,
                  domain: pol.rootDomain,
                  validDays: pol.validityDays,
                  now: new Date(phases.issuedAt!),
                  endpointFirewall: fw,
                  standaloneParentRoot: true,
                  hybridFields,
                });
                const artifacts = generateWrapArtifacts({
                  certPath,
                  preSignedDelegation: signedDelegation,
                  domain: pol.rootDomain,
                  upstreamUrl: options.upstreamUrl ?? "http://127.0.0.1:80",
                  socketPath,
                  endpointFirewall: fw,
                  stateDir,
                  rootDir,
                  kemSuite: pol.kemSuite,
                });
                phases.persistRuntimeState();
                {
                  // Persist optional ElysiumX² Port Shield config into wrapper.json (loaded by `serve`).
                  const cfgPath = path.join(stateDir, "wrapper.json");
                  const cfg = JSON.parse(fs.readFileSync(cfgPath, "utf8")) as Record<string, unknown>;
                  cfg.port_shield = portShieldConfigToSaved(portShieldConfig);
                  fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2) + "\n", { mode: 0o600 });
                }

                const testSockPath = path.join(ephemeralTls.dir, "selftest-phases.sock");
                const testServer = await startWrapperServer({ ...artifacts.config, socketPath: testSockPath, tlsMode: false });
                const selfTestChecks: Array<{ label: string; passed: boolean }> = [];
                try {
                  const pkTls = spkiFromCertificate(fs.readFileSync(artifacts.leafCertPath, "utf8"));
                  const v2Client = new PqcTunnelClient("http://localhost", {
                    kemSuite: pol.kemSuite,
                    protocolVersion: "v2",
                    requireDelegation: true,
                    socketPath: testSockPath,
                  });
                  const v2Conn = await v2Client.connect(pkTls);
                  selfTestChecks.push({ label: "Discovery v1+v2 + Endpoint Firewall Policy", passed: v2Conn.discovery.ep_sha3 === pol.epSha3 });
                  selfTestChecks.push({ label: "Tier-2 Child Delegation Signature (hybrid fields)", passed: Boolean(v2Conn.discovery.child_delegation) });
                  selfTestChecks.push({ label: "Live Schnorr ZK-PoK + ML-KEM Handshake (v2 Green Lock)", passed: true });
                  v2Client.close();
                  const v1Client = new PqcTunnelClient("http://localhost", { kemSuite: pol.kemSuite, protocolVersion: "v1", socketPath: testSockPath });
                  await v1Client.connect(pkTls);
                  selfTestChecks.push({ label: "v1 Protocol Backward Compatibility", passed: true });
                  v1Client.close();
                  if (pol.ipfsLockEnabled && phases.anchorBytes) {
                    const mirror = await new Promise<{ status: number; body: Buffer }>((resolve, reject) => {
                      const r = http.request({ socketPath: testSockPath, path: "/.well-known/elysiumx2-anchor", method: "GET" }, (resp) => {
                        const chunks: Buffer[] = [];
                        resp.on("data", (c: Buffer) => chunks.push(c));
                        resp.on("end", () => resolve({ status: resp.statusCode ?? 0, body: Buffer.concat(chunks) }));
                      });
                      r.on("error", reject);
                      r.end();
                    });
                    selfTestChecks.push({
                      label: "Local anchor mirror /.well-known/elysiumx2-anchor bit-for-bit",
                      passed: mirror.status === 200 && mirror.body.equals(Buffer.from(phases.anchorBytes)),
                    });
                  }
                } finally {
                  await testServer.close();
                }
                phases.markActivated();
                issuedArtifactsReady = true;
                dnsVerified = true;
                const provisionCommand = "sudo elysiumx2-pqc-certbot provision-user --state-dir " + stateDir;
                let provisionResult: ReturnType<typeof provisionServiceUser> | null = null;
                if (!options.skipProvisionUser && typeof process.getuid === "function" && process.getuid() === 0) {
                  try {
                    provisionResult = provisionServiceUser({ stateDir });
                  } catch {
                    provisionResult = null;
                  }
                }
                // Ownership lifecycle: root-written runtime files must be readable by the unprivileged serve user.
                restoreWrapperRuntimeOwnership(stateDir);
                sendJson(res, 200, {
                  provisionCommand,
                  provisionResult,
                  ok: selfTestChecks.every((c) => c.passed),
                  phase: 7,
                  leafCert: { certPath: leafChoice.certPath, source: leafChoice.source, keyPath: leafChoice.keyPath ?? null },
                  domain: artifacts.domain,
                  epSha3: artifacts.epSha3,
                  dnsAnchorRecord: phases.gate2Record ?? artifacts.dnsAnchorRecord,
                  configPath: artifacts.configPath,
                  nginxSnippet: artifacts.nginxSnippet,
                  apacheSnippet: artifacts.apacheSnippet,
                  caddySnippet: artifacts.caddySnippet,
                  tls13NginxSnippet: renderTls13NginxSnippet(socketPath ?? DEFAULT_UNIX_SOCKET_PATH),
                  tls13ApacheSnippet: renderTls13ApacheSnippet(socketPath ?? DEFAULT_UNIX_SOCKET_PATH),
                  tls13CaddySnippet: renderTls13CaddySnippet(socketPath ?? DEFAULT_UNIX_SOCKET_PATH),
                  selfTestChecks,
                  ipfsLockEnabled: pol.ipfsLockEnabled,
                  portShield: portShieldConfigToSaved(portShieldConfig),
                  portShieldFirewall: firewallDetection,
                  portShieldSnippets: portShieldConfig.enabled
                    ? generatePortShieldSnippets({
                        boundPorts: Array.from(new Set([...(fw.bound_ports ?? []), ...(fw.bound_tcp6_ports ?? [])])),
                        maxHandshakesPerMin: portShieldConfig.maxHandshakesPerMin,
                        banMinutes: portShieldConfig.banMinutes,
                        strikeThreshold: portShieldConfig.strikeThreshold,
                        banLogPath: portShieldConfig.banLogPath ?? PORT_SHIELD_DEFAULT_BAN_LOG,
                        detectedFirewall:
                          portShieldConfig.firewallMode && portShieldConfig.firewallMode !== "auto"
                            ? portShieldConfig.firewallMode
                            : firewallDetection,
                      })
                    : null,
                  cid: phases.cid,
                  expiresAt: phases.expiresAt,
                  bundleFilename: bundle.filename,
                  downloadedFilename: expectedDownloadedFilename,
                  bundleSha256: bundle.sha256,
                  taprootWarnings,
                  scrubTimeoutSeconds,
                }, cookieHeaders);
                return;
              }
              sendJson(res, 404, { error: "Unknown phase endpoint" }, cookieHeaders);
              return;
            } catch (err) {
              if (err instanceof PhaseError) {
                sendJson(res, err.status, { error: err.message, phase: phases.phase }, cookieHeaders);
                return;
              }
              throw err;
            }
          }

          // Modify Mode Gate A: verify & apply/stage an offline-signed successor IPFS anchor (prev_cid chaining)
          if (req.method === "POST" && pathname === "/api/modify/ipfs-successor") {
            if (mode !== "modify") {
              sendJson(res, 400, { error: "Modify mode requires an existing installation" }, cookieHeaders);
              return;
            }
            const body = await readJsonBody(req);
            // Gate A resume: when a parent-signed staged delegation is already on disk (keyless resume path),
            // the successor anchor itself is hybrid-parent-signed and is verified against the stored parent
            // public keys + the staged delegation inside applySuccessorAnchor(), so no parent key in RAM is
            // needed. Otherwise (live, non-staged successor application) parent authentication is required.
            const stagedDelForGateA = path.join(stateDir, "staged-child-delegation.json");
            let keylessGateAResume = false;
            if (!modifyAuthenticated && fs.existsSync(stagedDelForGateA)) {
              try {
                const sd = JSON.parse(fs.readFileSync(stagedDelForGateA, "utf8")) as ChildDelegation;
                const cfgV = discovery.existingInstall.config;
                if (cfgV) {
                  const pkV = spkiFromCertificate(fs.readFileSync(cfgV.certPath, "utf8"));
                  const spkiB64 = discovery.existingInstall.childDelegation?.parent_root_spki;
                  const chk = verifyChildDelegation(sd, pkV, Date.now(), {
                    trustedParentSpki: spkiB64 ? new Uint8Array(Buffer.from(spkiB64, "base64")) : undefined,
                  });
                  keylessGateAResume = chk.valid;
                }
              } catch {
                keylessGateAResume = false;
              }
            }
            if (!modifyAuthenticated && !keylessGateAResume) {
              sendJson(res, 403, { error: "Parent .py authentication is required before applying a successor anchor (no verified parent-signed staged delegation is pending on disk)" }, cookieHeaders);
              return;
            }
            if (typeof body.successorAnchor !== "string" || !body.successorAnchor.trim()) {
              sendJson(res, 400, { error: "successorAnchor (canonical anchor JSON text) is required" }, cookieHeaders);
              return;
            }
            try {
              const stagedDelPath = path.join(stateDir, "staged-child-delegation.json");
              let stagedDel: ChildDelegation | null = null;
              if (fs.existsSync(stagedDelPath)) {
                stagedDel = JSON.parse(fs.readFileSync(stagedDelPath, "utf8")) as ChildDelegation;
              }
              const diskDelPath = discovery.existingInstall.config?.delegationPath ?? path.join(stateDir, "child-delegation.json");
              const diskDel: ChildDelegation | null = fs.existsSync(diskDelPath)
                ? (JSON.parse(fs.readFileSync(diskDelPath, "utf8")) as ChildDelegation)
                : null;
              const activeOrStagedDel = stagedDel ?? diskDel;

              const result = applySuccessorAnchor(
                stateDir,
                new TextEncoder().encode(body.successorAnchor.trim()),
                Date.now(),
                {
                  stageOnly: Boolean(stagedDel) && body.stageOnly !== false,
                  expectedDelegation: stagedDel ?? null,
                  expectedEpSha3: stagedDel?.ep_sha3 ?? null,
                  expectedChildPubFp: stagedDel?.pk_child_dsa_sha3_256 ?? null,
                },
              );
              restoreWrapperRuntimeOwnership(stateDir);

              if (typeof body.pinnedCid === "string" && body.pinnedCid.trim() && body.pinnedCid.trim() !== result.cid) {
                sendJson(res, 422, {
                  error: `Pinned IPFS CID mismatch: expected ${result.cid} but got ${body.pinnedCid.trim()}`,
                }, cookieHeaders);
                return;
              }

              modifyAppliedCount++;
              refreshExistingInstall();
              // Build DNS TXT strictly from verified successor anchor + staged/on-disk delegation (NEVER stale startup discovery)
              const dom = result.domain || activeOrStagedDel?.domain || discovery.existingInstall.domain || "localhost";
              const childFp = result.childPubFp || activeOrStagedDel?.pk_child_dsa_sha3_256 || "";
              const ep = result.epSha3 || activeOrStagedDel?.ep_sha3 || "";
              const dnsTxt = `_elysiumx2-pqc.${dom} IN TXT "v=elysiumx2-pqc-v2; alg=${ANCHOR_SIG_ALG}; child_dsa_sha3=${childFp}${ep ? "; ep_sha3=" + ep : ""}; ipfs_cid=${result.cid}; ipfs_epoch=${result.epoch}; ipfs_exp=${result.expiresAt}"`;
              // IPv6 parity: when the staged/active delegation binds IPv6, also return the updated
              // _elysiumx2-pqc-v6 record carrying the successor ipfs_cid.
              const gateAFw = activeOrStagedDel?.endpoint_firewall ?? diskDel?.endpoint_firewall ?? null;
              const dnsAnchorRecordV6 = gateAFw?.ep_v6_sha3
                ? appendIpfsBindingToDnsRecord(
                    formatIpv6DnsAnchorRecord(
                      dom,
                      gateAFw.ep_v6_sha3,
                      gateAFw.bound_tcp6_ports ?? [],
                      childFp || activeOrStagedDel?.pk_child_dsa_sha3_256 || "",
                    ),
                    { cid: result.cid, expiresAt: result.expiresAt, epoch: result.epoch },
                  )
                : null;
              sendJson(res, 200, {
                ok: true,
                staged: result.staged,
                cid: result.cid,
                prevCid: result.prevCid,
                epoch: result.epoch,
                expiresAt: result.expiresAt,
                epSha3: ep || null,
                childPubFp: childFp,
                dnsAnchorRecord: dnsTxt,
                dnsAnchorRecordV6,
                note: result.staged
                  ? "Gate A passed: successor anchor verified and staged. Update _elysiumx2-pqc." + dom + " DNS TXT with this record, then call /api/modify/promote-staged (Gate B) to atomically promote live."
                  : "Pin the successor anchor to IPFS and update ipfs_cid / ipfs_exp / ipfs_epoch in _elysiumx2-pqc." + dom + ".",
              }, cookieHeaders);
            } catch (err) {
              const status = err instanceof PhaseError ? err.status : 422;
              sendJson(res, status, { error: err instanceof Error ? err.message : String(err) }, cookieHeaders);
            }
            return;
          }

          // Modify Mode Gate B: verify DNS propagation (when requested/configured) and atomically promote staged delegation + staged IPFS anchor
          if (req.method === "POST" && pathname === "/api/modify/promote-staged") {
            if (mode !== "modify" || !discovery.existingInstall.config) {
              sendJson(res, 400, { error: "Modify mode requires an existing installation" }, cookieHeaders);
              return;
            }
            const stagedDelPath = path.join(stateDir, "staged-child-delegation.json");
            if (!fs.existsSync(stagedDelPath)) {
              sendJson(res, 409, { error: "No staged-child-delegation.json found to promote" }, cookieHeaders);
              return;
            }
            const body = await readJsonBody(req);
            const stagedDel = JSON.parse(fs.readFileSync(stagedDelPath, "utf8")) as ChildDelegation;
            // T2: Resuming Gate B on a later wizard run needs NO parent private key in RAM because we
            // cryptographically re-verify the parent-signed staged delegation against the live trusted parent SPKI.
            const cfgForVerify = discovery.existingInstall.config;
            const leafPemForVerify = fs.readFileSync(cfgForVerify.certPath, "utf8");
            const pkTlsForVerify = spkiFromCertificate(leafPemForVerify);
            const existingSpkiForVerify = discovery.existingInstall.childDelegation?.parent_root_spki;
            const trustedSpkiForVerify = existingSpkiForVerify
              ? new Uint8Array(Buffer.from(existingSpkiForVerify, "base64"))
              : undefined;
            const stagedDelCheck = verifyChildDelegation(stagedDel, pkTlsForVerify, Date.now(), {
              trustedParentSpki: trustedSpkiForVerify,
            });
            if (!stagedDelCheck.valid) {
              sendJson(res, 403, { error: "Staged child delegation failed pre-promotion verification: " + stagedDelCheck.reason }, cookieHeaders);
              return;
            }
            const ipfsStatePath = path.join(stateDir, "ipfs-lock-state.json");
            const ipfsLockActive = fs.existsSync(ipfsStatePath);
            const stagedAnchorMetaPath = path.join(stateDir, "staged-ipfs-anchor-meta.json");
            let stagedAnchorMeta: { cid?: string; epoch?: number; expires_at?: string } | null = null;
            if (ipfsLockActive) {
              if (!fs.existsSync(stagedAnchorMetaPath)) {
                sendJson(res, 409, {
                  error: "Gate A incomplete: IPFS Cybersecurity Lock is active, so a verified successor anchor must be submitted to /api/modify/ipfs-successor before promoting.",
                }, cookieHeaders);
                return;
              }
              stagedAnchorMeta = JSON.parse(fs.readFileSync(stagedAnchorMetaPath, "utf8")) as { cid?: string; epoch?: number; expires_at?: string };
            }

            // Gate B: DNS verification runs BY DEFAULT (system resolver, or the configured dnsLookupFn);
            // it is skipped only when the caller explicitly passes skipDnsCheck: true.
            const shouldCheckDns = body.skipDnsCheck !== true;
            if (shouldCheckDns) {
              const hostName = `_elysiumx2-pqc.${stagedDel.domain}`;
              let txtRecords: string[] = [];
              if (options.dnsLookupFn) {
                txtRecords = await options.dnsLookupFn("8.8.8.8", hostName);
              } else {
                try {
                  const rows = await dns.resolveTxt(hostName);
                  txtRecords = rows.map((r) => r.join(""));
                } catch {
                  txtRecords = [];
                }
              }
              const joined = txtRecords.join(" ");
              const hasEp = !stagedDel.ep_sha3 || joined.includes(stagedDel.ep_sha3);
              const hasCid = !stagedAnchorMeta?.cid || joined.includes(stagedAnchorMeta.cid);
              // IPv6 parity: when the staged delegation binds IPv6, _elysiumx2-pqc-v6 must publish the new ipv6_sha3
              // (and the new ipfs_cid when the IPFS lock is active).
              const stagedV6 = stagedDel.endpoint_firewall?.ep_v6_sha3 ?? null;
              let hasV6 = true;
              if (stagedV6) {
                const hostV6 = `_elysiumx2-pqc-v6.${stagedDel.domain}`;
                let txtV6: string[] = [];
                if (options.dnsLookupFn) {
                  txtV6 = await options.dnsLookupFn("8.8.8.8", hostV6);
                } else {
                  try {
                    txtV6 = (await dns.resolveTxt(hostV6)).map((r) => r.join(""));
                  } catch {
                    txtV6 = [];
                  }
                }
                const joinedV6 = txtV6.join(" ");
                hasV6 = joinedV6.includes(stagedV6) && (!stagedAnchorMeta?.cid || joinedV6.includes(stagedAnchorMeta.cid));
              }
              if (!hasEp || !hasCid || !hasV6) {
                sendJson(res, 409, {
                  error: "Gate B DNS verification failed: live DNS TXT record does not yet contain the new ep_sha3 and new ipfs_cid" + (stagedV6 ? " (and _elysiumx2-pqc-v6 must contain the new ipv6_sha3" + (stagedAnchorMeta?.cid ? " + new ipfs_cid" : "") + ")" : "") + ". Live server remains untouched.",
                  expectedIpv6Sha3: stagedV6,
                  expectedEpSha3: stagedDel.ep_sha3 ?? null,
                  expectedIpfsCid: stagedAnchorMeta?.cid ?? null,
                }, cookieHeaders);
                return;
              }
            }

            // T9: Re-verify staged pair and execute journaled rename sequence with crash recovery
            const cfg = discovery.existingInstall.config;
            const liveDelegationPath = cfg.delegationPath ?? path.join(stateDir, "child-delegation.json");
            let promotedAnchor: StoredLockState | null = null;
            try {
              const promoted = promoteStagedCutoverWithJournal({
                stateDir,
                liveDelegationPath,
                wrapperConfig: cfg as unknown as Record<string, unknown>,
              });
              promotedAnchor = promoted.promotedAnchor;
              // Restore service-user ownership on the renamed root-written runtime files (wrapper.json etc.)
              restoreWrapperRuntimeOwnership(stateDir);
            } catch (err) {
              const status = err instanceof PhaseError ? err.status : 422;
              sendJson(res, status, { error: err instanceof Error ? err.message : String(err) }, cookieHeaders);
              return;
            }
            refreshExistingInstall();
            let reloadResult: { webServer: string | null; wrapper: string | null } | null = null;
            if (body.reloadWrapper !== false) {
              try {
                reloadResult = tryReloadWebServer({ reloadWrapper: true });
              } catch {
                reloadResult = null;
              }
            }
            modifyAppliedCount++;
            sendJson(res, 200, {
              ok: true,
              promoted: true,
              domain: stagedDel.domain,
              epSha3: stagedDel.ep_sha3 ?? null,
              cid: promotedAnchor?.cid ?? null,
              epoch: promotedAnchor?.epoch ?? null,
              delegationPath: liveDelegationPath,
              reloaded: reloadResult,
              message: "Gate B passed: staged delegation and IPFS successor anchor atomically promoted live.",
            }, cookieHeaders);
            return;
          }

          sendJson(res, 404, { error: "Not found" }, cookieHeaders);
        } catch (err) {
          if (!res.headersSent) {
            sendJson(res, 500, { error: err instanceof Error ? err.message : String(err) });
          }
        }
      })();
    },
  );

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(chosenPort, host, () => {
      server.off("error", reject);
      resolve();
    });
  });

  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : chosenPort;
  const displayHost =
    host === "0.0.0.0"
      ? (discovery.ips.find((i) => i.publicRoutable)?.address ?? "127.0.0.1")
      : host;
  const url = `https://${displayHost}:${actualPort}/?token=${sessionToken}`;
  const sshTunnelCommand = `ssh -L ${actualPort}:127.0.0.1:${actualPort} root@${displayHost}`;

  // In Modify Mode, start the strict 600-second (10-minute) upload/auth hard timeout immediately,
  // UNLESS a parent-signed staged cutover is already pending on disk: resuming it via the keyless
  // Gate A / Gate B path needs no parent key, so the auth timer must not kill the daemon mid-resume.
  const pendingAtStartup = mode === "modify" ? getPendingStagedCutover() : null;
  const keylessResumePending = Boolean(pendingAtStartup && pendingAtStartup.hasStagedDelegation);
  if (mode === "modify" && !keylessResumePending) {
    modifyTimer = setTimeout(() => {
      if (!modifyAuthenticated) {
        void scrubAndClose(modifyUploadTimeoutSeconds + "-second Modify Mode parent .py upload/auth timeout expired");
      }
    }, modifyUploadTimeoutSeconds * 1000);
  }

  return {
    server,
    mode,
    host,
    port: actualPort,
    url,
    token: sessionToken,
    sshTunnelCommand,
    tempDir: ephemeralTls.dir,
    ephemeralCertPath: ephemeralTls.certPath,
    ephemeralKeyPath: ephemeralTls.keyPath,
    dnsTimeoutSeconds,
    scrubTimeoutSeconds,
    modifyUploadTimeoutSeconds,
    isClosed: () => closed,
    getShutdownReason: () => shutdownReason,
    scrubAndClose,
  };
}
