import dns from "node:dns/promises";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { detectEnvironment, type DetectionReport } from "./detect.js";
import {
  isGlobalRoutableIpv6,
  normalizeIpv6,
  type ChildDelegation,
  type EndpointFirewallPolicy,
} from "./delegation.js";
import type { WrapperConfig } from "./wrapper.js";
import type { KemSuite } from "./crypto.js";
import { formatDownloadedParentFilename } from "./parent-bundle.js";

export type ControlPanelKind = "plesk" | "cpanel" | "directadmin" | "webmin";

export interface DetectedControlPanel {
  kind: ControlPanelKind;
  label: string;
  installPath: string;
  defaultPorts: number[];
  detectedPorts: number[];
}

export interface DetectedIpAddress {
  address: string;
  family: "IPv4" | "IPv6";
  iface: string;
  internal: boolean;
  publicRoutable: boolean;
}

export interface DetectedPort {
  port: number;
  protocol: "tcp" | "tcp6";
  address: string;
  category: "web" | "panel" | "rpc" | "mail" | "other";
  label: string;
  process?: string;
}

export interface PortPresetGroup {
  id: string;
  label: string;
  ports: Array<{ port: number; label: string }>;
}

export interface TpmStatus {
  available: boolean;
  devicePath: string | null;
  mode: "tpm2-hardware" | "software-short-ttl";
}

export interface ExistingInstallation {
  installed: boolean;
  stateDir: string;
  configPath: string | null;
  delegationPath: string | null;
  domain: string | null;
  endpointFirewall: EndpointFirewallPolicy | null;
  childDelegation: ChildDelegation | null;
  config: WrapperConfig | null;
  expiresAt: string | null;
  dnsAnchorRecord: string | null;
  leafCert?: {
    path: string;
    subject: string;
    issuer: string;
    validFrom: string;
    validTo: string;
    validityDays: number;
    daysRemaining: number;
    sans: string[];
    expired: boolean;
  } | null;
  renewal?: {
    renewBeforeDays: number;
    validityDays?: number;
    challengeMode?: string;
    staging?: boolean;
    email?: string;
    issuedAt?: string;
    stateDir?: string;
  } | null;
  taprootMerge?: {
    enabled: boolean;
    boundDomain: string;
    boundIpv4: string;
    boundIpv6: string;
    boundPort: string | number;
  } | null;
  ipfsLock?: {
    enabled: boolean;
    cid: string | null;
    epoch: number;
    issuedAt: string | null;
    expiresAt: string | null;
    parentPubFp: string | null;
  } | null;
  portShield?: Record<string, unknown> | null;
  kemSuite?: KemSuite | null;
  transport?: { mode: "unix" | "tcp"; value: string } | null;
  stagedCutover?: {
    pending: boolean;
    stagedEpSha3: string | null;
    stagedAnchorCid: string | null;
    stagedAnchorEpoch: number | null;
  };
  expectedBackupFilename?: string | null;
}

export interface CdnCheckResult {
  domain: string;
  dnsIps: string[];
  hostIps: string[];
  behindCdnProxy: boolean;
  warning: string | null;
}

export interface FullDiscoveryReport extends DetectionReport {
  ips: DetectedIpAddress[];
  listeningPorts: DetectedPort[];
  controlPanels: DetectedControlPanel[];
  virtualHosts: string[];
  tpm: TpmStatus;
  existingInstall: ExistingInstallation;
  portPresets: PortPresetGroup[];
  defaultSocketPath: string;
}

export const DEFAULT_UNIX_SOCKET_PATH = "/run/elysiumx2-pqc/wrapper.sock";
export const DEFAULT_FALLBACK_TCP_PORT = 41943;

export const PORT_PRESET_GROUPS: PortPresetGroup[] = [
  {
    id: "web",
    label: "Standard Web (HTTP / HTTPS)",
    ports: [
      { port: 80, label: "HTTP (80)" },
      { port: 443, label: "HTTPS (443)" },
    ],
  },
  {
    id: "panels",
    label: "Server Control Panels (Plesk / cPanel / DirectAdmin / Webmin)",
    ports: [
      { port: 8443, label: "Plesk HTTPS (8443)" },
      { port: 8880, label: "Plesk HTTP (8880)" },
      { port: 2082, label: "cPanel HTTP (2082)" },
      { port: 2083, label: "cPanel HTTPS (2083)" },
      { port: 2086, label: "WHM HTTP (2086)" },
      { port: 2087, label: "WHM HTTPS (2087)" },
      { port: 2222, label: "DirectAdmin (2222)" },
      { port: 10000, label: "Webmin (10000)" },
    ],
  },
  {
    id: "rpc",
    label: "Encrypted API & RPC Ports",
    ports: [
      { port: 8444, label: "Alt HTTPS (8444)" },
      { port: 9443, label: "Alt HTTPS (9443)" },
      { port: 8545, label: "JSON-RPC HTTP (8545)" },
      { port: 8546, label: "JSON-RPC WS (8546)" },
      { port: 50051, label: "gRPC (50051)" },
      { port: 3000, label: "App / API Gateway (3000)" },
      { port: 8000, label: "App / API Gateway (8000)" },
      { port: 8080, label: "HTTP Alt / API (8080)" },
    ],
  },
  {
    id: "mail",
    label: "Encrypted Mail / Submission",
    ports: [
      { port: 465, label: "SMTPS (465)" },
      { port: 587, label: "SMTP Submission (587)" },
      { port: 993, label: "IMAPS (993)" },
      { port: 995, label: "POP3S (995)" },
    ],
  },
];

const PORT_LABELS = new Map<number, { category: DetectedPort["category"]; label: string }>([
  [80, { category: "web", label: "HTTP" }],
  [443, { category: "web", label: "HTTPS" }],
  [8443, { category: "panel", label: "Plesk HTTPS" }],
  [8880, { category: "panel", label: "Plesk HTTP" }],
  [2082, { category: "panel", label: "cPanel HTTP" }],
  [2083, { category: "panel", label: "cPanel HTTPS" }],
  [2086, { category: "panel", label: "WHM HTTP" }],
  [2087, { category: "panel", label: "WHM HTTPS" }],
  [2222, { category: "panel", label: "DirectAdmin" }],
  [10000, { category: "panel", label: "Webmin" }],
  [8444, { category: "rpc", label: "Alt HTTPS" }],
  [9443, { category: "rpc", label: "Alt HTTPS" }],
  [8545, { category: "rpc", label: "JSON-RPC HTTP" }],
  [8546, { category: "rpc", label: "JSON-RPC WS" }],
  [50051, { category: "rpc", label: "gRPC" }],
  [3000, { category: "rpc", label: "API Gateway" }],
  [8000, { category: "rpc", label: "API Gateway" }],
  [8080, { category: "rpc", label: "HTTP Alt / API" }],
  [465, { category: "mail", label: "SMTPS" }],
  [587, { category: "mail", label: "SMTP Submission" }],
  [993, { category: "mail", label: "IMAPS" }],
  [995, { category: "mail", label: "POP3S" }],
]);

function resolveRoot(rootDir: string, absPath: string): string {
  const cleanRoot = path.resolve(rootDir);
  if (cleanRoot === "/") return path.resolve(absPath);
  return path.join(cleanRoot, absPath.replace(/^\/+/, ""));
}

export function isPublicRoutableIp(address: string): boolean {
  const ip = address.trim().toLowerCase();
  if (!ip) return false;
  if (ip === "127.0.0.1" || ip === "::1" || ip.startsWith("127.")) return false;
  if (ip.startsWith("10.")) return false;
  if (ip.startsWith("192.168.")) return false;
  if (ip.startsWith("169.254.")) return false;
  const m172 = ip.match(/^172\.(\d+)\./);
  if (m172) {
    const second = Number(m172[1]);
    if (second >= 16 && second <= 31) return false;
  }
  if (ip.startsWith("fe80:") || ip.startsWith("fc") || ip.startsWith("fd")) return false;
  return true;
}

export function detectNetworkIps(): DetectedIpAddress[] {
  const interfaces = os.networkInterfaces();
  const out: DetectedIpAddress[] = [];
  const seen = new Set<string>();

  for (const [iface, entries] of Object.entries(interfaces)) {
    if (!entries) continue;
    for (const entry of entries) {
      const family: "IPv4" | "IPv6" = entry.family === "IPv6" ? "IPv6" : "IPv4";
      const addr = entry.address.split("%")[0];
      if (seen.has(addr)) continue;
      seen.add(addr);
      out.push({
        address: addr,
        family,
        iface,
        internal: entry.internal,
        publicRoutable: !entry.internal && isPublicRoutableIp(addr),
      });
    }
  }

  // Sort public routable first, then IPv4 before IPv6
  out.sort((a, b) => {
    if (a.publicRoutable !== b.publicRoutable) return a.publicRoutable ? -1 : 1;
    if (a.internal !== b.internal) return a.internal ? 1 : -1;
    if (a.family !== b.family) return a.family === "IPv4" ? -1 : 1;
    return a.address.localeCompare(b.address);
  });

  return out;
}

function parseProcNetTcp(filePath: string, protocol: "tcp" | "tcp6"): DetectedPort[] {
  if (!fs.existsSync(filePath)) return [];
  const content = fs.readFileSync(filePath, "utf8");
  const lines = content.split(/\r?\n/).slice(1);
  const out: DetectedPort[] = [];

  for (const raw of lines) {
    const parts = raw.trim().split(/\s+/);
    if (parts.length < 4) continue;
    // State 0A = TCP_LISTEN
    if (parts[3] !== "0A") continue;
    const local = parts[1];
    const colon = local.indexOf(":");
    if (colon === -1) continue;
    const portHex = local.slice(colon + 1);
    const port = parseInt(portHex, 16);
    if (!Number.isInteger(port) || port <= 0 || port > 65535) continue;

    const ipHex = local.slice(0, colon);
    let address = protocol === "tcp6" ? "::" : "0.0.0.0";
    if (protocol === "tcp" && ipHex.length === 8) {
      const b0 = parseInt(ipHex.slice(6, 8), 16);
      const b1 = parseInt(ipHex.slice(4, 6), 16);
      const b2 = parseInt(ipHex.slice(2, 4), 16);
      const b3 = parseInt(ipHex.slice(0, 2), 16);
      address = `${b0}.${b1}.${b2}.${b3}`;
    }

    const meta = PORT_LABELS.get(port) ?? { category: "other" as const, label: `TCP ${port}` };
    out.push({
      port,
      protocol,
      address,
      category: meta.category,
      label: meta.label,
    });
  }
  return out;
}

export function detectListeningPorts(rootDir = "/"): DetectedPort[] {
  const byPort = new Map<number, DetectedPort>();

  const tcpPath = resolveRoot(rootDir, "/proc/net/tcp");
  const tcp6Path = resolveRoot(rootDir, "/proc/net/tcp6");
  for (const entry of [...parseProcNetTcp(tcpPath, "tcp"), ...parseProcNetTcp(tcp6Path, "tcp6")]) {
    if (!byPort.has(entry.port)) {
      byPort.set(entry.port, entry);
    }
  }

  // Opportunistically enrich with ss -tlnp on live root
  if (path.resolve(rootDir) === "/") {
    try {
      const ssOut = execFileSync("ss", ["-tlnp"], { encoding: "utf8", timeout: 2000, stdio: ["ignore", "pipe", "ignore"] });
      for (const line of ssOut.split(/\r?\n/).slice(1)) {
        const cols = line.trim().split(/\s+/);
        if (cols.length < 4) continue;
        const localAddr = cols[3];
        const lastColon = localAddr.lastIndexOf(":");
        if (lastColon === -1) continue;
        const port = Number(localAddr.slice(lastColon + 1));
        if (!Number.isInteger(port) || port <= 0 || port > 65535) continue;
        const procMatch = line.match(/users:\(\("([^"]+)"/);
        const existing = byPort.get(port);
        if (existing) {
          if (procMatch && !existing.process) existing.process = procMatch[1];
        } else {
          const meta = PORT_LABELS.get(port) ?? { category: "other" as const, label: `TCP ${port}` };
          byPort.set(port, {
            port,
            protocol: localAddr.includes("[") || localAddr.includes("::") ? "tcp6" : "tcp",
            address: localAddr.slice(0, lastColon),
            category: meta.category,
            label: meta.label,
            ...(procMatch ? { process: procMatch[1] } : {}),
          });
        }
      }
    } catch {
      // ss may not be installed or permitted; /proc/net/tcp is sufficient
    }
  }

  return Array.from(byPort.values()).sort((a, b) => a.port - b.port);
}

export function detectControlPanels(rootDir = "/", listeningPorts: DetectedPort[] = []): DetectedControlPanel[] {
  const portSet = new Set(listeningPorts.map((p) => p.port));
  const candidates: Array<{
    kind: ControlPanelKind;
    label: string;
    paths: string[];
    defaultPorts: number[];
  }> = [
    { kind: "plesk", label: "Plesk", paths: ["/usr/local/psa", "/etc/psa"], defaultPorts: [8443, 8880] },
    { kind: "cpanel", label: "cPanel / WHM", paths: ["/usr/local/cpanel", "/etc/cpanel"], defaultPorts: [2082, 2083, 2086, 2087] },
    { kind: "directadmin", label: "DirectAdmin", paths: ["/usr/local/directadmin"], defaultPorts: [2222] },
    { kind: "webmin", label: "Webmin", paths: ["/etc/webmin"], defaultPorts: [10000] },
  ];

  const detected: DetectedControlPanel[] = [];
  for (const c of candidates) {
    const foundPath = c.paths.find((p) => fs.existsSync(resolveRoot(rootDir, p)));
    const detectedPorts = c.defaultPorts.filter((p) => portSet.has(p));
    if (foundPath || detectedPorts.length > 0) {
      detected.push({
        kind: c.kind,
        label: c.label,
        installPath: foundPath ?? "(port-detected)",
        defaultPorts: c.defaultPorts,
        detectedPorts,
      });
    }
  }
  return detected;
}

export function detectTpm2(rootDir = "/"): TpmStatus {
  for (const dev of ["/dev/tpmrm0", "/dev/tpm0"]) {
    const resolved = resolveRoot(rootDir, dev);
    if (fs.existsSync(resolved)) {
      return {
        available: true,
        devicePath: dev,
        mode: "tpm2-hardware",
      };
    }
  }
  return {
    available: false,
    devicePath: null,
    mode: "software-short-ttl",
  };
}

export function detectExistingInstallation(stateDir = "/etc/elysiumx2-pqc"): ExistingInstallation {
  const configPath = path.join(stateDir, "wrapper.json");
  const delegationPath = path.join(stateDir, "child-delegation.json");

  let config: WrapperConfig | null = null;
  let childDelegation: ChildDelegation | null = null;

  if (fs.existsSync(configPath)) {
    try {
      config = JSON.parse(fs.readFileSync(configPath, "utf8")) as WrapperConfig;
    } catch {
      config = null;
    }
  }

  const effectiveDelegationPath = config?.delegationPath ?? delegationPath;
  if (fs.existsSync(effectiveDelegationPath)) {
    try {
      childDelegation = JSON.parse(fs.readFileSync(effectiveDelegationPath, "utf8")) as ChildDelegation;
    } catch {
      childDelegation = null;
    }
  }

  const installed = Boolean(config || childDelegation);
  const endpointFirewall = childDelegation?.endpoint_firewall ?? config?.endpointFirewall ?? null;
  const domain = childDelegation?.domain ?? endpointFirewall?.root_domain ?? config?.domain ?? null;

  let leafCert: ExistingInstallation["leafCert"] = null;
  const certFile = config?.certPath && fs.existsSync(config.certPath)
    ? config.certPath
    : fs.existsSync(path.join(stateDir, "leaf-cert.pem"))
      ? path.join(stateDir, "leaf-cert.pem")
      : null;
  if (certFile) {
    try {
      const pem = fs.readFileSync(certFile, "utf8");
      const firstPem = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/)?.[0] ?? pem;
      const x = new crypto.X509Certificate(firstPem);
      const validFrom = new Date(x.validFrom);
      const validTo = new Date(x.validTo);
      const validityDays = Math.max(1, Math.round((validTo.getTime() - validFrom.getTime()) / 86_400_000));
      const daysRemaining = Math.round(((validTo.getTime() - Date.now()) / 86_400_000) * 100) / 100;
      const sans = (x.subjectAltName ?? "")
        .split(",")
        .map((s) => s.trim())
        .filter((s) => s.startsWith("DNS:"))
        .map((s) => s.slice(4));
      leafCert = {
        path: certFile,
        subject: x.subject.replace(/\n/g, ", "),
        issuer: x.issuer.replace(/\n/g, ", "),
        validFrom: validFrom.toISOString(),
        validTo: validTo.toISOString(),
        validityDays,
        daysRemaining,
        sans,
        expired: daysRemaining <= 0,
      };
    } catch {
      leafCert = null;
    }
  }

  let ipfsLock: ExistingInstallation["ipfsLock"] = null;
  const ipfsPath = path.join(stateDir, "ipfs-lock-state.json");
  if (fs.existsSync(ipfsPath)) {
    try {
      const st = JSON.parse(fs.readFileSync(ipfsPath, "utf8")) as {
        cid?: string;
        epoch?: number;
        issued_at?: string;
        expires_at?: string;
        parent_pub_fp?: string;
      };
      ipfsLock = {
        enabled: Boolean(st.cid),
        cid: st.cid ?? null,
        epoch: typeof st.epoch === "number" ? st.epoch : 1,
        issuedAt: st.issued_at ?? null,
        expiresAt: st.expires_at ?? null,
        parentPubFp: st.parent_pub_fp ?? null,
      };
    } catch {
      ipfsLock = null;
    }
  }

  let taprootMerge: ExistingInstallation["taprootMerge"] = null;
  const tmCandidates = [
    ...(certFile ? [path.join(path.dirname(certFile), "taproot-merge.json")] : []),
    path.join(stateDir, "taproot-merge.json"),
  ];
  for (const tmf of tmCandidates) {
    if (fs.existsSync(tmf)) {
      try {
        const tm = JSON.parse(fs.readFileSync(tmf, "utf8")) as {
          bound_domain?: string;
          bound_ipv4?: string;
          bound_ipv6?: string;
          bound_port?: string | number;
        };
        if (tm.bound_domain) {
          taprootMerge = {
            enabled: true,
            boundDomain: tm.bound_domain,
            boundIpv4: tm.bound_ipv4 ?? "",
            boundIpv6: tm.bound_ipv6 ?? "",
            boundPort: tm.bound_port ?? 443,
          };
          break;
        }
      } catch {
        // ignore
      }
    }
  }

  let renewal: ExistingInstallation["renewal"] = null;
  if (domain) {
    const safeDom = domain.replace(/[^a-z0-9.-]/gi, "_");
    const renCandidates = [
      path.join(stateDir, "certs", safeDom, "renewal.json"),
      path.join(stateDir, "certs", domain, "renewal.json"),
    ];
    for (const rf of renCandidates) {
      if (fs.existsSync(rf)) {
        try {
          const r = JSON.parse(fs.readFileSync(rf, "utf8")) as Record<string, unknown>;
          renewal = {
            renewBeforeDays: typeof r.renewBeforeDays === "number" ? r.renewBeforeDays : 14,
            validityDays: typeof r.validityDays === "number" ? r.validityDays : undefined,
            challengeMode: typeof r.challengeMode === "string" ? r.challengeMode : undefined,
            staging: r.staging === true,
            email: typeof r.email === "string" ? r.email : undefined,
            issuedAt: typeof r.issuedAt === "string" ? r.issuedAt : undefined,
            stateDir: typeof r.stateDir === "string" ? r.stateDir : undefined,
          };
          break;
        } catch {
          // ignore
        }
      }
    }
  }

  let stagedCutover: ExistingInstallation["stagedCutover"] = {
    pending: false,
    stagedEpSha3: null,
    stagedAnchorCid: null,
    stagedAnchorEpoch: null,
  };
  const stagedDelPath = path.join(stateDir, "staged-child-delegation.json");
  const stagedAnchorMetaPath = path.join(stateDir, "staged-ipfs-anchor-meta.json");
  if (fs.existsSync(stagedDelPath)) {
    try {
      const sd = JSON.parse(fs.readFileSync(stagedDelPath, "utf8")) as { ep_sha3?: string };
      let stagedCid: string | null = null;
      let stagedEpoch: number | null = null;
      if (fs.existsSync(stagedAnchorMetaPath)) {
        const sm = JSON.parse(fs.readFileSync(stagedAnchorMetaPath, "utf8")) as { cid?: string; epoch?: number };
        stagedCid = sm.cid ?? null;
        stagedEpoch = typeof sm.epoch === "number" ? sm.epoch : null;
      }
      stagedCutover = {
        pending: true,
        stagedEpSha3: sd.ep_sha3 ?? null,
        stagedAnchorCid: stagedCid,
        stagedAnchorEpoch: stagedEpoch,
      };
    } catch {
      // ignore
    }
  }

  const rawCfg = config as (WrapperConfig & { port_shield?: Record<string, unknown> }) | null;
  const portShield = rawCfg?.port_shield ?? null;
  const kemSuite = config?.kemSuite ?? null;
  const transport: ExistingInstallation["transport"] = config
    ? config.socketPath
      ? { mode: "unix", value: config.socketPath }
      : { mode: "tcp", value: `${config.listenHost}:${config.listenPort}` }
    : null;

  const fpSource = ipfsLock?.parentPubFp
    ?? (childDelegation?.parent_root_spki
      ? crypto.createHash("sha256").update(Buffer.from(childDelegation.parent_root_spki, "base64")).digest("hex")
      : null);
  const expectedBackupFilename =
    domain && fpSource ? formatDownloadedParentFilename(domain, fpSource) : null;

  return {
    installed,
    stateDir,
    configPath: config ? configPath : null,
    delegationPath: childDelegation ? effectiveDelegationPath : null,
    domain,
    endpointFirewall,
    childDelegation,
    config,
    expiresAt: childDelegation?.valid_until ?? null,
    leafCert,
    renewal,
    taprootMerge,
    ipfsLock,
    portShield,
    kemSuite,
    transport,
    stagedCutover,
    expectedBackupFilename,
    dnsAnchorRecord: (() => {
      if (!domain || !childDelegation?.pk_child_dsa_sha3_256) return null;
      const ipfsSuffix = ipfsLock?.cid
        ? `; ipfs_cid=${ipfsLock.cid}${ipfsLock.epoch ? "; ipfs_epoch=" + ipfsLock.epoch : ""}${ipfsLock.expiresAt ? "; ipfs_exp=" + ipfsLock.expiresAt : ""}`
        : "";
      return `_elysiumx2-pqc.${domain} IN TXT "v=elysiumx2-pqc-v2; child_dsa_sha3=${childDelegation.pk_child_dsa_sha3_256}${childDelegation.ep_sha3 ? "; ep_sha3=" + childDelegation.ep_sha3 : ""}${ipfsSuffix}"`;
    })(),
  };
}

export async function checkDomainCdnProxy(domain: string, hostIps?: string[]): Promise<CdnCheckResult> {
  const localIps = hostIps ?? detectNetworkIps().filter((i) => !i.internal).map((i) => i.address);
  const dnsIps: string[] = [];
  try {
    const v4 = await dns.resolve4(domain).catch(() => [] as string[]);
    const v6 = await dns.resolve6(domain).catch(() => [] as string[]);
    dnsIps.push(...v4, ...v6);
  } catch {
    // ignore DNS failures
  }

  const localSet = new Set(localIps.map((i) => i.toLowerCase()));
  const anyMatch = dnsIps.some((ip) => localSet.has(ip.toLowerCase()));
  const behindCdnProxy = dnsIps.length > 0 && localIps.length > 0 && !anyMatch;

  return {
    domain,
    dnsIps,
    hostIps: localIps,
    behindCdnProxy,
    warning: behindCdnProxy
      ? `DNS A/AAAA for ${domain} (${dnsIps.join(", ")}) does not match this server's local IPs (${localIps.join(", ")}). If you are behind a CDN/proxy (e.g. Cloudflare), include the edge/origin IPs you want authorized in the Endpoint Firewall.`
      : null,
  };
}

/**
 * Parse a comma-separated list of ports or port ranges (e.g. "80, 443, 8444, 9000-9002").
 */
export function parsePortList(input: string): number[] {
  const ports = new Set<number>();
  for (const rawPart of input.split(/[,\s]+/)) {
    const part = rawPart.trim();
    if (!part) continue;
    const rangeMatch = part.match(/^(\d+)-(\d+)$/);
    if (rangeMatch) {
      const start = Number(rangeMatch[1]);
      const end = Number(rangeMatch[2]);
      if (start < 1 || end > 65535 || start > end || end - start > 100) {
        throw new Error(`Invalid port range: ${part} (max 100 ports per range)`);
      }
      for (let p = start; p <= end; p++) ports.add(p);
    } else {
      const p = Number(part);
      if (!Number.isInteger(p) || p < 1 || p > 65535) {
        throw new Error(`Invalid port number: ${part}`);
      }
      ports.add(p);
    }
  }
  return Array.from(ports).sort((a, b) => a - b);
}

export const IPV6_NOT_DETECTED_MESSAGE =
  "No IPv6 detected on this server/domain — ensure IPv6 and an AAAA record are running before attempting to add IPv6 authorization.";

export interface Ipv6Status {
  detected: boolean;
  globalAddresses: string[];
  aaaaRecords: string[];
  tcp6Ports: DetectedPort[];
  reason: string;
  rootDomain: string | null;
  message: string | null;
}

export type AaaaLookupFn = (domain: string) => Promise<string[]>;

/** Global routable IPv6 addresses on host interfaces (excludes ::1 and link-local fe80::/10, plus ULA/multicast). */
export function detectGlobalIpv6Addresses(interfaces?: NodeJS.Dict<os.NetworkInterfaceInfo[]>): string[] {
  const ifaces = interfaces ?? os.networkInterfaces();
  const out = new Set<string>();
  for (const entries of Object.values(ifaces)) {
    if (!entries) continue;
    for (const entry of entries) {
      if (String(entry.family) !== "IPv6" && String(entry.family) !== "6") continue;
      const addr = entry.address.split("%")[0].toLowerCase();
      if (entry.internal) continue;
      if (isGlobalRoutableIpv6(addr)) out.add(normalizeIpv6(addr));
    }
  }
  return Array.from(out).sort();
}

/** Active tcp6 listening ports bound on IPv6 (/proc/net/tcp6 + ss -6 -tulpn on the live root). */
export function detectTcp6ListeningPorts(rootDir = "/"): DetectedPort[] {
  const byPort = new Map<number, DetectedPort>();
  for (const entry of parseProcNetTcp(resolveRoot(rootDir, "/proc/net/tcp6"), "tcp6")) {
    if (!byPort.has(entry.port)) byPort.set(entry.port, entry);
  }
  if (path.resolve(rootDir) === "/") {
    try {
      const ssOut = execFileSync("ss", ["-6", "-tulpn"], {
        encoding: "utf8",
        timeout: 2000,
        stdio: ["ignore", "pipe", "ignore"],
      });
      for (const line of ssOut.split(/\r?\n/).slice(1)) {
        const cols = line.trim().split(/\s+/);
        if (cols.length < 5) continue;
        const proto = cols[0];
        if (!proto.startsWith("tcp")) continue;
        const state = cols[1];
        if (state !== "LISTEN") continue;
        const localAddr = cols[4];
        const lastColon = localAddr.lastIndexOf(":");
        if (lastColon === -1) continue;
        const port = Number(localAddr.slice(lastColon + 1));
        if (!Number.isInteger(port) || port <= 0 || port > 65535) continue;
        // Only IPv6 sockets: [::]:443, [::1]:x, [2001:db8::1]:x or raw :::
        if (!(localAddr.includes("[") || localAddr.includes("::") || (localAddr.match(/:/g) ?? []).length > 1)) continue;
        const procMatch = line.match(/users:\(\("([^"]+)"/);
        const existing = byPort.get(port);
        if (existing) {
          if (procMatch && !existing.process) existing.process = procMatch[1];
        } else {
          const meta = PORT_LABELS.get(port) ?? { category: "other" as const, label: `TCP ${port}` };
          byPort.set(port, {
            port,
            protocol: "tcp6",
            address: localAddr.slice(0, lastColon),
            category: meta.category,
            label: meta.label,
            ...(procMatch ? { process: procMatch[1] } : {}),
          });
        }
      }
    } catch {
      // ss may not be installed; /proc/net/tcp6 is sufficient
    }
  }
  return Array.from(byPort.values()).sort((a, b) => a.port - b.port);
}

const defaultAaaaLookup: AaaaLookupFn = async (domain) => {
  try {
    return await dns.resolve6(domain);
  } catch {
    return [];
  }
};

/**
 * Strict IPv6 auto-detection gate (v2.0.1).
 * detected === true only when the host has at least one global routable IPv6 address AND
 * (when a root domain is known) the domain publishes at least one AAAA record.
 */
export async function detectIpv6Status(
  options: {
    rootDir?: string;
    rootDomain?: string | null;
    aaaaLookupFn?: AaaaLookupFn;
    interfaces?: NodeJS.Dict<os.NetworkInterfaceInfo[]>;
  } = {},
): Promise<Ipv6Status> {
  const rootDir = options.rootDir ?? "/";
  const rootDomain = options.rootDomain ? options.rootDomain.trim().toLowerCase().replace(/^\*\./, "") : null;
  const globalAddresses = detectGlobalIpv6Addresses(options.interfaces);
  const tcp6Ports = detectTcp6ListeningPorts(rootDir);
  let aaaaRecords: string[] = [];
  if (rootDomain) {
    const lookup = options.aaaaLookupFn ?? defaultAaaaLookup;
    try {
      aaaaRecords = Array.from(new Set((await lookup(rootDomain)).map((a) => normalizeIpv6(a)))).sort();
    } catch {
      aaaaRecords = [];
    }
  }

  const reasons: string[] = [];
  if (!globalAddresses.length) reasons.push("no global routable IPv6 address on host interfaces");
  if (rootDomain && !aaaaRecords.length) reasons.push(`no AAAA record published for ${rootDomain}`);
  const detected = reasons.length === 0;
  let reason: string;
  if (detected) {
    reason = rootDomain
      ? `IPv6 active: ${globalAddresses.length} global IPv6 address(es), ${aaaaRecords.length} AAAA record(s), ${tcp6Ports.length} tcp6 listening port(s)`
      : `Global IPv6 address detected on host (${globalAddresses.length}); AAAA record will be checked once the root domain is entered`;
  } else {
    reason = IPV6_NOT_DETECTED_MESSAGE + " (" + reasons.join("; ") + ")";
  }
  return {
    detected,
    globalAddresses,
    aaaaRecords,
    tcp6Ports,
    reason,
    rootDomain,
    message: detected ? null : IPV6_NOT_DETECTED_MESSAGE,
  };
}

export function discoverEnvironment(options: { root?: string; stateDir?: string } = {}): FullDiscoveryReport {
  const rootDir = options.root ?? "/";
  const stateDir = options.stateDir ?? "/etc/elysiumx2-pqc";
  const base = detectEnvironment({ root: rootDir });
  const ips = detectNetworkIps();
  const listeningPorts = detectListeningPorts(rootDir);
  const controlPanels = detectControlPanels(rootDir, listeningPorts);
  const tpm = detectTpm2(rootDir);
  const existingInstall = detectExistingInstallation(stateDir);

  const vhostSet = new Set<string>();
  for (const ws of base.webServers) {
    for (const d of ws.directives) {
      for (const name of d.serverNames) {
        if (name && name !== "_" && name !== "localhost") vhostSet.add(name.toLowerCase());
      }
    }
  }
  for (const cert of base.certificates) {
    for (const san of cert.subjectAltNames) {
      if (san && san !== "localhost") vhostSet.add(san.toLowerCase());
    }
  }

  return {
    ...base,
    ips,
    listeningPorts,
    controlPanels,
    virtualHosts: Array.from(vhostSet).sort(),
    tpm,
    existingInstall,
    portPresets: PORT_PRESET_GROUPS,
    defaultSocketPath: DEFAULT_UNIX_SOCKET_PATH,
  };
}
