import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import https from "node:https";
import path from "node:path";
import tls from "node:tls";
import { URL } from "node:url";
import { x25519 } from "@noble/curves/ed25519.js";
import {
  concat,
  decodeUtf8,
  equal,
  extractLeafCertPem,
  fromBase64,
  fromHex,
  hex,
  pkTlsSha3Hex,
  randomBytes,
  sha3,
  spkiFromCertificate,
  toBase64,
  uint64be,
  utf8,
  zeroize,
} from "./bytes.js";
import {
  PROTOCOL_ID,
  SyncMachine,
  aeadOpen,
  aeadSeal,
  deriveHybridKeys,
  deriveSsTls,
  envelopeNonce,
  generateBrowserKeyring,
  kemDecapsulate,
  kemEncapsulate,
  loadOrCreateServerKeyring,
  readExistingKeyringSuite,
  signBrowserBinding,
  signServerHandshakeFields,
  signServerWrapBinding,
  syncMac,
  tunnelAad,
  verifyBrowserBackup,
  verifyBrowserBinding,
  verifyServerHandshakeFields,
  verifyServerWrapBinding,
  zeroizeHybridSecrets,
  zeroizeServerKeyring,
  type AeadSuite,
  type BrowserKeyring,
  type HybridSecrets,
  type KemSuite,
  type ServerKeyring,
  type SyncState,
} from "./crypto.js";
import {
  PROTOCOL_V2_ID,
  computeEndpointBindingContext,
  createZkPossessionProof,
  endpointFirewallHash,
  extractDomainFromCert,
  formatDnsAnchorRecord,
  matchesAllowedHost,
  matchesBoundIp,
  matchesBoundIpv6,
  isIpv6Literal,
  normalizeEndpointFirewallPolicy,
  signZkBinding,
  verifyChildDelegation,
  verifyZkBinding,
  verifyZkPossessionProof,
  type ChildDelegation,
  type EndpointFirewallPolicy,
  type ZkPossessionProof,
} from "./delegation.js";

import { ANCHOR_STATE_FILENAME, ANCHOR_WELL_KNOWN_PATH as ANCHOR_MIRROR_PATH, PARENT_HYBRID_STATE_FILENAME, computeCidV1Raw } from "./ipfs-anchor.js";


/** Clean DNS lookup hostname for the Gate 2 anchor TXT record. */
export function dnsAnchorHostname(domain: string): string {
  return "_elysiumx2-pqc." + domain.trim().toLowerCase().replace(/^\*\./, "");
}

export const HYBRID_PARENT_PUB_FILENAME = "hybrid-parent-pub.json";

/**
 * Public hybrid Tier-1 Parent Root keys for the discovery document. Sources (public material only):
 * ipfs-lock-state.json (IPFS lock active), hybrid-parent-pub.json (hybrid parent, lock off), or the
 * signed anchor mirror itself. Returns null when no hybrid parent is active (legacy installs).
 */
function loadHybridParentPublicKeys(stateDir: string): { parent_pub_b64: string; parent_mldsa65_pub_b64: string } | null {
  const candidates: Array<() => Record<string, unknown> | null> = [
    () => {
      const f = path.join(stateDir, PARENT_HYBRID_STATE_FILENAME);
      return fs.existsSync(f) ? (JSON.parse(fs.readFileSync(f, "utf8")) as Record<string, unknown>) : null;
    },
    () => {
      const f = path.join(stateDir, HYBRID_PARENT_PUB_FILENAME);
      return fs.existsSync(f) ? (JSON.parse(fs.readFileSync(f, "utf8")) as Record<string, unknown>) : null;
    },
    () => {
      const f = path.join(stateDir, ANCHOR_STATE_FILENAME);
      if (!fs.existsSync(f)) return null;
      const env = JSON.parse(fs.readFileSync(f, "utf8")) as { payload?: Record<string, unknown> };
      return env.payload ?? null;
    },
  ];
  for (const read of candidates) {
    try {
      const o = read();
      if (!o || typeof o.parent_pub_b64 !== "string" || typeof o.parent_mldsa65_pub_b64 !== "string") continue;
      if (Buffer.from(o.parent_pub_b64, "base64").length !== 33) continue;
      if (Buffer.from(o.parent_mldsa65_pub_b64, "base64").length !== 1952) continue;
      return { parent_pub_b64: o.parent_pub_b64, parent_mldsa65_pub_b64: o.parent_mldsa65_pub_b64 };
    } catch {
      // try next source
    }
  }
  return null;
}

import { PortShield, normalizePortShieldConfig, type PortShieldConfig } from "./port-shield.js";
import { findTaprootMergeForCert, p384UncompressedFromCertificate, type TaprootMergeMetadata } from "./taproot-merge.js";

export const DISCOVERY_PATH = "/.well-known/elysiumx2-pqc";
export const HANDSHAKE_PATH = "/.well-known/elysiumx2-pqc/handshake";
export const TUNNEL_PATH = "/.well-known/elysiumx2-pqc/tunnel";
export const RESYNC_PATH = "/.well-known/elysiumx2-pqc/resync";
export const ZK_CHALLENGE_PATH = "/.well-known/elysiumx2-pqc/zk-challenge";
export const PQC_HEADER_NAME = "x-elysiumx2-pqc";
export const PQC_HEADER_VALUE = "v1; relay=/.well-known/elysiumx2-pqc/handshake";

export interface DiscoveryDocument {
  protocol: typeof PROTOCOL_ID;
  supported_versions: string[];
  pk_tls_sha3_256: string;
  ml_kem_suite: KemSuite;
  ml_kem_pk: string;
  ml_dsa_pk: string;
  binding_sig: string;
  zk_pub_y: string;
  zk_binding_sig: string;
  child_delegation: ChildDelegation | null;
  endpoint_firewall?: EndpointFirewallPolicy | null;
  ep_sha3?: string | null;
  /** Clean DNS lookup hostname `_elysiumx2-pqc.<root_domain>` (browsers query TXT at this name). */
  dns_anchor_record: string;
  /** Full human-readable zone line `_elysiumx2-pqc.<root_domain> IN TXT "..."`. */
  dns_anchor_zone_line?: string;
  /** Hybrid Tier-1 Parent Root public keys (public only), present when hybrid parent / IPFS lock state exists. */
  parent_pub_b64?: string;
  parent_mldsa65_pub_b64?: string;
  aead_suites: AeadSuite[];
  /** Non-sensitive ElysiumX² Port Shield status (optional handshake rate limiter). */
  port_shield?: { enabled: boolean; max_handshakes_per_min: number };
  handshake_path: string;
  /** N10: Advertised handshake security capabilities so clients enforce newer fields once offered. */
  handshake_capabilities?: {
    directional_nonces: boolean;
    x25519_ephemeral: boolean;
    server_hs_sig: boolean;
  };
  tunnel_path: string;
  resync_path: string;
  zk_challenge_path: string;
  /**
   * Optional, additive and reverse-compatible: Taproot-style single-key ECDSA P-384 merge metadata
   * (ELYSIUMX2-MERGE-V1). Present only when the TLS leaf key is a merged key (taproot-merge.json).
   */
  taproot_merge?: TaprootMergeMetadata;
}

export interface WrapperConfig {
  certPath: string;
  /** Optional: only used when running standalone TLS directly (never written by `wrap` in zero-parent-key mode). */
  keyPath?: string;
  delegationPath?: string;
  domain?: string;
  upstreamUrl: string;
  listenHost: string;
  listenPort: number;
  /** Optional Unix Domain Socket path (e.g. /run/elysiumx2-pqc/wrapper.sock) for zero-TCP-port runtime. */
  socketPath?: string;
  /** T1: Optional group name or numeric GID to chgrp the Unix socket to (e.g. www-data, nginx, apache) so the web server can connect. */
  socketGroup?: string | number;
  /** Optional Unix socket mode (default 0o660). */
  socketMode?: number;
  /** Optional Endpoint-Bound Cryptographic Certificate-Firewall policy. */
  endpointFirewall?: EndpointFirewallPolicy;
  stateDir: string;
  kemSuite?: KemSuite;
  defaultAead?: AeadSuite;
  minTlsVersion?: tls.SecureVersion;
  maxTlsVersion?: tls.SecureVersion;
  syncWindow?: number;
  resyncTimeoutMs?: number;
  /** Optional ElysiumX² Port Shield (per client-IP + port handshake rate limiter, OFF by default). */
  portShield?: PortShieldConfig;
  /** Saved snake_case form of portShield as persisted in wrapper.json by the wizard. */
  port_shield?: Record<string, unknown>;
  /** When true (default if keyPath is provided), serve HTTPS directly; otherwise serve HTTP behind Nginx/Apache with zero parent-key access. */
  tlsMode?: boolean;
  /** F20: Explicit opt-in for legacy TLS 1.0/1.1 + SECLEVEL=0 (default false: TLSv1.2+ with modern ciphers). */
  allowLegacyTls?: boolean;
  /** F2: Explicit opt-in to skip TLS cert verification when forwarding to a self-signed HTTPS upstream. */
  allowInsecureUpstream?: boolean;
  /** F18: Maximum concurrent live PQC sessions before LRU eviction (default 10,000). */
  maxSessions?: number;
  /** F18: Idle session TTL in milliseconds before automatic eviction (default 30 min). */
  sessionIdleTtlMs?: number;
  /** F18: Trusted reverse-proxy remote addresses allowed to supply X-Real-IP / X-Forwarded-For (default loopback + Unix socket). */
  trustedProxies?: string[];
}

export interface WrapperSessionInfo {
  sidHex: string;
  state: SyncState;
  nRx: number;
  nTx: number;
  failReason: string | null;
  secretsZeroized: boolean;
}

interface LiveSession {
  sid: Uint8Array;
  sidHex: string;
  aead: AeadSuite;
  secrets: HybridSecrets | null;
  sync: SyncMachine;
  secretsZeroized: boolean;
  createdAt: number;
  lastActivityAt: number;
  /** F3: true when client negotiated directional_nonces ("ENV-NONCE-S2C" for s2c replies). */
  directionalNonces: boolean;
  /** "browser" = ElysiumX2 browser overlay hex dialect; "certbot" = native base64 dialect. */
  dialect: "browser" | "certbot";
}

export interface RunningWrapper {
  server: http.Server | https.Server;
  url: string;
  host: string;
  port: number;
  socketPath: string | null;
  tlsMode: boolean;
  pkTls: Uint8Array;
  pkTlsSha3Hex: string;
  keyring: ServerKeyring;
  discovery: DiscoveryDocument;
  getSessionInfo: (sidHex: string) => WrapperSessionInfo | null;
  close: () => Promise<void>;
}

export interface TunnelHttpRequest {
  method: string;
  path: string;
  headers?: Record<string, string>;
  bodyBase64?: string;
  /** ElysiumX2 browser overlay dialect sends the inner request body as a UTF-8 string. */
  body?: string;
}

export interface TunnelHttpResponse {
  status: number;
  headers: Record<string, string>;
  bodyBase64: string;
}

function parseHexOrBase64(input: string): Uint8Array {
  try {
    return fromHex(input);
  } catch {
    return fromBase64(input);
  }
}

function sendJson(
  res: http.ServerResponse,
  status: number,
  body: unknown,
  extraHeaders?: Record<string, string>,
): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(payload),
    [PQC_HEADER_NAME]: PQC_HEADER_VALUE,
    "cache-control": "no-store",
    ...(extraHeaders ?? {}),
  });
  res.end(payload);
}

function readStreamBuffer(req: http.IncomingMessage, maxBytes = 10 * 1024 * 1024): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error("Request body too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

export class UpstreamPathError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UpstreamPathError";
  }
}

export function validateUpstreamRequestPath(upstreamUrl: string, reqPath: string): URL {
  if (
    typeof reqPath !== "string" ||
    reqPath.length === 0 ||
    !reqPath.startsWith("/") ||
    reqPath.startsWith("//") ||
    reqPath.includes("\\") ||
    /[\x00-\x1f\x7f]/.test(reqPath)
  ) {
    throw new UpstreamPathError("Invalid tunnel request path: must be an origin-relative path starting with a single '/'");
  }
  const base = new URL(upstreamUrl);
  let target: URL;
  try {
    target = new URL(reqPath, base);
  } catch {
    throw new UpstreamPathError("Malformed tunnel request path");
  }
  if (
    target.origin !== base.origin ||
    target.protocol !== base.protocol ||
    target.hostname !== base.hostname ||
    target.port !== base.port
  ) {
    throw new UpstreamPathError("Tunnel request path attempted to escape configured upstream origin");
  }
  return target;
}

function forwardPlaintextHttp(
  upstreamUrl: string,
  req: { method: string; path: string; headers?: Record<string, string>; body: Buffer },
  options: { allowInsecureUpstream?: boolean } = {},
): Promise<{ status: number; headers: Record<string, string>; body: Buffer }> {
  return new Promise((resolve, reject) => {
    let target: URL;
    try {
      target = validateUpstreamRequestPath(upstreamUrl, req.path);
    } catch (err) {
      reject(err);
      return;
    }
    const isHttps = target.protocol === "https:";
    const mod = isHttps ? https : http;
    const isLoopback = target.hostname === "127.0.0.1" || target.hostname === "localhost" || target.hostname === "::1";
    const rejectUnauthorized = !(options.allowInsecureUpstream ?? isLoopback);

    const outHeaders: Record<string, string> = {};
    if (req.headers) {
      for (const [k, v] of Object.entries(req.headers)) {
        const lower = k.toLowerCase();
        if (lower === "host" || lower === "connection" || lower === "transfer-encoding" || lower === "content-length") {
          continue;
        }
        outHeaders[lower] = v;
      }
    }
    outHeaders["host"] = target.host;
    if (req.body.length > 0) {
      outHeaders["content-length"] = String(req.body.length);
    }

    const upstreamReq = mod.request(
      {
        protocol: target.protocol,
        hostname: target.hostname,
        port: target.port || (isHttps ? 443 : 80),
        path: target.pathname + target.search,
        method: req.method,
        headers: outHeaders,
        ...(isHttps ? { rejectUnauthorized } : {}),
      },
      (upstreamRes) => {
        const chunks: Buffer[] = [];
        upstreamRes.on("data", (c: Buffer) => chunks.push(c));
        upstreamRes.on("end", () => {
          const respHeaders: Record<string, string> = {};
          for (const [k, v] of Object.entries(upstreamRes.headers)) {
            if (typeof v === "string") respHeaders[k] = v;
            else if (Array.isArray(v)) respHeaders[k] = v.join(", ");
          }
          resolve({
            status: upstreamRes.statusCode ?? 502,
            headers: respHeaders,
            body: Buffer.concat(chunks),
          });
        });
        upstreamRes.on("error", reject);
      },
    );

    upstreamReq.on("error", reject);
    if (req.body.length > 0) upstreamReq.write(req.body);
    upstreamReq.end();
  });
}

function zeroizeLiveSession(session: LiveSession, reason: string): void {
  if (session.secrets) {
    zeroizeHybridSecrets(session.secrets);
    session.secrets = null;
  }
  session.secretsZeroized = true;
  session.sync.failClosed(reason);
}

/**
 * Start the non-destructive ElysiumX² Post-Quantum Server Wrapper (v1 + v2 reverse-compatible).
 * In zero-parent-key mode (behind Nginx/Apache), the daemon runs with zero access to the parent TLS private key,
 * serving parent-signed `child_delegation` and live Schnorr ZK-PoK proofs using only the unprivileged child keyring.
 */
/** Resolve a Unix group name or numeric GID via /etc/group without spawning a subprocess. */
export function resolveGroupGid(group: string | number): number | null {
  if (typeof group === "number") {
    return Number.isInteger(group) && group >= 0 ? group : null;
  }
  const trimmed = group.trim();
  if (!trimmed) return null;
  if (/^\d+$/.test(trimmed)) return Number(trimmed);
  try {
    const content = fs.readFileSync("/etc/group", "utf8");
    for (const line of content.split("\n")) {
      if (!line || line.startsWith("#")) continue;
      const parts = line.split(":");
      if (parts.length >= 3 && parts[0] === trimmed) {
        const gid = Number(parts[2]);
        if (Number.isInteger(gid) && gid >= 0) return gid;
      }
    }
  } catch {
    // ignore on non-POSIX or restricted environments
  }
  return null;
}

export async function startWrapperServer(config: WrapperConfig): Promise<RunningWrapper> {
  const certContent = fs.readFileSync(config.certPath, "utf8");
  const leafPem = extractLeafCertPem(certContent);
  if (!leafPem) {
    throw new Error("No valid PEM certificate block found in " + config.certPath);
  }
  const pkTls = spkiFromCertificate(leafPem);
  const pkHash = pkTlsSha3Hex(pkTls);

  const kemSuite: KemSuite = config.kemSuite ?? readExistingKeyringSuite(config.stateDir) ?? "ML-KEM-768";
  const defaultAead: AeadSuite = config.defaultAead ?? "AES-256-GCM";
  const { keyring } = loadOrCreateServerKeyring(config.stateDir, kemSuite);
  const bindingSig = signServerWrapBinding(keyring, pkTls);
  const zkBindingSig = signZkBinding(keyring, pkTls);

  // Load optional sign-once parent-signed child delegation from stateDir
  const delegationFile = config.delegationPath ?? path.join(config.stateDir, "child-delegation.json");
  let childDelegation: ChildDelegation | null = null;
  if (fs.existsSync(delegationFile)) {
    childDelegation = JSON.parse(fs.readFileSync(delegationFile, "utf8")) as ChildDelegation;
  }

  let activeFirewall: EndpointFirewallPolicy | null = childDelegation?.endpoint_firewall
    ? normalizeEndpointFirewallPolicy(childDelegation.endpoint_firewall)
    : config.endpointFirewall
      ? normalizeEndpointFirewallPolicy(config.endpointFirewall)
      : null;
  let activeEpSha3 = activeFirewall ? endpointFirewallHash(activeFirewall) : null;

  let domain = activeFirewall?.root_domain ?? childDelegation?.domain ?? config.domain ?? extractDomainFromCert(leafPem);
  const pkChildDsaHash = hex(sha3(keyring.mlDsaPublic));
  let dnsAnchorRecord = formatDnsAnchorRecord(domain, pkChildDsaHash, activeEpSha3 ?? undefined);

  const discovery: DiscoveryDocument = {
    protocol: PROTOCOL_ID,
    supported_versions: [PROTOCOL_ID, PROTOCOL_V2_ID],
    pk_tls_sha3_256: pkHash,
    ml_kem_suite: kemSuite,
    // Hex encoding matches the ElysiumX2 browser overlay wire dialect (desktop, Android, iOS).
    // Certbot's own verifier accepts both hex and the earlier base64 form.
    ml_kem_pk: hex(keyring.mlKemPublic),
    ml_dsa_pk: hex(keyring.mlDsaPublic),
    binding_sig: hex(bindingSig),
    zk_pub_y: toBase64(keyring.zkPubY),
    zk_binding_sig: toBase64(zkBindingSig),
    child_delegation: childDelegation,
    ...(activeFirewall ? { endpoint_firewall: activeFirewall, ep_sha3: activeEpSha3 } : {}),
    dns_anchor_record: dnsAnchorHostname(domain),
    dns_anchor_zone_line: dnsAnchorRecord,
    aead_suites: ["AES-256-GCM", "ChaCha20-Poly1305"],
    handshake_path: HANDSHAKE_PATH,
    handshake_capabilities: {
      directional_nonces: true,
      x25519_ephemeral: true,
      server_hs_sig: true,
    },
    tunnel_path: TUNNEL_PATH,
    resync_path: RESYNC_PATH,
    zk_challenge_path: ZK_CHALLENGE_PATH,
  };

  const sessions = new Map<string, LiveSession>();
  const maxSessions = Math.max(1, config.maxSessions ?? 10_000);
  const sessionIdleTtlMs = Math.max(1_000, config.sessionIdleTtlMs ?? 30 * 60 * 1000);
  const evictStaleSessions = (now: number): void => {
    for (const [k, s] of sessions) {
      if (now - s.lastActivityAt > sessionIdleTtlMs) {
        zeroizeLiveSession(s, "idle session TTL expired");
        sessions.delete(k);
      }
    }
  };
  const storeLiveSession = (sidHex: string, live: LiveSession): void => {
    const now = Date.now();
    evictStaleSessions(now);
    if (sessions.has(sidHex)) {
      sessions.delete(sidHex);
    }
    while (sessions.size >= maxSessions) {
      const oldestKey = sessions.keys().next().value;
      if (oldestKey === undefined) break;
      const oldest = sessions.get(oldestKey);
      if (oldest) zeroizeLiveSession(oldest, "LRU session cap eviction");
      sessions.delete(oldestKey);
    }
    sessions.set(sidHex, live);
  };

  // Optional ElysiumX² Port Shield (loaded from runtime options or saved wrapper.json)
  const savedShield = (config as unknown as Record<string, unknown>).port_shield;
  const portShield = new PortShield(config.portShield ?? savedShield ?? { enabled: false });
  const shieldBoundPorts = (): number[] => {
    if (!activeFirewall) return [];
    return Array.from(new Set([...(activeFirewall.bound_ports ?? []), ...(activeFirewall.bound_tcp6_ports ?? [])]));
  };
  portShield.setBoundPorts(shieldBoundPorts());

  const headerStr = (v: string | string[] | undefined): string | null =>
    typeof v === "string" ? v : Array.isArray(v) && v.length ? v[0] : null;

  const trustedProxySet = new Set(
    (config.trustedProxies ?? ["127.0.0.1", "::1", "::ffff:127.0.0.1"]).map((ip) => ip.trim().toLowerCase()),
  );
  const isTrustedProxy = (req: http.IncomingMessage): boolean => {
    const remote = req.socket.remoteAddress;
    // Unix domain socket peers have undefined/empty remoteAddress and are trusted local reverse proxies.
    if (!remote) return true;
    return trustedProxySet.has(remote.trim().toLowerCase());
  };

  // Only accept syntactically valid IP literals from proxy headers; ignore "(null)",
  // unexpanded expressions, hostnames, and other garbage.
  const validForwardedIp = (v: string | null | undefined): string | null => {
    if (!v) return null;
    let t = v.trim();
    if (t.startsWith("[") && t.includes("]")) t = t.slice(1, t.indexOf("]"));
    return net.isIP(t) ? t : null;
  };

  const shieldClientIp = (req: http.IncomingMessage): string => {
    if (isTrustedProxy(req)) {
      const real = validForwardedIp(headerStr(req.headers["x-real-ip"]));
      if (real) return real;
      const xff = headerStr(req.headers["x-forwarded-for"]);
      const first = xff ? validForwardedIp(xff.split(",")[0]) : null;
      if (first) return first;
    }
    return req.socket.remoteAddress ?? "unknown";
  };

  let shieldListenPort = config.listenPort;
  const shieldTargetPort = (req: http.IncomingMessage): number => {
    const xfPort = headerStr(req.headers["x-forwarded-port"]);
    if (xfPort && /^\d+$/.test(xfPort.trim())) return Number(xfPort.trim());
    const host = headerStr(req.headers["x-forwarded-host"])?.split(",")[0].trim() || headerStr(req.headers.host) || "";
    const m = host.match(/^(?:\[[^\]]+\]|[^:]+):(\d+)$/);
    // A Host port equal to the wrapper's own listen port is the internal listener, not the public port.
    if (m && Number(m[1]) !== shieldListenPort) return Number(m[1]);
    const bound = activeFirewall?.bound_ports ?? [];
    if (bound.includes(443)) return 443;
    return bound.length ? bound[0] : 443;
  };

  const shieldActiveSid = (body: Record<string, unknown> | null): boolean => {
    if (!body || typeof body.sid !== "string") return false;
    try {
      const s = sessions.get(hex(parseHexOrBase64(body.sid)));
      return Boolean(s && s.secrets && !s.secretsZeroized);
    } catch {
      return false;
    }
  };

  /** Returns true when the request was rejected by Port Shield (response already sent). */
  const shieldGate = (req: http.IncomingMessage, res: http.ServerResponse, body: Record<string, unknown> | null): boolean => {
    if (!portShield.enabled) return false;
    portShield.setBoundPorts(shieldBoundPorts());
    const d = portShield.checkHandshake(shieldClientIp(req), shieldTargetPort(req), shieldActiveSid(body));
    if (d.allowed) return false;
    if (d.status === 403) {
      sendJson(res, 403, {
        error: "port_not_bound",
        reason: `ElysiumX2 Port Shield: target port ${d.port} is not in bound_ports`,
        retry_after_sec: 0,
        shield: "elysiumx2-port-shield",
        state: "FAIL_CLOSED",
      });
      return true;
    }
    sendJson(
      res,
      429,
      {
        error: d.reason === "banned" ? "temporarily banned by ElysiumX2 Port Shield" : "too many new cryptographic handshakes",
        reason: d.reason,
        retry_after_sec: d.retryAfterSec,
        shield: "elysiumx2-port-shield",
      },
      { "retry-after": String(d.retryAfterSec) },
    );
    return true;
  };

  const shieldStrike = (req: http.IncomingMessage, reason: string): void => {
    if (!portShield.enabled) return;
    portShield.recordStrike(shieldClientIp(req), shieldTargetPort(req), reason);
  };

  discovery.port_shield = { enabled: portShield.enabled, max_handshakes_per_min: portShield.config.maxHandshakesPerMin };

  const syncWindow = config.syncWindow ?? 64;
  const resyncTimeoutMs = config.resyncTimeoutMs ?? 15_000;

  // v2.0.1: live Unix-socket responder picks up a re-signed Tier-2 child delegation written by
  // Modify Mode (mtime change) without restarting, but only if the new delegation verifies.
  let delegationMtimeMs = fs.existsSync(delegationFile) ? fs.statSync(delegationFile).mtimeMs : -1;
  const refreshDelegationFromDisk = (): void => {
    let mtime = -1;
    try {
      mtime = fs.existsSync(delegationFile) ? fs.statSync(delegationFile).mtimeMs : -1;
    } catch {
      return;
    }
    if (mtime === delegationMtimeMs) return;
    delegationMtimeMs = mtime;
    if (mtime === -1) return;
    try {
      const next = JSON.parse(fs.readFileSync(delegationFile, "utf8")) as ChildDelegation;
      const trusted = next.parent_root_spki ? fromBase64(next.parent_root_spki) : undefined;
      const check = verifyChildDelegation(next, pkTls, Date.now(), trusted ? { trustedParentSpki: trusted } : {});
      if (!check.valid) return;
      childDelegation = next;
      activeFirewall = next.endpoint_firewall
        ? normalizeEndpointFirewallPolicy(next.endpoint_firewall)
        : config.endpointFirewall
          ? normalizeEndpointFirewallPolicy(config.endpointFirewall)
          : null;
      activeEpSha3 = activeFirewall ? endpointFirewallHash(activeFirewall) : null;
      domain = activeFirewall?.root_domain ?? next.domain ?? config.domain ?? extractDomainFromCert(leafPem);
      dnsAnchorRecord = formatDnsAnchorRecord(domain, pkChildDsaHash, activeEpSha3 ?? undefined);
      discovery.child_delegation = next;
      if (activeFirewall) {
        discovery.endpoint_firewall = activeFirewall;
        discovery.ep_sha3 = activeEpSha3;
      } else {
        delete discovery.endpoint_firewall;
        delete discovery.ep_sha3;
      }
      discovery.dns_anchor_record = dnsAnchorHostname(domain);
      discovery.dns_anchor_zone_line = dnsAnchorRecord;
      portShield.setBoundPorts(shieldBoundPorts());
    } catch {
      // keep previous delegation on parse errors
    }
  };

  const checkEndpointFirewall = (
    req: http.IncomingMessage,
    body?: Record<string, unknown>,
  ): { ok: true; endpointContext?: Uint8Array } | { ok: false; reason: string } => {
    refreshDelegationFromDisk();
    if (!activeFirewall) return { ok: true };
    const rawHostHeader =
      (typeof body?.endpoint_host === "string" && body.endpoint_host) ||
      (typeof req.headers["x-forwarded-host"] === "string" && req.headers["x-forwarded-host"].split(",")[0].trim()) ||
      (typeof req.headers.host === "string" ? req.headers.host : "");
    const hostOnly = rawHostHeader.replace(/:\d+$/, "").trim().toLowerCase();
    const isLocalLoopbackHost = hostOnly === "127.0.0.1" || hostOnly === "localhost" || hostOnly === "::1" || hostOnly === "";

    if (hostOnly && !isLocalLoopbackHost && !matchesAllowedHost(hostOnly, activeFirewall.allowed_hosts)) {
      return {
        ok: false,
        reason: `endpoint firewall violation: host '${hostOnly}' is not in allowed_hosts [${activeFirewall.allowed_hosts.join(", ")}]`,
      };
    }

    const explicitPort =
      typeof body?.endpoint_port === "number"
        ? body.endpoint_port
        : typeof req.headers["x-forwarded-port"] === "string"
          ? Number(req.headers["x-forwarded-port"])
          : null;
    const explicitIpRaw = typeof body?.endpoint_ip === "string" ? body.endpoint_ip : null;
    const explicitIpIsV6 = Boolean(
      explicitIpRaw && isIpv6Literal(explicitIpRaw) && !explicitIpRaw.trim().toLowerCase().startsWith("::ffff:"),
    );
    const v6Authorized = Boolean(activeFirewall.bound_ipv6 && activeFirewall.bound_ipv6.length);
    const portAllowList =
      explicitIpIsV6 && v6Authorized && activeFirewall.bound_tcp6_ports && activeFirewall.bound_tcp6_ports.length
        ? activeFirewall.bound_tcp6_ports
        : activeFirewall.bound_ports;
    if (
      explicitPort !== null &&
      Number.isInteger(explicitPort) &&
      portAllowList.length > 0 &&
      !portAllowList.includes(explicitPort)
    ) {
      return {
        ok: false,
        reason: `endpoint firewall violation: port ${explicitPort} is not in ${portAllowList === activeFirewall.bound_ports ? "bound_ports" : "bound_tcp6_ports"} [${portAllowList.join(", ")}]`,
      };
    }

    const explicitIp = explicitIpRaw;
    if (explicitIp && explicitIpIsV6 && v6Authorized) {
      // Parallel IPv6 certificate-firewall: IPv6 peers are checked against bound_ipv6
      if (!matchesBoundIpv6(explicitIp, activeFirewall.bound_ipv6 ?? [])) {
        return {
          ok: false,
          reason: `endpoint firewall violation: ipv6 '${explicitIp}' is not in bound_ipv6 [${(activeFirewall.bound_ipv6 ?? []).join(", ")}]`,
        };
      }
    } else if (explicitIp && activeFirewall.bound_ips.length > 0 && !matchesBoundIp(explicitIp, activeFirewall.bound_ips)) {
      return {
        ok: false,
        reason: `endpoint firewall violation: ip '${explicitIp}' is not in bound_ips [${activeFirewall.bound_ips.join(", ")}]`,
      };
    }

    if (typeof body?.endpoint_nonce === "string" && explicitIp && explicitPort && hostOnly) {
      const nonceBytes = parseHexOrBase64(body.endpoint_nonce);
      const endpointContext = computeEndpointBindingContext({
        rootDomain: activeFirewall.root_domain,
        urlHost: hostOnly,
        peerIp: explicitIp,
        peerPort: explicitPort,
        pkTls,
        nonce: nonceBytes,
      });
      return { ok: true, endpointContext };
    }

    return { ok: true };
  };

  const requestHandler = (req: http.IncomingMessage, res: http.ServerResponse) => {
    void (async () => {
      try {
        const reqUrl = new URL(req.url ?? "/", "http://localhost");
        const pathname = reqUrl.pathname;

        // ElysiumX² Port Shield unbound-port gate runs before the endpoint firewall header check so
        // probes to ports outside bound_ports are rejected (403 port_not_bound) by the shield itself.
        if (
          portShield.enabled &&
          req.method === "POST" &&
          (pathname === HANDSHAKE_PATH || pathname === ZK_CHALLENGE_PATH)
        ) {
          portShield.setBoundPorts(shieldBoundPorts());
          const bound = portShield.getBoundPorts();
          const tp = shieldTargetPort(req);
          if (bound.length > 0 && !bound.includes(tp) && shieldGate(req, res, null)) return;
        }

        const headerFw = checkEndpointFirewall(req);
        if (!headerFw.ok) {
          sendJson(res, 403, { error: headerFw.reason, state: "FAIL_CLOSED" });
          return;
        }

        // 1. PQC Discovery endpoint (v1 + v2 reverse-compatible)
        if (req.method === "GET" && pathname === DISCOVERY_PATH) {
          refreshDelegationFromDisk();
          const hybridParent = loadHybridParentPublicKeys(config.stateDir);
          if (hybridParent) {
            discovery.parent_pub_b64 = hybridParent.parent_pub_b64;
            discovery.parent_mldsa65_pub_b64 = hybridParent.parent_mldsa65_pub_b64;
          } else {
            delete discovery.parent_pub_b64;
            delete discovery.parent_mldsa65_pub_b64;
          }
          // Additive Taproot-style single-key merge metadata (only when present AND matching the live leaf key).
          const tm = findTaprootMergeForCert(config.certPath, config.stateDir);
          if (tm) {
            try {
              if (tm.metadata.merged_public_key_q_hex.toLowerCase() === p384UncompressedFromCertificate(leafPem)) discovery.taproot_merge = tm.metadata;
              else delete discovery.taproot_merge;
            } catch {
              delete discovery.taproot_merge;
            }
          } else {
            delete discovery.taproot_merge;
          }
          sendJson(res, 200, discovery);
          return;
        }

        // 1a. Verifiable local mirror of the canonical Signed IPFS Anchor (only when IPFS Lock is active)
        if (req.method === "GET" && pathname === ANCHOR_MIRROR_PATH) {
          const anchorFile = path.join(config.stateDir, ANCHOR_STATE_FILENAME);
          if (!fs.existsSync(anchorFile)) {
            sendJson(res, 404, { error: "No IPFS Cybersecurity Lock anchor is active on this server" });
            return;
          }
          const bytes = fs.readFileSync(anchorFile);
          res.writeHead(200, {
            "content-type": "application/json",
            "content-length": bytes.length,
            "cache-control": "no-store",
            "x-elysiumx2-anchor-cid": computeCidV1Raw(new Uint8Array(bytes)),
          });
          res.end(bytes);
          return;
        }

        // 1b. Standalone Zero-Knowledge Possession Proof challenge endpoint (v2)
        if (req.method === "POST" && pathname === ZK_CHALLENGE_PATH) {
          const rawBody = await readStreamBuffer(req);
          let body: Record<string, unknown>;
          try {
            body = JSON.parse(rawBody.toString("utf8")) as Record<string, unknown>;
          } catch {
            shieldStrike(req, "invalid_json");
            sendJson(res, 400, { error: "invalid JSON body" });
            return;
          }

          // Port Shield gate: runs after cheap JSON parsing, before endpoint checks and any ZK math.
          if (portShield.enabled && shieldGate(req, res, body)) return;

          if (typeof body.sid !== "string" || typeof body.challenge !== "string") {
            shieldStrike(req, "missing_fields");
            sendJson(res, 400, { error: "missing required fields: sid, challenge" });
            return;
          }

          const sid = parseHexOrBase64(body.sid);
          const challenge = parseHexOrBase64(body.challenge);
          if (sid.length < 16 || sid.length > 64 || challenge.length < 16 || challenge.length > 64) {
            shieldStrike(req, "invalid_field_length");
            sendJson(res, 400, { error: "sid and challenge must be 16..64 bytes" });
            return;
          }

          const fwCheck = checkEndpointFirewall(req, body);
          if (!fwCheck.ok) {
            shieldStrike(req, "endpoint_firewall_violation");
            sendJson(res, 403, { error: fwCheck.reason, state: "FAIL_CLOSED" });
            return;
          }

          const zkProof = createZkPossessionProof({
            zkSecretScalar: keyring.zkSecretScalar,
            zkPubY: keyring.zkPubY,
            pkTls,
            challenge,
            sid,
            endpointContext: fwCheck.endpointContext,
          });

          sendJson(res, 200, {
            protocol: PROTOCOL_V2_ID,
            pk_tls_sha3_256: pkHash,
            sid: hex(sid),
            ...zkProof,
            zk_proof: zkProof,
          });
          return;
        }

        // 2. Two-party ML-KEM + ML-DSA-65 Handshake endpoint (v1 + optional v2 ZK-PoK embedded)
        if (req.method === "POST" && pathname === HANDSHAKE_PATH) {
          const rawBody = await readStreamBuffer(req);
          let body: Record<string, unknown>;
          try {
            body = JSON.parse(rawBody.toString("utf8")) as Record<string, unknown>;
          } catch {
            shieldStrike(req, "invalid_json");
            sendJson(res, 400, { error: "invalid JSON body" });
            return;
          }

          // Port Shield gate: runs after cheap JSON parsing, before any ML-DSA / ML-KEM math.
          if (portShield.enabled && shieldGate(req, res, body)) return;

          // ElysiumX2 browser overlay dialect: { sid, pkBr, slhPk, ct, sigma, slhSig } hex-encoded.
          const browserDialect =
            typeof body.ct === "string" && typeof body.pkBr === "string" && typeof body.sigma === "string";
          if (browserDialect) {
            body.ml_kem_ct = body.ct;
            body.browser_ml_dsa_pk = body.pkBr;
            body.sigma_br = body.sigma;
            if (typeof body.slhPk === "string" && typeof body.slhSig === "string") {
              body.browser_slh_dsa_pk = body.slhPk;
              body.sigma_br_backup = body.slhSig;
            }
          }

          if (
            typeof body.sid !== "string" ||
            typeof body.ml_kem_ct !== "string" ||
            typeof body.browser_ml_dsa_pk !== "string" ||
            typeof body.sigma_br !== "string"
          ) {
            shieldStrike(req, "missing_fields");
            sendJson(res, 400, { error: "missing required handshake fields" });
            return;
          }

          if (typeof body.pk_tls_sha3_256 === "string" && body.pk_tls_sha3_256.toLowerCase() !== pkHash) {
            shieldStrike(req, "certificate_mismatch");
            sendJson(res, 409, {
              error: "certificate mismatch",
              state: "FAIL_CLOSED",
              expected_pk_tls_sha3_256: pkHash,
            });
            return;
          }

          const sid = parseHexOrBase64(body.sid);
          if (sid.length < 16 || sid.length > 64) {
            shieldStrike(req, "invalid_sid_length");
            sendJson(res, 400, { error: "sid must be 16..64 bytes" });
            return;
          }
          const sidHex = hex(sid);

          const decodeField = browserDialect ? fromHex : fromBase64;
          const mlKemCt = decodeField(body.ml_kem_ct);
          const browserMlDsaPk = decodeField(body.browser_ml_dsa_pk);
          const sigmaBr = decodeField(body.sigma_br);

          const bindingValid = verifyBrowserBinding(browserMlDsaPk, pkTls, sid, sigmaBr);
          if (!bindingValid) {
            shieldStrike(req, "invalid_binding_signature");
            sendJson(res, 403, { error: "invalid browser ML-DSA-65 binding signature", state: "FAIL_CLOSED" });
            return;
          }

          if (typeof body.browser_slh_dsa_pk === "string" && typeof body.sigma_br_backup === "string") {
            const backupOk = verifyBrowserBackup(
              decodeField(body.browser_slh_dsa_pk),
              pkTls,
              sid,
              decodeField(body.sigma_br_backup),
            );
            if (!backupOk) {
              shieldStrike(req, "invalid_backup_signature");
              sendJson(res, 403, { error: "invalid browser SLH-DSA backup signature", state: "FAIL_CLOSED" });
              return;
            }
          }

          let ssPqc: Uint8Array;
          try {
            ssPqc = kemDecapsulate(kemSuite, keyring.mlKemSecret, mlKemCt);
          } catch {
            shieldStrike(req, "ml_kem_decapsulation_failed");
            sendJson(res, 400, { error: "ML-KEM decapsulation failed", state: "FAIL_CLOSED" });
            return;
          }

          const fwCheck = checkEndpointFirewall(req, body);
          if (!fwCheck.ok) {
            zeroize(ssPqc);
            shieldStrike(req, "endpoint_firewall_violation");
            sendJson(res, 403, { error: fwCheck.reason, state: "FAIL_CLOSED" });
            return;
          }

          const tlsSocket = req.socket instanceof tls.TLSSocket ? req.socket : null;
          // F3: Directional nonce separation (opt-in via directional_nonces: true for browser dialect; native certbot always uses s2c for replies).
          const directionalNonces = body.directional_nonces === true;

          // F16: Optional ephemeral X25519 forward secrecy mixed into ss_TLS = SHA3-256(pk_TLS || sid || ss_eph).
          let serverX25519PubB64: string | undefined;
          let ssTls: Uint8Array;
          let ssTlsMode: "exporter" | "pk_tls_bind" | "x25519_ephemeral";
          if (typeof body.client_x25519_pub === "string" && body.client_x25519_pub.trim().length > 0) {
            let clientX25519Pub: Uint8Array;
            try {
              clientX25519Pub = fromBase64(body.client_x25519_pub.trim());
            } catch {
              zeroize(ssPqc);
              sendJson(res, 400, { error: "invalid client_x25519_pub base64", state: "FAIL_CLOSED" });
              return;
            }
            if (clientX25519Pub.length !== 32) {
              zeroize(ssPqc);
              sendJson(res, 400, { error: "client_x25519_pub must be 32 bytes", state: "FAIL_CLOSED" });
              return;
            }
            const serverX25519Sk = randomBytes(32);
            let ssEph: Uint8Array | null = null;
            try {
              const serverX25519Pub = x25519.getPublicKey(serverX25519Sk);
              ssEph = x25519.getSharedSecret(serverX25519Sk, clientX25519Pub);
              if (ssEph.every((b) => b === 0)) {
                zeroize(ssPqc);
                sendJson(res, 400, { error: "invalid low-order client_x25519_pub", state: "FAIL_CLOSED" });
                return;
              }
              serverX25519PubB64 = toBase64(serverX25519Pub);
              ssTls = sha3(concat(pkTls, sid, ssEph));
              ssTlsMode = "x25519_ephemeral";
            } finally {
              zeroize(serverX25519Sk);
              if (ssEph) zeroize(ssEph);
            }
          } else {
            // Backward-compatible path for older clients that do not send client_x25519_pub
            ssTlsMode =
              !browserDialect && tlsSocket && typeof tlsSocket.exportKeyingMaterial === "function" && tlsSocket.encrypted
                ? "exporter"
                : "pk_tls_bind";
            ssTls = browserDialect ? sha3(concat(pkTls, sid)) : deriveSsTls(tlsSocket, pkTls, sid);
          }

          const secrets = deriveHybridKeys({
            sid,
            ssPqc,
            ssTls,
            pkTls,
            sigmaBr,
            endpointContext: fwCheck.endpointContext,
          });
          zeroize(ssPqc, ssTls);

          const aead: AeadSuite =
            body.aead === "ChaCha20-Poly1305" ? "ChaCha20-Poly1305" : defaultAead;

          const sync = new SyncMachine(syncWindow, resyncTimeoutMs);
          sync.handshakeOk();

          const nowMs = Date.now();
          const live: LiveSession = {
            sid,
            sidHex,
            aead,
            secrets,
            sync,
            secretsZeroized: false,
            createdAt: nowMs,
            lastActivityAt: nowMs,
            directionalNonces,
            dialect: browserDialect ? "browser" : "certbot",
          };
          storeLiveSession(sidHex, live);

          // Optional v2 embedded ZK possession proof when client provides zk_challenge
          let zkProof: ZkPossessionProof | undefined;
          if (typeof body.zk_challenge === "string") {
            const challengeBytes = parseHexOrBase64(body.zk_challenge);
            if (challengeBytes.length < 16 || challengeBytes.length > 64) {
              sendJson(res, 400, { error: "zk_challenge must be 16..64 bytes" });
              return;
            }
            zkProof = createZkPossessionProof({
              zkSecretScalar: keyring.zkSecretScalar,
              zkPubY: keyring.zkPubY,
              pkTls,
              challenge: challengeBytes,
              sid,
              endpointContext: fwCheck.endpointContext,
            });
          }

          const initialSyncMac = syncMac(secrets.kSync, sid, 0, pkTls);
          const serverHsSig = signServerHandshakeFields(keyring, {
            sidHex,
            pkTlsSha3Hex: pkHash,
            aead,
            ssTlsMode,
            directionalNonces,
            serverX25519PubB64,
            window: syncWindow,
          });
          sendJson(res, 200, {
            protocol: zkProof ? PROTOCOL_V2_ID : PROTOCOL_ID,
            state: sync.state,
            sid: sidHex,
            aead,
            pk_tls_sha3_256: pkHash,
            window: syncWindow,
            ss_tls_mode: ssTlsMode,
            sync_mac: toBase64(initialSyncMac),
            server_hs_sig: toBase64(serverHsSig),
            ...(directionalNonces ? { directional_nonces: true } : {}),
            ...(serverX25519PubB64 ? { server_x25519_pub: serverX25519PubB64 } : {}),
            ...(zkProof ? { zk_proof: zkProof } : {}),
          });
          return;
        }

        // 3. AEAD-Encrypted PQC Tunnel endpoint
        if (req.method === "POST" && pathname === TUNNEL_PATH) {
          const rawBody = await readStreamBuffer(req);
          let body: Record<string, unknown>;
          try {
            body = JSON.parse(rawBody.toString("utf8")) as Record<string, unknown>;
          } catch {
            sendJson(res, 400, { error: "invalid JSON body" });
            return;
          }

          if (
            typeof body.sid !== "string" ||
            typeof body.n !== "number" ||
            typeof body.ciphertext !== "string" ||
            typeof body.tag !== "string"
          ) {
            sendJson(res, 400, { error: "missing required tunnel frame fields" });
            return;
          }

          if (shieldGate(req, res, body)) return;

          const session = sessions.get(body.sid);
          if (!session) {
            shieldStrike(req, "unknown_tunnel_session");
            sendJson(res, 404, { error: "unknown session", state: "FAIL_CLOSED" });
            return;
          }
          if (Date.now() - session.lastActivityAt > sessionIdleTtlMs) {
            zeroizeLiveSession(session, "idle session TTL expired");
            sessions.delete(body.sid);
            sendJson(res, 403, { error: "session expired", state: "FAIL_CLOSED" });
            return;
          }
          // Touch for LRU ordering
          session.lastActivityAt = Date.now();
          sessions.delete(body.sid);
          sessions.set(body.sid, session);

          if (session.sync.state === "FAIL_CLOSED" || !session.secrets) {
            sendJson(res, 403, {
              error: session.sync.failReason ?? "session is fail-closed",
              state: "FAIL_CLOSED",
            });
            return;
          }

          if (typeof body.pk_tls_sha3_256 === "string" && body.pk_tls_sha3_256.toLowerCase() !== pkHash) {
            zeroizeLiveSession(session, "certificate mismatch");
            sendJson(res, 409, { error: "certificate mismatch", state: "FAIL_CLOSED" });
            return;
          }

          const n = body.n;
          const browserSession = session.dialect === "browser";
          const decodeFrame = browserSession ? fromHex : fromBase64;
          const nonce = envelopeNonce(session.secrets.kSess, n, "c2s");
          const aad = browserSession
            ? concat(uint64be(n), tunnelAad(pkTls, session.sid, n))
            : tunnelAad(pkTls, session.sid, n);
          const plaintext = aeadOpen(
            session.aead,
            session.secrets.kSess,
            nonce,
            {
              ciphertext: decodeFrame(body.ciphertext),
              tag: decodeFrame(body.tag),
            },
            aad,
          );

          const decision = session.sync.accept(n, plaintext !== null);
          if (decision === "fail") {
            const reason = session.sync.failReason ?? "authentication or replay failure";
            zeroizeLiveSession(session, reason);
            sendJson(res, 403, { error: reason, state: "FAIL_CLOSED" });
            return;
          }
          if (decision === "drop") {
            sendJson(res, 409, {
              error: "sequence gap outside window; resync required",
              state: session.sync.state,
              n_rx: session.sync.nRx,
              window: session.sync.window,
            });
            return;
          }

          let innerReq: TunnelHttpRequest;
          try {
            const parsed = JSON.parse(decodeUtf8(plaintext!)) as unknown;
            if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
              throw new Error("inner HTTP request must be a JSON object");
            }
            const obj = parsed as Record<string, unknown>;
            if (obj.method !== undefined && typeof obj.method !== "string") {
              throw new Error("inner HTTP request method must be a string");
            }
            if (obj.path !== undefined && typeof obj.path !== "string") {
              throw new Error("inner HTTP request path must be a string");
            }
            if (obj.headers !== undefined) {
              if (!obj.headers || typeof obj.headers !== "object" || Array.isArray(obj.headers)) {
                throw new Error("inner HTTP request headers must be an object");
              }
              for (const v of Object.values(obj.headers as Record<string, unknown>)) {
                if (typeof v !== "string") {
                  throw new Error("inner HTTP request header values must be strings");
                }
              }
            }
            if (obj.bodyBase64 !== undefined && typeof obj.bodyBase64 !== "string") {
              throw new Error("inner HTTP request bodyBase64 must be a string");
            }
            if (obj.body !== undefined && typeof obj.body !== "string") {
              throw new Error("inner HTTP request body must be a string");
            }
            innerReq = obj as unknown as TunnelHttpRequest;
          } catch (err) {
            zeroizeLiveSession(session, "malformed plaintext envelope");
            sendJson(res, 400, {
              error: err instanceof Error ? err.message : "malformed inner HTTP request",
              state: "FAIL_CLOSED",
            });
            return;
          }

          let upstreamResp: { status: number; headers: Record<string, string>; body: Buffer };
          try {
            upstreamResp = await forwardPlaintextHttp(
              config.upstreamUrl,
              {
                method: innerReq.method || "GET",
                path: innerReq.path || "/",
                headers: innerReq.headers,
                body: innerReq.bodyBase64
                  ? Buffer.from(innerReq.bodyBase64, "base64")
                  : Buffer.from(innerReq.body ?? "", "utf8"),
              },
              { allowInsecureUpstream: config.allowInsecureUpstream },
            );
          } catch (err) {
            if (err instanceof UpstreamPathError) {
              sendJson(res, 400, { error: err.message, state: "FAIL_CLOSED" });
              return;
            }
            throw err;
          }

          const innerRespPayload: TunnelHttpResponse | { status: number; headers: Record<string, string>; body: string } =
            browserSession
              ? {
                  status: upstreamResp.status,
                  headers: upstreamResp.headers,
                  body: upstreamResp.body.toString("utf8"),
                }
              : {
                  status: upstreamResp.status,
                  headers: upstreamResp.headers,
                  bodyBase64: upstreamResp.body.toString("base64"),
                };

          const nResp = session.sync.nextTx();
          // F3: Use "ENV-NONCE-S2C" for replies whenever directional_nonces was negotiated (or native certbot dialect); legacy browsers fall back to "ENV-NONCE".
          const respNonceDir: "c2s" | "s2c" = !browserSession || session.directionalNonces ? "s2c" : "c2s";
          const respNonce = envelopeNonce(session.secrets.kSess, nResp, respNonceDir);
          const respAad = browserSession
            ? concat(uint64be(nResp), tunnelAad(pkTls, session.sid, nResp))
            : tunnelAad(pkTls, session.sid, nResp);
          const sealed = aeadSeal(
            session.aead,
            session.secrets.kSess,
            respNonce,
            utf8(JSON.stringify(innerRespPayload)),
            respAad,
          );

          sendJson(res, 200, {
            sid: session.sidHex,
            n: nResp,
            ciphertext: browserSession ? hex(sealed.ciphertext) : toBase64(sealed.ciphertext),
            tag: browserSession ? hex(sealed.tag) : toBase64(sealed.tag),
            state: session.sync.state,
          });
          return;
        }

        // 4. Resync endpoint (DROP_DETECTED -> RESYNC -> ACTIVE)
        if (req.method === "POST" && pathname === RESYNC_PATH) {
          const rawBody = await readStreamBuffer(req);
          let body: Record<string, unknown>;
          try {
            body = JSON.parse(rawBody.toString("utf8")) as Record<string, unknown>;
          } catch {
            sendJson(res, 400, { error: "invalid JSON body" });
            return;
          }

          if (
            typeof body.sid !== "string" ||
            typeof body.n_last !== "number" ||
            typeof body.mac !== "string"
          ) {
            sendJson(res, 400, { error: "missing resync fields" });
            return;
          }

          const session = sessions.get(body.sid);
          if (!session || !session.secrets || session.sync.state === "FAIL_CLOSED") {
            sendJson(res, 403, { error: "session unavailable or fail-closed", state: "FAIL_CLOSED" });
            return;
          }

          if (session.sync.state === "DROP_DETECTED") {
            session.sync.linkRestored();
          }

          const expectedMac = syncMac(session.secrets.kSync, session.sid, body.n_last, pkTls);
          const providedMac = fromBase64(body.mac);
          const macValid = equal(expectedMac, providedMac);
          const ok = session.sync.resync(body.n_last, macValid);
          if (!ok) {
            const reason = session.sync.failReason ?? "resync rejected";
            zeroizeLiveSession(session, reason);
            sendJson(res, 403, { error: reason, state: "FAIL_CLOSED" });
            return;
          }

          sendJson(res, 200, {
            sid: session.sidHex,
            state: session.sync.state,
            n_rx: session.sync.nRx,
            n_tx: session.sync.nTx,
          });
          return;
        }

        // 5. Ordinary non-ElysiumX² browser passthrough (100% backward compatible)
        const bodyBuf = await readStreamBuffer(req);
        const headers: Record<string, string> = {};
        for (const [k, v] of Object.entries(req.headers)) {
          if (typeof v === "string") headers[k] = v;
          else if (Array.isArray(v)) headers[k] = v.join(", ");
        }
        const upstreamResp = await forwardPlaintextHttp(config.upstreamUrl, {
          method: req.method ?? "GET",
          path: req.url ?? "/",
          headers,
          body: bodyBuf,
        });

        const outHeaders: Record<string, string> = { ...upstreamResp.headers };
        delete outHeaders["transfer-encoding"];
        outHeaders["content-length"] = String(upstreamResp.body.length);
        outHeaders[PQC_HEADER_NAME] = PQC_HEADER_VALUE;
        res.writeHead(upstreamResp.status, outHeaders);
        res.end(upstreamResp.body);
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        if (!res.headersSent) {
          sendJson(res, 502, { error: message });
        }
      }
    })();
  };

  const tlsMode = config.tlsMode ?? Boolean(config.keyPath);
  let server: http.Server | https.Server;
  if (tlsMode) {
    if (!config.keyPath) {
      throw new Error("keyPath is required when tlsMode is enabled");
    }
    const keyPem = fs.readFileSync(config.keyPath, "utf8");
    const legacyTls =
      config.allowLegacyTls === true ||
      config.minTlsVersion === "TLSv1" ||
      config.minTlsVersion === "TLSv1.1";
    server = https.createServer(
      {
        key: keyPem,
        cert: certContent,
        minVersion: config.minTlsVersion ?? (legacyTls ? "TLSv1" : "TLSv1.2"),
        maxVersion: config.maxTlsVersion ?? "TLSv1.3",
        ...(legacyTls
          ? {
              ciphers: "DEFAULT:@SECLEVEL=0",
              secureOptions: crypto.constants.SSL_OP_LEGACY_SERVER_CONNECT,
            }
          : {}),
      },
      requestHandler,
    );
  } else {
    server = http.createServer(requestHandler);
  }

  const socketPath = !tlsMode && config.socketPath ? path.resolve(config.socketPath) : null;
  if (socketPath) {
    fs.mkdirSync(path.dirname(socketPath), { recursive: true, mode: 0o755 });
    if (fs.existsSync(socketPath)) {
      try {
        fs.unlinkSync(socketPath);
      } catch {
        // ignore
      }
    }
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(socketPath, () => {
        server.off("error", reject);
        try {
          const desiredGroup = config.socketGroup ?? process.env.ELYSIUMX2_SOCKET_GROUP;
          if (desiredGroup !== undefined && desiredGroup !== "") {
            const gid = resolveGroupGid(desiredGroup);
            if (gid !== null) {
              fs.chownSync(socketPath, -1, gid);
            } else {
              console.warn("[ElysiumX2 wrapper] socket group " + String(desiredGroup) + " could not be resolved; Unix socket " + socketPath + " left with its current group");
            }
          }
        } catch (err) {
          // non-fatal if running unprivileged without membership in socketGroup, but never silent
          console.warn(
            "[ElysiumX2 wrapper] chgrp of Unix socket " + socketPath + " to group " + String(config.socketGroup ?? process.env.ELYSIUMX2_SOCKET_GROUP) +
              " failed (web server may be unable to connect): " + (err instanceof Error ? err.message : String(err)),
          );
        }
        try {
          fs.chmodSync(socketPath, config.socketMode ?? 0o660);
        } catch {
          // ignore
        }
        resolve();
      });
    });
  } else {
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(config.listenPort, config.listenHost, () => {
        server.off("error", reject);
        resolve();
      });
    });
  }

  const addr = server.address();
  const actualPort = socketPath ? 0 : typeof addr === "object" && addr ? addr.port : config.listenPort;
  if (!socketPath) shieldListenPort = actualPort;
  const scheme = tlsMode ? "https" : "http";
  const hostForUrl = config.listenHost === "0.0.0.0" ? "127.0.0.1" : config.listenHost;

  return {
    server,
    url: socketPath ? "unix://" + socketPath : scheme + "://" + hostForUrl + ":" + actualPort,
    host: socketPath ? "unix" : config.listenHost,
    port: actualPort,
    socketPath,
    tlsMode,
    pkTls,
    pkTlsSha3Hex: pkHash,
    keyring,
    discovery,
    getSessionInfo: (sidHex: string) => {
      const s = sessions.get(sidHex);
      if (!s) return null;
      return {
        sidHex: s.sidHex,
        state: s.sync.state,
        nRx: s.sync.nRx,
        nTx: s.sync.nTx,
        failReason: s.sync.failReason,
        secretsZeroized: s.secretsZeroized,
      };
    },
    close: async () => {
      zeroizeServerKeyring(keyring);
      for (const s of sessions.values()) {
        if (!s.secretsZeroized) {
          zeroizeLiveSession(s, "server shutdown");
        }
      }
      sessions.clear();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      if (socketPath && fs.existsSync(socketPath)) {
        try {
          fs.unlinkSync(socketPath);
        } catch {
          // ignore
        }
      }
    },
  };
}

export function requestWithTlsCapture(
  urlStr: string,
  options: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    insecure?: boolean;
    sidForExporter?: Uint8Array;
    socketPath?: string;
  } = {},
): Promise<{
  status: number;
  headers: http.IncomingHttpHeaders;
  body: string;
  peerPkTls: Uint8Array | null;
  ssTls: Uint8Array | null;
  tlsProtocol: string | null;
}> {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    const isHttps = parsed.protocol === "https:";
    const mod = isHttps ? https : http;
    const bodyBuf = options.body ? Buffer.from(options.body, "utf8") : undefined;

    const headers: Record<string, string> = { ...(options.headers ?? {}) };
    if (bodyBuf) headers["content-length"] = String(bodyBuf.length);

    const req = mod.request(
      {
        ...(options.socketPath
          ? { socketPath: options.socketPath }
          : {
              protocol: parsed.protocol,
              hostname: parsed.hostname,
              port: parsed.port || (isHttps ? 443 : 80),
            }),
        path: parsed.pathname + parsed.search,
        method: options.method ?? "GET",
        headers,
        ...(isHttps
          ? {
              rejectUnauthorized: !(options.insecure ?? false),
              minVersion: ((options as { allowLegacyTls?: boolean }).allowLegacyTls ? "TLSv1" : "TLSv1.2") as tls.SecureVersion,
              maxVersion: "TLSv1.3" as tls.SecureVersion,
              ...((options as { allowLegacyTls?: boolean }).allowLegacyTls ? { ciphers: "DEFAULT:@SECLEVEL=0" } : {}),
            }
          : {}),
      },
      (res) => {
        const chunks: Buffer[] = [];
        let peerPkTls: Uint8Array | null = null;
        let ssTls: Uint8Array | null = null;
        let tlsProtocol: string | null = null;

        if (res.socket instanceof tls.TLSSocket) {
          tlsProtocol = res.socket.getProtocol() ?? null;
          const peer = res.socket.getPeerCertificate(false);
          if (peer && peer.raw && peer.raw.length > 0) {
            peerPkTls = spkiFromCertificate(peer.raw);
            if (options.sidForExporter) {
              ssTls = deriveSsTls(res.socket, peerPkTls, options.sidForExporter);
            }
          }
        }

        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
            peerPkTls,
            ssTls,
            tlsProtocol,
          });
        });
        res.on("error", reject);
      },
    );

    req.on("error", reject);
    if (bodyBuf) req.write(bodyBuf);
    req.end();
  });
}

export interface VerifyResult {
  ok: boolean;
  url: string;
  tlsProtocol: string | null;
  discoveryStatus: number;
  pqcHeaderPresent: boolean;
  pkTlsMatchesLiveCert: boolean | null;
  bindingSignatureValid: boolean;
  v2Supported: boolean;
  childDelegationPresent: boolean;
  childDelegationValid: boolean | null;
  zkChallengeVerified: boolean;
  dnsAnchorRecord: string | null;
  handshakeVerified: boolean;
  greenLockReady: boolean;
  /** F22: Explicit list of security tiers actually verified live vs skipped by CLI verify. */
  tiersVerified: string[];
  tiersSkipped: string[];
  discovery: DiscoveryDocument | null;
  errors: string[];
}

export async function verifyWrapperEndpoint(
  baseUrl: string,
  options: { insecure?: boolean; overridePkTls?: Uint8Array } = {},
): Promise<VerifyResult> {
  const errors: string[] = [];
  const normalizedBase = baseUrl.replace(/\/+$/, "");
  const discoveryUrl = normalizedBase + DISCOVERY_PATH;

  const discResp = await requestWithTlsCapture(discoveryUrl, {
    method: "GET",
    insecure: options.insecure,
  });

  const pqcHeaderPresent = typeof discResp.headers[PQC_HEADER_NAME] === "string";
  if (discResp.status !== 200) {
    errors.push("Discovery endpoint returned HTTP " + discResp.status);
    return {
      ok: false,
      url: normalizedBase,
      tlsProtocol: discResp.tlsProtocol,
      discoveryStatus: discResp.status,
      pqcHeaderPresent,
      pkTlsMatchesLiveCert: null,
      bindingSignatureValid: false,
      v2Supported: false,
      childDelegationPresent: false,
      childDelegationValid: null,
      zkChallengeVerified: false,
      dnsAnchorRecord: null,
      handshakeVerified: false,
      greenLockReady: false,
      tiersVerified: [],
      tiersSkipped: ["child_delegation", "dns_anchor_quorum", "ipfs_lock", "taproot_merge"],
      discovery: null,
      errors,
    };
  }

  let discovery: DiscoveryDocument;
  try {
    discovery = JSON.parse(discResp.body) as DiscoveryDocument;
  } catch {
    errors.push("Discovery response is not valid JSON");
    return {
      ok: false,
      url: normalizedBase,
      tlsProtocol: discResp.tlsProtocol,
      discoveryStatus: discResp.status,
      pqcHeaderPresent,
      pkTlsMatchesLiveCert: null,
      bindingSignatureValid: false,
      v2Supported: false,
      childDelegationPresent: false,
      childDelegationValid: null,
      zkChallengeVerified: false,
      dnsAnchorRecord: null,
      handshakeVerified: false,
      greenLockReady: false,
      tiersVerified: [],
      tiersSkipped: ["child_delegation", "dns_anchor_quorum", "ipfs_lock", "taproot_merge"],
      discovery: null,
      errors,
    };
  }

  const pkTls = options.overridePkTls ?? discResp.peerPkTls;
  let pkTlsMatchesLiveCert: boolean | null = null;
  let bindingSignatureValid = false;
  const v2Supported = Array.isArray(discovery.supported_versions) && discovery.supported_versions.includes(PROTOCOL_V2_ID);
  const childDelegationPresent = Boolean(discovery.child_delegation);
  let childDelegationValid: boolean | null = null;
  let zkChallengeVerified = false;

  if (pkTls) {
    const liveHash = pkTlsSha3Hex(pkTls);
    pkTlsMatchesLiveCert = liveHash === discovery.pk_tls_sha3_256.toLowerCase();
    if (!pkTlsMatchesLiveCert) {
      errors.push("Live TLS leaf certificate pk_TLS does not match discovery pk_tls_sha3_256");
    }
    bindingSignatureValid = verifyServerWrapBinding(
      parseHexOrBase64(discovery.ml_dsa_pk),
      pkTls,
      parseHexOrBase64(discovery.ml_kem_pk),
      parseHexOrBase64(discovery.binding_sig),
    );
    if (!bindingSignatureValid) {
      errors.push("Server ML-DSA-65 binding_sig verification failed against live pk_TLS");
    }

    if (discovery.child_delegation) {
      const delCheck = verifyChildDelegation(discovery.child_delegation, pkTls);
      childDelegationValid = delCheck.valid;
      if (!delCheck.valid) {
        errors.push("Parent-signed child_delegation failed verification: " + delCheck.reason);
      }
    }

    if (v2Supported && discovery.zk_pub_y && discovery.zk_challenge_path) {
      const sid = randomBytes(32);
      const challenge = randomBytes(32);
      const zkResp = await requestWithTlsCapture(normalizedBase + discovery.zk_challenge_path, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ sid: hex(sid), challenge: hex(challenge) }),
        insecure: options.insecure,
      });
      if (zkResp.status === 200) {
        const parsedZk = JSON.parse(zkResp.body) as { zk_proof?: ZkPossessionProof };
        const expectedY = fromBase64(discovery.zk_pub_y);
        if (
          parsedZk.zk_proof &&
          verifyZkPossessionProof(parsedZk.zk_proof, expectedY, pkTls, challenge, sid)
        ) {
          zkChallengeVerified = true;
        } else {
          errors.push("ZK possession proof verification failed");
        }
      } else {
        errors.push("ZK challenge endpoint returned HTTP " + zkResp.status);
      }
    }
  } else {
    errors.push("Target URL is not HTTPS; live pk_TLS verification requires TLS");
  }

  let handshakeVerified = false;
  if (pkTls && pkTlsMatchesLiveCert && bindingSignatureValid && childDelegationValid !== false) {
    const client = new PqcTunnelClient(normalizedBase, {
      insecure: options.insecure,
      protocolVersion: v2Supported ? "v2" : "v1",
    });
    try {
      await client.connect(pkTls);
      handshakeVerified = true;
    } catch (err) {
      errors.push("Handshake failed: " + (err instanceof Error ? err.message : String(err)));
    } finally {
      client.close();
    }
  }

  const tiersVerified: string[] = [];
  const tiersSkipped: string[] = [];
  if (pkTlsMatchesLiveCert === true) tiersVerified.push("tls_leaf_pk_match");
  if (bindingSignatureValid) tiersVerified.push("ml_dsa_binding");
  if (childDelegationPresent && childDelegationValid === true) {
    tiersVerified.push("child_delegation");
  } else if (!childDelegationPresent) {
    errors.push("Missing Tier-1 parent-signed child_delegation (required for full ElysiumX2 Green Lock)");
  }
  if (zkChallengeVerified) tiersVerified.push("zk_possession_proof");
  if (handshakeVerified) tiersVerified.push("pqc_hybrid_handshake");

  tiersSkipped.push("dns_anchor_quorum (run dns-verify or check _elysiumx2-pqc TXT)");
  if (discovery.parent_pub_b64 || discovery.dns_anchor_zone_line?.includes("ipfs_cid=")) {
    tiersSkipped.push("ipfs_lock (run ipfs-verify against live CID)");
  } else {
    tiersSkipped.push("ipfs_lock (not enabled)");
  }
  if (discovery.taproot_merge) {
    tiersSkipped.push("taproot_merge (run taproot-merge verify against live cert/IP/port)");
  } else {
    tiersSkipped.push("taproot_merge (not enabled)");
  }

  const greenLockReady = Boolean(
    discResp.status === 200 &&
      pqcHeaderPresent &&
      pkTlsMatchesLiveCert === true &&
      bindingSignatureValid &&
      childDelegationPresent &&
      childDelegationValid === true &&
      (!v2Supported || zkChallengeVerified) &&
      handshakeVerified,
  );

  return {
    ok: greenLockReady,
    url: normalizedBase,
    tlsProtocol: discResp.tlsProtocol,
    discoveryStatus: discResp.status,
    pqcHeaderPresent,
    pkTlsMatchesLiveCert,
    bindingSignatureValid,
    v2Supported,
    childDelegationPresent,
    childDelegationValid,
    zkChallengeVerified,
    dnsAnchorRecord: discovery.dns_anchor_record ?? null,
    handshakeVerified,
    greenLockReady,
    tiersVerified,
    tiersSkipped,
    discovery,
    errors,
  };
}

export class PqcTunnelClient {
  readonly baseUrl: string;
  readonly insecure: boolean;
  readonly keyring: BrowserKeyring;
  readonly aead: AeadSuite;
  readonly protocolVersion: "v1" | "v2";
  readonly requireDelegation: boolean;
  readonly expectedDnsChildDsaSha3?: string;
  readonly socketPath?: string;
  readonly endpointIp?: string;
  readonly endpointHost?: string;
  readonly endpointPort?: number;

  sid: Uint8Array | null = null;
  sidHex: string | null = null;
  pkTls: Uint8Array | null = null;
  secrets: HybridSecrets | null = null;
  discovery: DiscoveryDocument | null = null;
  nTx = 0;

  constructor(
    baseUrl: string,
    options: {
      insecure?: boolean;
      kemSuite?: KemSuite;
      aead?: AeadSuite;
      protocolVersion?: "v1" | "v2";
      requireDelegation?: boolean;
      expectedDnsChildDsaSha3?: string;
      socketPath?: string;
      endpointIp?: string;
      endpointHost?: string;
      endpointPort?: number;
    } = {},
  ) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.insecure = options.insecure ?? false;
    this.keyring = generateBrowserKeyring(options.kemSuite ?? "ML-KEM-768");
    this.aead = options.aead ?? "AES-256-GCM";
    this.protocolVersion = options.protocolVersion ?? "v2";
    this.requireDelegation = options.requireDelegation ?? false;
    this.expectedDnsChildDsaSha3 = options.expectedDnsChildDsaSha3;
    this.socketPath = options.socketPath;
    this.endpointIp = options.endpointIp;
    this.endpointHost = options.endpointHost;
    this.endpointPort = options.endpointPort;
  }

  async connect(overridePkTls?: Uint8Array): Promise<{ sidHex: string; discovery: DiscoveryDocument }> {
    const discResp = await requestWithTlsCapture(this.baseUrl + DISCOVERY_PATH, {
      method: "GET",
      insecure: this.insecure,
      socketPath: this.socketPath,
    });
    if (discResp.status !== 200) {
      throw new Error("Discovery failed with HTTP " + discResp.status);
    }
    const discovery = JSON.parse(discResp.body) as DiscoveryDocument;
    const pkTls = overridePkTls ?? discResp.peerPkTls;
    if (!pkTls) {
      throw new Error("Unable to obtain server pk_TLS (use HTTPS or pass overridePkTls)");
    }

    const liveHash = pkTlsSha3Hex(pkTls);
    if (liveHash !== discovery.pk_tls_sha3_256.toLowerCase()) {
      throw new Error("FAIL_CLOSED: server pk_TLS mismatch");
    }

    const mlDsaPk = parseHexOrBase64(discovery.ml_dsa_pk);
    const mlKemPk = parseHexOrBase64(discovery.ml_kem_pk);

    // v1 binding signature check (always enforced for both v1 and v2)
    const sigValid = verifyServerWrapBinding(mlDsaPk, pkTls, mlKemPk, parseHexOrBase64(discovery.binding_sig));
    if (!sigValid) {
      throw new Error("FAIL_CLOSED: invalid server ML-DSA-65 binding signature");
    }

    // Optional DNS consensus anchor pin check
    if (this.expectedDnsChildDsaSha3) {
      const actualChildSha3 = hex(sha3(mlDsaPk));
      if (actualChildSha3 !== this.expectedDnsChildDsaSha3.toLowerCase()) {
        throw new Error("FAIL_CLOSED: DNS anchor child_dsa_sha3 mismatch");
      }
    }

    let zkChallenge: Uint8Array | undefined;
    let expectedPubY: Uint8Array | undefined;

    if (this.protocolVersion === "v2") {
      if (!discovery.supported_versions?.includes(PROTOCOL_V2_ID)) {
        throw new Error("FAIL_CLOSED: server does not advertise elysiumx2-pqc-v2");
      }

      if (this.requireDelegation && !discovery.child_delegation) {
        throw new Error("FAIL_CLOSED: parent-signed child_delegation is required but missing");
      }

      if (discovery.child_delegation) {
        const delCheck = verifyChildDelegation(discovery.child_delegation, pkTls);
        if (!delCheck.valid) {
          throw new Error("FAIL_CLOSED: invalid child_delegation: " + delCheck.reason);
        }
        if (
          hex(parseHexOrBase64(discovery.child_delegation.ml_dsa_pk)) !== hex(parseHexOrBase64(discovery.ml_dsa_pk)) ||
          hex(parseHexOrBase64(discovery.child_delegation.ml_kem_pk)) !== hex(parseHexOrBase64(discovery.ml_kem_pk)) ||
          discovery.child_delegation.zk_pub_y !== discovery.zk_pub_y
        ) {
          throw new Error("FAIL_CLOSED: child_delegation keys do not match discovery keys");
        }
      }

      if (!discovery.zk_pub_y || !discovery.zk_binding_sig) {
        throw new Error("FAIL_CLOSED: missing v2 zk_pub_y or zk_binding_sig");
      }
      expectedPubY = fromBase64(discovery.zk_pub_y);
      const zkBindOk = verifyZkBinding(
        mlDsaPk,
        pkTls,
        mlKemPk,
        expectedPubY,
        fromBase64(discovery.zk_binding_sig),
      );
      if (!zkBindOk) {
        throw new Error("FAIL_CLOSED: invalid ML-DSA-65 zk_binding_sig");
      }
      zkChallenge = randomBytes(32);
    }

    const sid = randomBytes(32);
    const sidHex = hex(sid);
    const { ciphertext: mlKemCt, sharedSecret: ssPqc } = kemEncapsulate(discovery.ml_kem_suite, mlKemPk);
    const sigmaBr = signBrowserBinding(this.keyring.mlDsaSecret, pkTls, sid);

    const hsResp = await requestWithTlsCapture(this.baseUrl + discovery.handshake_path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        sid: sidHex,
        ml_kem_ct: toBase64(mlKemCt),
        browser_ml_dsa_pk: toBase64(this.keyring.mlDsaPublic),
        sigma_br: toBase64(sigmaBr),
        pk_tls_sha3_256: liveHash,
        aead: this.aead,
        ...(zkChallenge ? { zk_challenge: hex(zkChallenge) } : {}),
        ...(this.endpointIp ? { endpoint_ip: this.endpointIp } : {}),
        ...(this.endpointHost ? { endpoint_host: this.endpointHost } : {}),
        ...(this.endpointPort !== undefined ? { endpoint_port: this.endpointPort } : {}),
      }),
      insecure: this.insecure,
      sidForExporter: sid,
      socketPath: this.socketPath,
    });

    if (hsResp.status !== 200) {
      zeroize(ssPqc);
      throw new Error("Handshake rejected with HTTP " + hsResp.status + ": " + hsResp.body);
    }

    const hsJson = JSON.parse(hsResp.body) as {
      sync_mac: string;
      server_hs_sig?: string;
      aead?: string;
      window?: number;
      directional_nonces?: boolean;
      server_x25519_pub?: string;
      zk_proof?: ZkPossessionProof;
      ss_tls_mode?: "exporter" | "pk_tls_bind" | "x25519_ephemeral";
    };

    // N10: Require and verify ML-DSA-65 server_hs_sig whenever advertised in discovery or present in reply
    if (discovery.handshake_capabilities?.server_hs_sig || hsJson.server_hs_sig) {
      if (!hsJson.server_hs_sig) {
        zeroize(ssPqc);
        throw new Error("FAIL_CLOSED: server advertised server_hs_sig capability but omitted server_hs_sig");
      }
      const hsSigOk = verifyServerHandshakeFields(
        mlDsaPk,
        {
          sidHex,
          pkTlsSha3Hex: liveHash,
          aead: hsJson.aead ?? this.aead,
          ssTlsMode: hsJson.ss_tls_mode ?? "pk_tls_bind",
          directionalNonces: Boolean(hsJson.directional_nonces),
          serverX25519PubB64: hsJson.server_x25519_pub,
          window: hsJson.window ?? 64,
        },
        fromBase64(hsJson.server_hs_sig),
      );
      if (!hsSigOk) {
        zeroize(ssPqc);
        throw new Error("FAIL_CLOSED: server_hs_sig verification failed (possible handshake downgrade/tamper)");
      }
    }

    if (this.protocolVersion === "v2" && zkChallenge && expectedPubY) {
      if (
        !hsJson.zk_proof ||
        !verifyZkPossessionProof(hsJson.zk_proof, expectedPubY, pkTls, zkChallenge, sid)
      ) {
        zeroize(ssPqc);
        throw new Error("FAIL_CLOSED: server ZK possession proof failed verification");
      }
    }

    const ssTls =
      hsJson.ss_tls_mode === "pk_tls_bind"
        ? deriveSsTls(null, pkTls, sid)
        : (hsResp.ssTls ?? deriveSsTls(null, pkTls, sid));
    const secrets = deriveHybridKeys({
      sid,
      ssPqc,
      ssTls,
      pkTls,
      sigmaBr,
    });
    zeroize(ssPqc, ssTls);

    const expectedMac = syncMac(secrets.kSync, sid, 0, pkTls);
    if (!equal(expectedMac, fromBase64(hsJson.sync_mac))) {
      zeroizeHybridSecrets(secrets);
      throw new Error("FAIL_CLOSED: server sync_mac verification failed");
    }

    this.sid = sid;
    this.sidHex = sidHex;
    this.pkTls = pkTls;
    this.secrets = secrets;
    this.discovery = discovery;
    this.nTx = 0;

    return { sidHex, discovery };
  }

  async sendTunnelRequest(
    req: TunnelHttpRequest,
    opts: { sequenceOverride?: number; tamperTag?: boolean; spoofPkHash?: string } = {},
  ): Promise<{
    httpStatus: number;
    wireRequestBody: string;
    wireResponseBody: string;
    response: TunnelHttpResponse | null;
    rawError?: Record<string, unknown>;
  }> {
    if (!this.sid || !this.sidHex || !this.pkTls || !this.secrets || !this.discovery) {
      throw new Error("Client is not connected");
    }
    const n = opts.sequenceOverride ?? ++this.nTx;
    const nonce = envelopeNonce(this.secrets.kSess, n, "c2s");
    const aad = tunnelAad(this.pkTls, this.sid, n);
    const sealed = aeadSeal(
      this.aead,
      this.secrets.kSess,
      nonce,
      utf8(JSON.stringify(req)),
      aad,
    );
    if (opts.tamperTag) {
      sealed.tag[0] ^= 0xff;
    }

    const wireRequestBody = JSON.stringify({
      sid: this.sidHex,
      n,
      ciphertext: toBase64(sealed.ciphertext),
      tag: toBase64(sealed.tag),
      ...(opts.spoofPkHash ? { pk_tls_sha3_256: opts.spoofPkHash } : {}),
    });

    const resp = await requestWithTlsCapture(this.baseUrl + this.discovery.tunnel_path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: wireRequestBody,
      insecure: this.insecure,
      socketPath: this.socketPath,
    });

    if (resp.status !== 200) {
      let parsedErr: Record<string, unknown> | undefined;
      try {
        parsedErr = JSON.parse(resp.body) as Record<string, unknown>;
      } catch {
        parsedErr = { raw: resp.body };
      }
      return {
        httpStatus: resp.status,
        wireRequestBody,
        wireResponseBody: resp.body,
        response: null,
        rawError: parsedErr,
      };
    }

    const env = JSON.parse(resp.body) as { n: number; ciphertext: string; tag: string };
    const respNonce = envelopeNonce(this.secrets.kSess, env.n, "s2c");
    const respAad = tunnelAad(this.pkTls, this.sid, env.n);
    const plain = aeadOpen(
      this.aead,
      this.secrets.kSess,
      respNonce,
      {
        ciphertext: fromBase64(env.ciphertext),
        tag: fromBase64(env.tag),
      },
      respAad,
    );
    if (!plain) {
      throw new Error("FAIL_CLOSED: response AEAD tag invalid");
    }

    return {
      httpStatus: 200,
      wireRequestBody,
      wireResponseBody: resp.body,
      response: JSON.parse(decodeUtf8(plain)) as TunnelHttpResponse,
    };
  }

  async resync(nLast: number): Promise<{ httpStatus: number; body: Record<string, unknown> }> {
    if (!this.sid || !this.sidHex || !this.pkTls || !this.secrets || !this.discovery) {
      throw new Error("Client is not connected");
    }
    const mac = syncMac(this.secrets.kSync, this.sid, nLast, this.pkTls);
    const resp = await requestWithTlsCapture(this.baseUrl + this.discovery.resync_path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        sid: this.sidHex,
        n_last: nLast,
        mac: toBase64(mac),
      }),
      insecure: this.insecure,
      socketPath: this.socketPath,
    });
    if (resp.status === 200) {
      this.nTx = nLast;
    }
    return {
      httpStatus: resp.status,
      body: JSON.parse(resp.body) as Record<string, unknown>,
    };
  }

  close(): void {
    zeroizeHybridSecrets(this.secrets);
    this.secrets = null;
    // Wipe the browser signing secrets plus retained session identifiers.
    zeroize(this.keyring.mlDsaSecret, this.keyring.slhDsaSecret);
    this.sid = null;
    this.pkTls = null;
  }
}
