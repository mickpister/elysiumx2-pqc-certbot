import crypto from "node:crypto";
import { p256 } from "@noble/curves/nist.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  concat,
  equal,
  fromBase64,
  hex,
  pkTlsSha3Hex,
  randomBytes,
  sha3,
  spkiFromCertificate,
  toBase64,
  utf8,
  zeroize,
} from "./bytes.js";
import type { KemSuite, ServerKeyring } from "./crypto.js";

export const PROTOCOL_V2_ID = "elysiumx2-pqc-v2";
export const LABEL_ZK_POK = "ELYSIUMX2-ZK-POK-V2";
export const LABEL_ZK_BIND = "ELYSIUMX2-ZK-BIND-V2";
export const LABEL_CHILD_DELEGATION = "ELYSIUMX2-CHILD-DELEGATION-V2";
export const LABEL_ENDPOINT_FIREWALL = "ELYSIUMX2-ENDPOINT-FIREWALL-V2";
export const LABEL_ENDPOINT_FIREWALL_V6 = "ELYSIUMX2-ENDPOINT-FIREWALL-V6";
export const ZK_GROUP = "P-256";

export type ParentSigAlg = "RSA-SHA256" | "ECDSA-SHA256" | "Ed25519" | "Ed448";

export interface EndpointFirewallPolicy {
  root_domain: string;
  allowed_hosts: string[];
  bound_ips: string[];
  bound_ports: number[];
  scope: "SESSION_AUTH_ONLY";
  /** v2.0.1: Parallel IPv6 authorization — bound global IPv6 addresses (present only when IPv6 authorization is enabled). */
  bound_ipv6?: string[];
  /** v2.0.1: Parallel IPv6 authorization — bound tcp6 listening ports. */
  bound_tcp6_ports?: number[];
  /** v2.0.1: SHA3-256 of the canonical IPv6 binding (root_domain + bound_ipv6 + bound_tcp6_ports). */
  ep_v6_sha3?: string;
}

/** Expand an IPv6 literal (incl. :: compression, zone id, brackets) into 8 lowercase hextets; null if not IPv6. */
export function expandIpv6(address: string): string[] | null {
  let ip = address.trim().toLowerCase().replace(/^\[/, "").replace(/\]$/, "").split("%")[0];
  const slash = ip.indexOf("/");
  if (slash !== -1) ip = ip.slice(0, slash);
  if (!ip.includes(":")) return null;
  // Embedded IPv4 tail (e.g. ::ffff:192.0.2.1)
  const v4tail = ip.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4tail) {
    const o = v4tail[1].split(".").map(Number);
    if (o.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    ip = ip.slice(0, ip.length - v4tail[1].length) + ((o[0] << 8) | o[1]).toString(16) + ":" + ((o[2] << 8) | o[3]).toString(16);
  }
  const halves = ip.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  let groups: string[];
  if (halves.length === 2) {
    const fill = 8 - head.length - tail.length;
    if (fill < 0) return null;
    groups = [...head, ...Array(fill).fill("0"), ...tail];
  } else {
    groups = head;
  }
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.map((g) => g.padStart(4, "0"));
}

/** Canonical lowercase compressed-independent form of an IPv6 address (optionally with /prefix). */
export function normalizeIpv6(address: string): string {
  const groups = expandIpv6(address);
  if (!groups) return address.trim().toLowerCase();
  const slash = address.indexOf("/");
  const prefix = slash !== -1 ? "/" + address.slice(slash + 1).trim() : "";
  return groups.join(":") + prefix;
}

export function isIpv6Literal(address: string): boolean {
  return expandIpv6(address) !== null;
}

/** True for global routable IPv6 unicast (2000::/3); excludes ::1, ::, fe80::/10, fc00::/7, multicast, IPv4-mapped. */
export function isGlobalRoutableIpv6(address: string): boolean {
  const g = expandIpv6(address);
  if (!g) return false;
  const first = parseInt(g[0], 16);
  return first >= 0x2000 && first <= 0x3fff;
}

export interface ZkPossessionProof {
  group: typeof ZK_GROUP;
  commitment_R: string;
  response_s: string;
  pub_Y: string;
}

export interface ChildDelegationPayload {
  version: typeof PROTOCOL_V2_ID;
  domain: string;
  pk_tls_sha3_256: string;
  pk_child_dsa_sha3_256: string;
  ml_kem_suite: KemSuite;
  ml_kem_pk: string;
  ml_dsa_pk: string;
  zk_pub_y: string;
  issued_at: string;
  valid_until: string;
  parent_alg: ParentSigAlg;
  /** Optional Endpoint-Bound Cryptographic Certificate-Firewall policy signed by the Tier-1 Parent Root. */
  endpoint_firewall?: EndpointFirewallPolicy;
  /** SHA3-256 of canonical endpoint_firewall policy. */
  ep_sha3?: string;
  /** Optional standalone Tier-1 Parent Public Key (SPKI DER base64) when signed by a portable .py parent bundle. */
  parent_root_spki?: string;
  // ---- v1.0 hybrid PQC + optional IPFS Cybersecurity Lock (additive; omitted => exact legacy canonical bytes) ----
  /** Alias of valid_until (ISO-8601 UTC). */
  expires_at?: string;
  /** Hybrid signature suite identifier, e.g. "ECDSA-P256-SHA256+ML-DSA-65". */
  alg_suite?: string;
  /** Wire protocol version, "1.0.0". */
  protocol_version?: string;
  bound_ips?: string[];
  bound_ports?: number[];
  bound_ipv6?: string[];
  bound_tcp6_ports?: number[];
  /** CIDv1 of the verified Signed IPFS Anchor (only when IPFS Lock enabled). */
  ipfs_cid?: string;
  ipfs_epoch?: number;
}

export interface ChildDelegation extends ChildDelegationPayload {
  parent_delegation_sig: string;
}

const P256_ORDER = p256.Point.Fn.ORDER;
const P256_BASE = p256.Point.BASE;

function bytesToBigInt(bytes: Uint8Array): bigint {
  let out = 0n;
  for (const b of bytes) {
    out = (out << 8n) | BigInt(b);
  }
  return out;
}

function bigIntToBytes32(val: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let cur = val;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(cur & 0xffn);
    cur >>= 8n;
  }
  return out;
}

function sampleScalar(): bigint {
  for (;;) {
    const raw = randomBytes(48);
    const s = (bytesToBigInt(raw) % (P256_ORDER - 1n)) + 1n;
    zeroize(raw);
    if (s >= 1n && s < P256_ORDER) return s;
  }
}

export function normalizeEndpointFirewallPolicy(policy: EndpointFirewallPolicy): EndpointFirewallPolicy {
  const rootDomain = policy.root_domain.trim().toLowerCase().replace(/^\*\./, "");
  const allowedHosts = Array.from(
    new Set(policy.allowed_hosts.map((h) => h.trim().toLowerCase()).filter(Boolean)),
  ).sort();
  if (!allowedHosts.length) allowedHosts.push(rootDomain);
  const boundIps = Array.from(
    new Set(policy.bound_ips.map((ip) => ip.trim().toLowerCase()).filter(Boolean)),
  ).sort();
  const boundPorts = Array.from(
    new Set(policy.bound_ports.map((p) => Number(p)).filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535)),
  ).sort((a, b) => a - b);
  const out: EndpointFirewallPolicy = {
    root_domain: rootDomain,
    allowed_hosts: allowedHosts,
    bound_ips: boundIps,
    bound_ports: boundPorts,
    scope: "SESSION_AUTH_ONLY",
  };
  // v2.0.1 parallel IPv6 authorization: fields are only emitted when IPv6 is authorized,
  // so IPv4-only policies keep the exact v2.0.0 canonical form and ep_sha3.
  const boundIpv6 = Array.from(
    new Set((policy.bound_ipv6 ?? []).map((ip) => normalizeIpv6(String(ip))).filter(Boolean)),
  ).sort();
  if (boundIpv6.length) {
    const boundTcp6 = Array.from(
      new Set(
        (policy.bound_tcp6_ports ?? policy.bound_ports)
          .map((p) => Number(p))
          .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535),
      ),
    ).sort((a, b) => a - b);
    out.bound_ipv6 = boundIpv6;
    out.bound_tcp6_ports = boundTcp6;
    out.ep_v6_sha3 = endpointFirewallV6Hash({
      root_domain: rootDomain,
      bound_ipv6: boundIpv6,
      bound_tcp6_ports: boundTcp6,
    });
  }
  return out;
}

/** Deterministic SHA3-256 hex digest of the parallel IPv6 endpoint binding (ep_v6_sha3 / ipv6_sha3). */
export function endpointFirewallV6Hash(input: {
  root_domain: string;
  bound_ipv6: string[];
  bound_tcp6_ports: number[];
}): string {
  const canonical = JSON.stringify({
    root_domain: input.root_domain.trim().toLowerCase().replace(/^\*\./, ""),
    bound_ipv6: Array.from(new Set(input.bound_ipv6.map((ip) => normalizeIpv6(ip)))).sort(),
    bound_tcp6_ports: Array.from(new Set(input.bound_tcp6_ports.map(Number))).sort((a, b) => a - b),
  });
  return hex(sha3(utf8(LABEL_ENDPOINT_FIREWALL_V6 + "\n" + canonical)));
}

/** True when the policy carries a parallel IPv6 authorization. */
export function hasIpv6Authorization(policy: EndpointFirewallPolicy | null | undefined): boolean {
  return Boolean(policy?.bound_ipv6 && policy.bound_ipv6.length);
}

/** Deterministic SHA3-256 hex digest of an EndpointFirewallPolicy. */
export function endpointFirewallHash(policy: EndpointFirewallPolicy): string {
  const norm = normalizeEndpointFirewallPolicy(policy);
  const canonical = JSON.stringify({
    root_domain: norm.root_domain,
    allowed_hosts: norm.allowed_hosts,
    bound_ips: norm.bound_ips,
    bound_ports: norm.bound_ports,
    scope: norm.scope,
    ...(norm.bound_ipv6
      ? { bound_ipv6: norm.bound_ipv6, bound_tcp6_ports: norm.bound_tcp6_ports, ep_v6_sha3: norm.ep_v6_sha3 }
      : {}),
  });
  return hex(sha3(utf8(LABEL_ENDPOINT_FIREWALL + "\n" + canonical)));
}

/** Check whether a URL host matches the certificate-firewall allowed_hosts list (supports *.root_domain wildcards). */
export function matchesAllowedHost(host: string, allowedHosts: string[]): boolean {
  const cleanHost = host.trim().toLowerCase().replace(/:\d+$/, "");
  if (!cleanHost) return false;
  for (const pattern of allowedHosts) {
    const p = pattern.trim().toLowerCase();
    if (p === cleanHost) return true;
    if (p.startsWith("*.")) {
      const suffix = p.slice(1); // ".example.com"
      if (cleanHost.endsWith(suffix) && cleanHost.length > suffix.length) {
        const sub = cleanHost.slice(0, cleanHost.length - suffix.length);
        if (!sub.includes(".")) return true;
      }
    }
  }
  return false;
}

function ipv4ToUint32(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let val = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    val = (val << 8) | n;
  }
  return val >>> 0;
}

/** Check whether a peer IP matches bound_ips (supports exact IPv4, IPv6, ::ffff: IPv4-mapped, and IPv4 CIDR). */
export function matchesBoundIp(peerIp: string, boundIps: string[]): boolean {
  if (!boundIps.length) return true;
  let clean = peerIp.trim().toLowerCase();
  if (clean.startsWith("::ffff:")) clean = clean.slice(7);

  for (const entry of boundIps) {
    const target = entry.trim().toLowerCase();
    if (target === clean) return true;
    if (target.includes("/")) {
      const [base, prefixStr] = target.split("/");
      const prefix = Number(prefixStr);
      const baseNum = ipv4ToUint32(base);
      const peerNum = ipv4ToUint32(clean);
      if (baseNum !== null && peerNum !== null && Number.isInteger(prefix) && prefix >= 0 && prefix <= 32) {
        const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
        if ((baseNum & mask) === (peerNum & mask)) return true;
      }
    }
  }
  return false;
}

/** Check whether an IPv6 peer matches bound_ipv6 (exact match after expansion, or IPv6 CIDR prefix). */
export function matchesBoundIpv6(peerIp: string, boundIpv6: string[]): boolean {
  if (!boundIpv6.length) return false;
  const peer = expandIpv6(peerIp);
  if (!peer) return false;
  const peerBits = peer.map((g) => parseInt(g, 16).toString(2).padStart(16, "0")).join("");
  for (const entry of boundIpv6) {
    const base = expandIpv6(entry);
    if (!base) continue;
    const slash = entry.indexOf("/");
    if (slash === -1) {
      if (base.join(":") === peer.join(":")) return true;
      continue;
    }
    const prefix = Number(entry.slice(slash + 1));
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) continue;
    const baseBits = base.map((g) => parseInt(g, 16).toString(2).padStart(16, "0")).join("");
    if (baseBits.slice(0, prefix) === peerBits.slice(0, prefix)) return true;
  }
  return false;
}

/**
 * Compute SHA3-256(root_domain || url_host || peer_ip || peer_port || pk_TLS || nonce)
 * for cryptographic endpoint transcript binding in zk-challenge and K_sess.
 */
export function computeEndpointBindingContext(input: {
  rootDomain: string;
  urlHost: string;
  peerIp: string;
  peerPort: number;
  pkTls: Uint8Array;
  nonce: Uint8Array;
}): Uint8Array {
  const cleanIp = input.peerIp.trim().toLowerCase().replace(/^::ffff:/, "");
  return sha3(
    concat(
      utf8(LABEL_ENDPOINT_FIREWALL),
      utf8("|" + input.rootDomain.trim().toLowerCase()),
      utf8("|" + input.urlHost.trim().toLowerCase()),
      utf8("|" + cleanIp),
      utf8("|" + String(input.peerPort)),
      input.pkTls,
      input.nonce,
    ),
  );
}

/** Generate a fresh P-256 Schnorr ZK-PoK witness scalar x and compressed public commitment Y = x*G. */
export function generateZkWitness(): { zkSecretScalar: Uint8Array; zkPubY: Uint8Array } {
  const x = sampleScalar();
  const yPoint = P256_BASE.multiply(x);
  return {
    zkSecretScalar: bigIntToBytes32(x),
    zkPubY: yPoint.toBytes(true),
  };
}

function computeZkChallengeScalar(
  rBytes: Uint8Array,
  yBytes: Uint8Array,
  pkTls: Uint8Array,
  challenge: Uint8Array,
  sid: Uint8Array,
  endpointContext?: Uint8Array,
): bigint {
  const digest = endpointContext
    ? sha3(concat(rBytes, yBytes, pkTls, challenge, sid, endpointContext, utf8(LABEL_ZK_POK)))
    : sha3(concat(rBytes, yBytes, pkTls, challenge, sid, utf8(LABEL_ZK_POK)));
  return bytesToBigInt(digest) % P256_ORDER;
}

/**
 * Create a non-interactive Fiat-Shamir Schnorr ZK-PoK over P-256 proving knowledge of x where Y = x*G,
 * bound to pk_TLS, browser challenge c_br, session id sid, and optional endpoint firewall context.
 */
export function createZkPossessionProof(input: {
  zkSecretScalar: Uint8Array;
  zkPubY: Uint8Array;
  pkTls: Uint8Array;
  challenge: Uint8Array;
  sid: Uint8Array;
  endpointContext?: Uint8Array;
}): ZkPossessionProof {
  const x = bytesToBigInt(input.zkSecretScalar);
  if (x <= 0n || x >= P256_ORDER) {
    throw new Error("Invalid ZK secret scalar");
  }

  for (;;) {
    const k = sampleScalar();
    const rBytes = P256_BASE.multiply(k).toBytes(true);
    const e = computeZkChallengeScalar(
      rBytes,
      input.zkPubY,
      input.pkTls,
      input.challenge,
      input.sid,
      input.endpointContext,
    );
    if (e === 0n) continue;
    const s = (k + e * x) % P256_ORDER;
    if (s === 0n) continue;
    return {
      group: ZK_GROUP,
      commitment_R: toBase64(rBytes),
      response_s: toBase64(bigIntToBytes32(s)),
      pub_Y: toBase64(input.zkPubY),
    };
  }
}

/**
 * Verify a Schnorr ZK-PoK proof: checks s*G === R + e*Y and that pub_Y matches the expected committed Y.
 */
export function verifyZkPossessionProof(
  proof: ZkPossessionProof,
  expectedPubY: Uint8Array,
  pkTls: Uint8Array,
  challenge: Uint8Array,
  sid: Uint8Array,
  endpointContext?: Uint8Array,
): boolean {
  if (!proof || proof.group !== ZK_GROUP) return false;
  try {
    const rBytes = fromBase64(proof.commitment_R);
    const yBytes = fromBase64(proof.pub_Y);
    const sBytes = fromBase64(proof.response_s);
    if (!equal(yBytes, expectedPubY)) return false;
    if (sBytes.length !== 32) return false;

    const R = p256.Point.fromBytes(rBytes);
    const Y = p256.Point.fromBytes(yBytes);
    R.assertValidity();
    Y.assertValidity();
    if (R.is0() || Y.is0()) return false;

    const s = bytesToBigInt(sBytes);
    if (s <= 0n || s >= P256_ORDER) return false;

    const e = computeZkChallengeScalar(rBytes, yBytes, pkTls, challenge, sid, endpointContext);
    if (e === 0n) return false;

    const lhs = P256_BASE.multiply(s);
    const rhs = R.add(Y.multiply(e));
    return lhs.equals(rhs);
  } catch {
    return false;
  }
}

/** SHA3-256(pk_TLS || ml_kem_pk || zk_pub_y || "ELYSIUMX2-ZK-BIND-V2") */
export function zkBindingDigest(pkTls: Uint8Array, mlKemPk: Uint8Array, zkPubY: Uint8Array): Uint8Array {
  return sha3(concat(pkTls, mlKemPk, zkPubY, utf8(LABEL_ZK_BIND)));
}

export function signZkBinding(keyring: ServerKeyring, pkTls: Uint8Array): Uint8Array {
  return ml_dsa65.sign(zkBindingDigest(pkTls, keyring.mlKemPublic, keyring.zkPubY), keyring.mlDsaSecret);
}

export function verifyZkBinding(
  mlDsaPk: Uint8Array,
  pkTls: Uint8Array,
  mlKemPk: Uint8Array,
  zkPubY: Uint8Array,
  zkBindingSig: Uint8Array,
): boolean {
  if (zkBindingSig.length !== 3309) return false;
  try {
    return ml_dsa65.verify(zkBindingSig, zkBindingDigest(pkTls, mlKemPk, zkPubY), mlDsaPk);
  } catch {
    return false;
  }
}

/** Additive v1.0 hybrid/IPFS delegation fields, appended in sorted key order only when present. */
export const HYBRID_DELEGATION_FIELDS = [
  "alg_suite",
  "bound_ips",
  "bound_ipv6",
  "bound_ports",
  "bound_tcp6_ports",
  "expires_at",
  "ipfs_cid",
  "ipfs_epoch",
  "protocol_version",
] as const;

export interface HybridDelegationFields {
  expires_at?: string;
  alg_suite?: string;
  protocol_version?: string;
  bound_ips?: string[];
  bound_ports?: number[];
  bound_ipv6?: string[];
  bound_tcp6_ports?: number[];
  ipfs_cid?: string;
  ipfs_epoch?: number;
}

export function canonicalDelegationBytes(payload: ChildDelegationPayload): Uint8Array {
  const baseObj: Record<string, unknown> = {
    version: payload.version,
    domain: payload.domain,
    pk_tls_sha3_256: payload.pk_tls_sha3_256,
    pk_child_dsa_sha3_256: payload.pk_child_dsa_sha3_256,
    ml_kem_suite: payload.ml_kem_suite,
    ml_kem_pk: payload.ml_kem_pk,
    ml_dsa_pk: payload.ml_dsa_pk,
    zk_pub_y: payload.zk_pub_y,
    issued_at: payload.issued_at,
    valid_until: payload.valid_until,
    parent_alg: payload.parent_alg,
  };
  if (payload.endpoint_firewall) {
    baseObj.endpoint_firewall = normalizeEndpointFirewallPolicy(payload.endpoint_firewall);
  }
  if (payload.ep_sha3) {
    baseObj.ep_sha3 = payload.ep_sha3;
  }
  if (payload.parent_root_spki) {
    baseObj.parent_root_spki = payload.parent_root_spki;
  }
  for (const k of HYBRID_DELEGATION_FIELDS) {
    const v = (payload as unknown as Record<string, unknown>)[k];
    if (v !== undefined) baseObj[k] = v;
  }
  return utf8(LABEL_CHILD_DELEGATION + "\n" + JSON.stringify(baseObj));
}

function parentAlgFromKeyType(keyType: string | undefined): { parentAlg: ParentSigAlg; nodeHash: string | null } {
  switch (keyType) {
    case "rsa":
      return { parentAlg: "RSA-SHA256", nodeHash: "sha256" };
    case "ec":
      return { parentAlg: "ECDSA-SHA256", nodeHash: "sha256" };
    case "ed25519":
      return { parentAlg: "Ed25519", nodeHash: null };
    case "ed448":
      return { parentAlg: "Ed448", nodeHash: null };
    default:
      throw new Error("Unsupported parent key type for child delegation: " + String(keyType));
  }
}

function nodeHashForParentAlg(alg: ParentSigAlg): string | null {
  switch (alg) {
    case "RSA-SHA256":
    case "ECDSA-SHA256":
      return "sha256";
    case "Ed25519":
    case "Ed448":
      return null;
  }
}

/** Extract primary domain name from X.509 certificate SAN or CN. */
export function extractDomainFromCert(leafCertPem: string): string {
  const x509 = new crypto.X509Certificate(leafCertPem);
  if (x509.subjectAltName) {
    for (const entry of x509.subjectAltName.split(",")) {
      const trimmed = entry.trim();
      if (trimmed.startsWith("DNS:")) {
        return trimmed.slice(4).trim().toLowerCase();
      }
    }
  }
  const cnMatch = x509.subject.match(/CN=([^\n,/]+)/);
  if (cnMatch) return cnMatch[1].trim().toLowerCase();
  return "localhost";
}

/** Format the Gate 1 ElysiumX² DNS ownership verification TXT record. */
export function formatVerifyChallengeRecord(rootDomain: string, verifyToken: string): string {
  const clean = rootDomain.trim().toLowerCase().replace(/^\*\./, "");
  return "_elysiumx2-verify." + clean + ' IN TXT "v=elysiumx2-verify-v2; token=' + verifyToken + '"';
}

/** Format the Gate 2 DNS TXT consensus anchor record for a delegated child ML-DSA-65 key (+ optional endpoint firewall hash). */
export function formatDnsAnchorRecord(domain: string, pkChildDsaSha3Hex: string, epSha3?: string): string {
  const clean = domain.trim().toLowerCase().replace(/^\*\./, "");
  if (epSha3) {
    return (
      "_elysiumx2-pqc." +
      clean +
      ' IN TXT "v=elysiumx2-pqc-v2; child_dsa_sha3=' +
      pkChildDsaSha3Hex +
      "; ep_sha3=" +
      epSha3 +
      '"'
    );
  }
  return "_elysiumx2-pqc." + clean + ' IN TXT "v=elysiumx2-pqc-v2; child_dsa_sha3=' + pkChildDsaSha3Hex + '"';
}

/** Format the Gate 2 parallel IPv6 TXT binding record (_elysiumx2-pqc-v6.<root_domain>). */
export function formatIpv6DnsAnchorRecord(
  domain: string,
  ipv6Sha3: string,
  tcp6Ports: number[],
  pkChildDsaSha3Hex: string,
): string {
  const clean = domain.trim().toLowerCase().replace(/^\*\./, "");
  return (
    "_elysiumx2-pqc-v6." +
    clean +
    ' IN TXT "v=elysiumx2-pqc-v2-ipv6; ipv6_sha3=' +
    ipv6Sha3 +
    "; tcp6_ports=" +
    tcp6Ports.join(",") +
    "; child_dsa_sha3=" +
    pkChildDsaSha3Hex +
    '"'
  );
}

/**
 * Build an unsigned ChildDelegationPayload for offline air-gapped signing via the portable .py parent bundle.
 */
export function buildUnsignedDelegationPayload(input: {
  leafCertPem: string;
  keyring: ServerKeyring;
  domain?: string;
  validDays?: number;
  now?: Date;
  endpointFirewall?: EndpointFirewallPolicy;
  parentAlg?: ParentSigAlg;
  parentRootSpkiBase64?: string;
}): ChildDelegationPayload {
  const pkTls = spkiFromCertificate(input.leafCertPem);
  const pkTlsHash = pkTlsSha3Hex(pkTls);
  const pkChildDsaHash = hex(sha3(input.keyring.mlDsaPublic));
  const now = input.now ?? new Date();
  const validDays = input.validDays ?? 90;
  const validUntil = new Date(now.getTime() + validDays * 24 * 60 * 60 * 1000);
  const domain = (input.domain ?? extractDomainFromCert(input.leafCertPem)).toLowerCase();

  const normFirewall = input.endpointFirewall
    ? normalizeEndpointFirewallPolicy(input.endpointFirewall)
    : undefined;
  const epSha3 = normFirewall ? endpointFirewallHash(normFirewall) : undefined;

  return {
    version: PROTOCOL_V2_ID,
    domain,
    pk_tls_sha3_256: pkTlsHash,
    pk_child_dsa_sha3_256: pkChildDsaHash,
    ml_kem_suite: input.keyring.kemSuite,
    ml_kem_pk: toBase64(input.keyring.mlKemPublic),
    ml_dsa_pk: toBase64(input.keyring.mlDsaPublic),
    zk_pub_y: toBase64(input.keyring.zkPubY),
    issued_at: now.toISOString(),
    valid_until: validUntil.toISOString(),
    parent_alg: input.parentAlg ?? "Ed25519",
    ...(normFirewall ? { endpoint_firewall: normFirewall, ep_sha3: epSha3 } : {}),
    ...(input.parentRootSpkiBase64 ? { parent_root_spki: input.parentRootSpkiBase64 } : {}),
  };
}

/**
 * Sign the child PQC delegation ONCE using either the parent TLS private key OR a standalone Tier-1 Parent Root key.
 * Verifies the resulting signature offline before returning.
 */
export function signChildDelegation(input: {
  leafCertPem: string;
  parentKeyPem: string;
  keyring: ServerKeyring;
  domain?: string;
  validDays?: number;
  now?: Date;
  endpointFirewall?: EndpointFirewallPolicy;
  /** When true, allows signing with a standalone Tier-1 Parent Root key (e.g. from .py parent bundle) whose SPKI differs from pk_TLS. */
  standaloneParentRoot?: boolean;
  /** v1.0 additive hybrid/IPFS fields signed into the delegation (omitted => legacy canonical bytes). */
  hybridFields?: HybridDelegationFields;
}): ChildDelegation {
  const pkTls = spkiFromCertificate(input.leafCertPem);
  const parentPrivKey = crypto.createPrivateKey(input.parentKeyPem);
  const derivedPubSpki = new Uint8Array(
    crypto.createPublicKey(parentPrivKey).export({ type: "spki", format: "der" }),
  );

  const matchesLeafTls = equal(derivedPubSpki, pkTls);
  if (!matchesLeafTls && !input.standaloneParentRoot) {
    throw new Error("Parent TLS private key does not match the leaf certificate public key (pk_TLS)");
  }

  const { parentAlg, nodeHash } = parentAlgFromKeyType(parentPrivKey.asymmetricKeyType);
  const now = input.now ?? new Date();

  const payload = buildUnsignedDelegationPayload({
    leafCertPem: input.leafCertPem,
    keyring: input.keyring,
    domain: input.domain,
    validDays: input.validDays,
    now,
    endpointFirewall: input.endpointFirewall,
    parentAlg,
    parentRootSpkiBase64: !matchesLeafTls ? toBase64(derivedPubSpki) : undefined,
  });
  if (input.hybridFields) Object.assign(payload, input.hybridFields);

  const canonical = canonicalDelegationBytes(payload);
  const sig = crypto.sign(nodeHash, Buffer.from(canonical), parentPrivKey);

  const delegation: ChildDelegation = {
    ...payload,
    parent_delegation_sig: toBase64(new Uint8Array(sig)),
  };

  const check = verifyChildDelegation(delegation, pkTls, now.getTime(), {
    trustedParentSpki: !matchesLeafTls ? derivedPubSpki : undefined,
  });
  if (!check.valid) {
    throw new Error("Self-verification of parent child_delegation failed: " + check.reason);
  }
  return delegation;
}

/**
 * Verify a parent-signed ChildDelegation offline using pk_TLS (and optional standalone trustedParentSpki).
 * Also validates endpoint_firewall <-> ep_sha3 integrity when present.
 */
export function verifyChildDelegation(
  delegation: ChildDelegation,
  pkTls: Uint8Array,
  nowMs = Date.now(),
  options: { trustedParentSpki?: Uint8Array } = {},
): { valid: boolean; reason?: string } {
  if (!delegation || delegation.version !== PROTOCOL_V2_ID) {
    return { valid: false, reason: "unsupported delegation version" };
  }

  const expectedPkTlsHash = pkTlsSha3Hex(pkTls);
  if (delegation.pk_tls_sha3_256.toLowerCase() !== expectedPkTlsHash) {
    return { valid: false, reason: "delegation pk_tls_sha3_256 mismatch" };
  }

  const mlDsaPk = fromBase64(delegation.ml_dsa_pk);
  const expectedChildHash = hex(sha3(mlDsaPk));
  if (delegation.pk_child_dsa_sha3_256.toLowerCase() !== expectedChildHash) {
    return { valid: false, reason: "delegation pk_child_dsa_sha3_256 mismatch" };
  }

  if (delegation.endpoint_firewall) {
    if (delegation.endpoint_firewall.scope !== "SESSION_AUTH_ONLY") {
      return { valid: false, reason: "invalid endpoint_firewall scope (must be SESSION_AUTH_ONLY)" };
    }
    const recomputedEpHash = endpointFirewallHash(delegation.endpoint_firewall);
    if (delegation.ep_sha3 && delegation.ep_sha3.toLowerCase() !== recomputedEpHash) {
      return { valid: false, reason: "endpoint_firewall ep_sha3 mismatch (tampered endpoint policy)" };
    }
  }

  const issuedMs = Date.parse(delegation.issued_at);
  const validUntilMs = Date.parse(delegation.valid_until);
  if (!Number.isFinite(issuedMs) || !Number.isFinite(validUntilMs)) {
    return { valid: false, reason: "invalid delegation timestamps" };
  }
  // Allow 60s clock skew on issued_at
  if (nowMs < issuedMs - 60_000) {
    return { valid: false, reason: "delegation not yet valid" };
  }
  if (nowMs > validUntilMs) {
    return { valid: false, reason: "delegation expired" };
  }

  try {
    let verifySpki = pkTls;
    if (delegation.parent_root_spki) {
      const embeddedSpki = fromBase64(delegation.parent_root_spki);
      if (options.trustedParentSpki && !equal(embeddedSpki, options.trustedParentSpki)) {
        return { valid: false, reason: "parent_root_spki does not match trusted parent root key" };
      }
      verifySpki = embeddedSpki;
    }

    const pubKey = crypto.createPublicKey({
      key: Buffer.from(verifySpki),
      format: "der",
      type: "spki",
    });
    const nodeHash = nodeHashForParentAlg(delegation.parent_alg);
    const canonical = canonicalDelegationBytes(delegation);
    const sig = fromBase64(delegation.parent_delegation_sig);
    const ok = crypto.verify(nodeHash, Buffer.from(canonical), pubKey, Buffer.from(sig));
    if (!ok) {
      return { valid: false, reason: "invalid parent_delegation_sig" };
    }
    return { valid: true };
  } catch (err) {
    return {
      valid: false,
      reason: "parent signature verification error: " + (err instanceof Error ? err.message : String(err)),
    };
  }
}
