/**
 * ElysiumX² IPFS Cybersecurity Lock — canonical Signed IPFS Anchor, deterministic CIDv1,
 * hybrid (ECDSA P-256 + NIST FIPS 204 ML-DSA-65) Tier-1 Parent Root signatures,
 * validity-lifetime hard cap, salted private-port hashing and Gate 2 DNS TXT codec.
 *
 * SHARED WIRE SPEC (must match the ElysiumX² browser verifier byte-for-byte):
 *  - Anchor envelope: {"payload":{...},"ecdsa_sig_b64":"...","mldsa65_sig_b64":"...","sig_alg":"ECDSA-P256-SHA256+ML-DSA-65"}
 *  - Canonical bytes = JSON with recursively sorted object keys, no whitespace, UTF-8, no trailing newline.
 *  - Signed message = canonical(payload) UTF-8 bytes, signed independently by both Tier-1 parent keys
 *  - ecdsa_sig_b64 = base64(IEEE P1363 r||s, 64 bytes, low-S); mldsa65_sig_b64 = base64(3309-byte FIPS 204 signature, empty context)
 *  - parent_pub_b64 = base64(SEC1 compressed P-256 point, 33 bytes); parent_mldsa65_pub_b64 = base64(1952-byte ML-DSA-65 public key)
 *  - parent_pub_fp = SHA3-256(compressed P-256 point) hex; child_pub_fp = SHA3-256(child ML-DSA-65 public key) hex
 *  - CID = CIDv1, raw codec 0x55, sha2-256 multihash, lowercase RFC 4648 base32, multibase prefix "b"
 */
import crypto from "node:crypto";
import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { equal, fromBase64, hex, randomBytes, sha3, toBase64, utf8, zeroize } from "./bytes.js";

export const ANCHOR_SIG_ALG = "ECDSA-P256-SHA256+ML-DSA-65" as const;
export const ANCHOR_PROTOCOL_VERSION = "1.0.0" as const;
export const LABEL_PRIVATE_PORTS = "ELYSIUMX2-PRIVATE-PORTS-V1";
export const ANCHOR_WELL_KNOWN_PATH = "/.well-known/elysiumx2-anchor";
export const ANCHOR_STATE_FILENAME = "ipfs-anchor.json";
export const PARENT_HYBRID_STATE_FILENAME = "ipfs-lock-state.json";

export const DAY_MS = 24 * 60 * 60 * 1000;
export const MAX_VALIDITY_DAYS = 730; // hard 2-year cap
export const VALIDITY_CHOICES = {
  "90d": 90,
  "1y": 365,
  "2y": 730,
} as const;
export type ValidityChoice = keyof typeof VALIDITY_CHOICES;

export const CIDV1_PREFIX = new Uint8Array([0x01, 0x55, 0x12, 0x20]);
const BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";

// ---------------------------------------------------------------------------
// Canonical JSON
// ---------------------------------------------------------------------------

/** Deterministic JSON: recursively sorted object keys, no whitespace, undefined object values omitted. */
export function canonicalJsonStringify(value: unknown): string {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && !Number.isFinite(value)) throw new Error("Non-finite number in canonical JSON");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((v) => canonicalJsonStringify(v === undefined ? null : v)).join(",") + "]";
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJsonStringify(obj[k])).join(",") + "}";
}

export function canonicalJsonBytes(value: unknown): Uint8Array {
  return utf8(canonicalJsonStringify(value));
}

// ---------------------------------------------------------------------------
// CIDv1 (raw, sha2-256, base32)
// ---------------------------------------------------------------------------

export function base32LowerEncode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function base32LowerDecode(text: string): Uint8Array {
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of text) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error("Invalid base32 character in CID");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

/** Deterministic CIDv1 for raw bytes: 0x01 0x55 0x12 0x20 || SHA-256(bytes), base32lower, 'b' prefix. No IPFS daemon. */
export function computeCidV1Raw(bytes: Uint8Array): string {
  const digest = sha256(bytes);
  const cid = new Uint8Array(CIDV1_PREFIX.length + digest.length);
  cid.set(CIDV1_PREFIX, 0);
  cid.set(digest, CIDV1_PREFIX.length);
  return "b" + base32LowerEncode(cid);
}

/** True only for a canonical CIDv1 raw/sha2-256/base32lower CID whose multihash matches sha256(bytes) when given. */
export function isCanonicalCidV1Raw(cid: string): boolean {
  if (typeof cid !== "string" || !/^b[a-z2-7]{58}$/.test(cid)) return false;
  try {
    const raw = base32LowerDecode(cid.slice(1));
    if (raw.length !== 36) return false;
    return CIDV1_PREFIX.every((b, i) => raw[i] === b) && "b" + base32LowerEncode(raw) === cid;
  } catch {
    return false;
  }
}

export function cidMatchesBytes(cid: string, bytes: Uint8Array): boolean {
  return isCanonicalCidV1Raw(cid) && computeCidV1Raw(bytes) === cid;
}

// ---------------------------------------------------------------------------
// Validity lifetime
// ---------------------------------------------------------------------------

/** Resolve a validity selection (choice string or day count) to days; throws if > 730 days or invalid. */
export function resolveValidityDays(input: unknown): number {
  let days: number;
  if (typeof input === "string" && input in VALIDITY_CHOICES) {
    days = VALIDITY_CHOICES[input as ValidityChoice];
  } else if (input === undefined || input === null || input === "") {
    days = 90;
  } else {
    days = Number(input);
  }
  if (!Number.isInteger(days) || days < 1) {
    throw new Error("Validity lifetime must be 90 days, 1 year (365 days), or 2 years (730 days)");
  }
  if (days > MAX_VALIDITY_DAYS) {
    throw new Error("Validity lifetime exceeds the hard 2-year (730-day) maximum");
  }
  return days;
}

export function assertValiditySpan(issuedAt: string, expiresAt: string): void {
  const issued = Date.parse(issuedAt);
  const expires = Date.parse(expiresAt);
  if (!Number.isFinite(issued) || !Number.isFinite(expires)) throw new Error("Invalid anchor timestamps");
  if (expires <= issued) throw new Error("expires_at must be after issued_at");
  if (expires - issued > MAX_VALIDITY_DAYS * DAY_MS) {
    throw new Error("Anchor validity span exceeds the hard 2-year (730-day) maximum");
  }
}

// ---------------------------------------------------------------------------
// Hybrid Tier-1 Parent Root (ECDSA P-256 + ML-DSA-65)
// ---------------------------------------------------------------------------

export interface HybridParentRoot {
  ecdsaSecret: Uint8Array; // 32-byte scalar
  ecdsaPublic: Uint8Array; // 33-byte compressed SEC1
  mldsaSeed: Uint8Array; // 32-byte xi seed
  mldsaSecret: Uint8Array; // 4032-byte expanded secret key
  mldsaPublic: Uint8Array; // 1952-byte public key
}

export function generateHybridParentRoot(): HybridParentRoot {
  const ec = p256.keygen();
  const mldsaSeed = randomBytes(32);
  const ml = ml_dsa65.keygen(mldsaSeed);
  return {
    ecdsaSecret: ec.secretKey,
    ecdsaPublic: p256.getPublicKey(ec.secretKey, true),
    mldsaSeed,
    mldsaSecret: ml.secretKey,
    mldsaPublic: ml.publicKey,
  };
}

export function hybridParentFromSecrets(ecdsaSecret: Uint8Array, mldsaSeed: Uint8Array): HybridParentRoot {
  const ml = ml_dsa65.keygen(mldsaSeed);
  return {
    ecdsaSecret,
    ecdsaPublic: p256.getPublicKey(ecdsaSecret, true),
    mldsaSeed,
    mldsaSecret: ml.secretKey,
    mldsaPublic: ml.publicKey,
  };
}

export function zeroizeHybridParentRoot(root: HybridParentRoot | null | undefined): void {
  if (!root) return;
  zeroize(root.ecdsaSecret, root.mldsaSeed, root.mldsaSecret);
}

export function parentPubFingerprint(ecdsaCompressed: Uint8Array): string {
  return hex(sha3(ecdsaCompressed));
}

// ---------------------------------------------------------------------------
// Anchor payload / envelope
// ---------------------------------------------------------------------------

export interface IpfsAnchorPayload {
  alg_suite: typeof ANCHOR_SIG_ALG;
  child_pub_fp: string;
  domain: string;
  ep_sha3: string;
  ep_v6_sha3: string | null;
  epoch: number;
  expires_at: string;
  issued_at: string;
  parent_mldsa65_pub_b64: string;
  parent_pub_b64: string;
  parent_pub_fp: string;
  prev_cid: string | null;
  private_ports_salted_hash: string | null;
  protocol_version: typeof ANCHOR_PROTOCOL_VERSION;
  subdomains: string[];
}

export interface SignedIpfsAnchor {
  payload: IpfsAnchorPayload;
  ecdsa_sig_b64: string;
  mldsa65_sig_b64: string;
  sig_alg: typeof ANCHOR_SIG_ALG;
}

export const ANCHOR_PAYLOAD_KEYS: ReadonlyArray<keyof IpfsAnchorPayload> = [
  "alg_suite",
  "child_pub_fp",
  "domain",
  "ep_sha3",
  "ep_v6_sha3",
  "epoch",
  "expires_at",
  "issued_at",
  "parent_mldsa65_pub_b64",
  "parent_pub_b64",
  "parent_pub_fp",
  "prev_cid",
  "private_ports_salted_hash",
  "protocol_version",
  "subdomains",
];

/** Normalize payload fields: lowercase domain, sorted unique lowercase subdomains, explicit nulls. */
export function normalizeAnchorPayload(p: IpfsAnchorPayload): IpfsAnchorPayload {
  return {
    alg_suite: ANCHOR_SIG_ALG,
    child_pub_fp: p.child_pub_fp.toLowerCase(),
    domain: p.domain.trim().toLowerCase().replace(/\.$/, ""),
    ep_sha3: p.ep_sha3.toLowerCase(),
    ep_v6_sha3: p.ep_v6_sha3 ? p.ep_v6_sha3.toLowerCase() : null,
    epoch: p.epoch,
    expires_at: p.expires_at,
    issued_at: p.issued_at,
    parent_mldsa65_pub_b64: p.parent_mldsa65_pub_b64,
    parent_pub_b64: p.parent_pub_b64,
    parent_pub_fp: p.parent_pub_fp.toLowerCase(),
    prev_cid: p.prev_cid ? p.prev_cid : null,
    private_ports_salted_hash: p.private_ports_salted_hash ? p.private_ports_salted_hash.toLowerCase() : null,
    protocol_version: ANCHOR_PROTOCOL_VERSION,
    subdomains: Array.from(new Set((p.subdomains ?? []).map((s) => s.trim().toLowerCase()).filter(Boolean))).sort(),
  };
}

export function anchorSignedMessage(payload: IpfsAnchorPayload): Uint8Array {
  return utf8(canonicalJsonStringify(normalizeAnchorPayload(payload)));
}

export function signIpfsAnchor(payload: IpfsAnchorPayload, parent: HybridParentRoot): SignedIpfsAnchor {
  const norm = normalizeAnchorPayload(payload);
  assertValiditySpan(norm.issued_at, norm.expires_at);
  const msg = anchorSignedMessage(norm);
  const ecdsaSig = p256.sign(msg, parent.ecdsaSecret, { lowS: true, prehash: true });
  const mldsaSig = ml_dsa65.sign(msg, parent.mldsaSecret);
  return {
    payload: norm,
    ecdsa_sig_b64: toBase64(ecdsaSig),
    mldsa65_sig_b64: toBase64(mldsaSig),
    sig_alg: ANCHOR_SIG_ALG,
  };
}

/** Canonical envelope bytes that are pinned to IPFS (CID is computed over exactly these bytes). */
export function encodeAnchorBytes(anchor: SignedIpfsAnchor): Uint8Array {
  return canonicalJsonBytes({
    payload: normalizeAnchorPayload(anchor.payload),
    ecdsa_sig_b64: anchor.ecdsa_sig_b64,
    mldsa65_sig_b64: anchor.mldsa65_sig_b64,
    sig_alg: anchor.sig_alg,
  });
}

const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const HEX64 = /^[0-9a-f]{64}$/;

export interface AnchorVerifyResult {
  valid: boolean;
  reason?: string;
  cid?: string;
  expired?: boolean;
  ecdsaValid?: boolean;
  mldsaValid?: boolean;
}

/**
 * Strictly verify a canonical signed anchor (optionally against the CID it was fetched by).
 * Enforces canonical encoding, exact key set, algorithm suite, key fingerprints, 730-day cap,
 * and BOTH hybrid signatures. Expiry is reported (expired) but not treated as a signature failure.
 */
export function verifySignedIpfsAnchor(
  bytes: Uint8Array,
  options: { expectedCid?: string; nowMs?: number; allowExpired?: boolean } = {},
): AnchorVerifyResult {
  try {
    if (bytes.length > 1024 * 1024) return { valid: false, reason: "anchor exceeds 1 MB" };
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    const parsed = JSON.parse(text) as SignedIpfsAnchor;
    if (!parsed || typeof parsed !== "object" || !parsed.payload || typeof parsed.payload !== "object") {
      return { valid: false, reason: "malformed anchor envelope" };
    }
    const envKeys = Object.keys(parsed).sort().join(",");
    if (envKeys !== "ecdsa_sig_b64,mldsa65_sig_b64,payload,sig_alg") {
      return { valid: false, reason: "unexpected anchor envelope keys" };
    }
    if (parsed.sig_alg !== ANCHOR_SIG_ALG) return { valid: false, reason: "unsupported sig_alg" };
    const pKeys = Object.keys(parsed.payload).sort().join(",");
    if (pKeys !== [...ANCHOR_PAYLOAD_KEYS].sort().join(",")) {
      return { valid: false, reason: "unexpected anchor payload keys" };
    }
    const reencoded = encodeAnchorBytes(parsed);
    if (!equal(reencoded, bytes)) return { valid: false, reason: "anchor bytes are not canonical" };
    const cid = computeCidV1Raw(bytes);
    if (options.expectedCid && options.expectedCid !== cid) {
      return { valid: false, reason: "CID mismatch (content does not hash to requested CID)", cid };
    }
    const p = parsed.payload;
    if (p.alg_suite !== ANCHOR_SIG_ALG) return { valid: false, reason: "unsupported alg_suite", cid };
    if (p.protocol_version !== ANCHOR_PROTOCOL_VERSION) return { valid: false, reason: "unsupported protocol_version", cid };
    if (!ISO_UTC.test(p.issued_at) || !ISO_UTC.test(p.expires_at)) return { valid: false, reason: "timestamps must be ISO-8601 UTC with milliseconds", cid };
    if (!Number.isInteger(p.epoch) || p.epoch < 1) return { valid: false, reason: "invalid epoch", cid };
    if (!HEX64.test(p.child_pub_fp) || !HEX64.test(p.ep_sha3) || !HEX64.test(p.parent_pub_fp)) return { valid: false, reason: "invalid fingerprint hex", cid };
    if (p.ep_v6_sha3 !== null && !HEX64.test(p.ep_v6_sha3)) return { valid: false, reason: "invalid ep_v6_sha3", cid };
    if (p.private_ports_salted_hash !== null && !HEX64.test(p.private_ports_salted_hash)) return { valid: false, reason: "invalid private_ports_salted_hash", cid };
    if (p.prev_cid !== null && !isCanonicalCidV1Raw(p.prev_cid)) return { valid: false, reason: "invalid prev_cid", cid };
    if (p.epoch === 1 && p.prev_cid !== null) return { valid: false, reason: "genesis epoch must have prev_cid null", cid };
    if (!/^[a-z0-9.-]+$/.test(p.domain)) return { valid: false, reason: "invalid domain", cid };
    try {
      assertValiditySpan(p.issued_at, p.expires_at);
    } catch (err) {
      return { valid: false, reason: err instanceof Error ? err.message : String(err), cid };
    }
    const parentPub = fromBase64(p.parent_pub_b64);
    if (parentPub.length !== 33) return { valid: false, reason: "parent_pub_b64 must be a 33-byte compressed P-256 point", cid };
    if (parentPubFingerprint(parentPub) !== p.parent_pub_fp) return { valid: false, reason: "parent_pub_fp mismatch", cid };
    const mlPub = fromBase64(p.parent_mldsa65_pub_b64);
    if (mlPub.length !== 1952) return { valid: false, reason: "parent_mldsa65_pub_b64 must be 1952 bytes", cid };
    const msg = anchorSignedMessage(p);
    const ecSig = fromBase64(parsed.ecdsa_sig_b64);
    let ecdsaValid = false;
    if (ecSig.length === 64) {
      try {
        ecdsaValid = p256.verify(ecSig, msg, parentPub, { prehash: true, lowS: true });
      } catch {
        ecdsaValid = false;
      }
    }
    const mlSig = fromBase64(parsed.mldsa65_sig_b64);
    let mldsaValid = false;
    if (mlSig.length === 3309) {
      try {
        mldsaValid = ml_dsa65.verify(mlSig, msg, mlPub);
      } catch {
        mldsaValid = false;
      }
    }
    if (!ecdsaValid || !mldsaValid) {
      return { valid: false, reason: !ecdsaValid ? "invalid ECDSA P-256 parent signature" : "invalid ML-DSA-65 parent signature", cid, ecdsaValid, mldsaValid };
    }
    const now = options.nowMs ?? Date.now();
    const expired = now > Date.parse(p.expires_at);
    if (now < Date.parse(p.issued_at) - 60_000) return { valid: false, reason: "anchor not yet valid", cid, ecdsaValid, mldsaValid };
    if (expired && !options.allowExpired) return { valid: false, reason: "anchor expired", cid, expired, ecdsaValid, mldsaValid };
    return { valid: true, cid, expired, ecdsaValid, mldsaValid };
  } catch (err) {
    return { valid: false, reason: "anchor parse error: " + (err instanceof Error ? err.message : String(err)) };
  }
}

// ---------------------------------------------------------------------------
// Salted private/admin port hashing
// ---------------------------------------------------------------------------

export function generatePrivatePortsSalt(): Uint8Array {
  return randomBytes(16);
}

/** SHA3-256(LABEL || "\n" || salt_hex || "\n" || sorted unique ports joined by ",") lowercase hex. */
export function privatePortsSaltedHash(ports: number[], salt: Uint8Array): string {
  const norm = Array.from(new Set(ports.map(Number).filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535))).sort((a, b) => a - b);
  return hex(sha3(utf8(LABEL_PRIVATE_PORTS + "\n" + hex(salt) + "\n" + norm.join(","))));
}

// ---------------------------------------------------------------------------
// Gate 2 DNS TXT codec (backward compatible: legacy fields first, IPFS fields appended)
// ---------------------------------------------------------------------------

export interface DnsAnchorFields {
  version: string | null;
  child_dsa_sha3: string | null;
  ep_sha3: string | null;
  alg: string | null;
  ipfs_cid: string | null;
  ipfs_exp: string | null;
  ipfs_epoch: number | null;
  extra: Record<string, string>;
}

export function parseDnsAnchorTxt(record: string): DnsAnchorFields {
  const clean = record.trim().replace(/^"|"$/g, "").replace(/"\s+"/g, "");
  const out: DnsAnchorFields = {
    version: null,
    child_dsa_sha3: null,
    ep_sha3: null,
    alg: null,
    ipfs_cid: null,
    ipfs_exp: null,
    ipfs_epoch: null,
    extra: {},
  };
  for (const part of clean.split(";")) {
    const seg = part.trim();
    if (!seg) continue;
    const eq = seg.indexOf("=");
    if (eq === -1) continue;
    const k = seg.slice(0, eq).trim().toLowerCase();
    const v = seg.slice(eq + 1).trim();
    if (k === "v") out.version = v;
    else if (k === "child_dsa_sha3") out.child_dsa_sha3 = v.toLowerCase();
    else if (k === "ep_sha3") out.ep_sha3 = v.toLowerCase();
    else if (k === "alg") out.alg = v;
    else if (k === "ipfs_cid") out.ipfs_cid = v;
    else if (k === "ipfs_exp") out.ipfs_exp = v;
    else if (k === "ipfs_epoch") out.ipfs_epoch = Number(v);
    else out.extra[k] = v;
  }
  return out;
}

export interface IpfsDnsBinding {
  cid: string;
  expiresAt: string;
  epoch: number;
  algSuite?: string;
}

/** Append the atomic IPFS binding to an existing Gate 2 record ("... TXT \"...\""). */
export function appendIpfsBindingToDnsRecord(record: string, binding: IpfsDnsBinding | null): string {
  if (!binding) return record;
  if (!isCanonicalCidV1Raw(binding.cid)) throw new Error("Invalid CIDv1 for DNS binding");
  const m = record.match(/^(.* TXT ")(.*)(")$/);
  if (!m) throw new Error("Unexpected DNS record format");
  const body =
    m[2] +
    "; alg=" + (binding.algSuite ?? ANCHOR_SIG_ALG) +
    "; ipfs_cid=" + binding.cid +
    "; ipfs_exp=" + binding.expiresAt +
    "; ipfs_epoch=" + String(binding.epoch);
  return m[1] + body + m[3];
}

export function randomToken(bytes = 16): string {
  return crypto.randomBytes(bytes).toString("hex");
}
